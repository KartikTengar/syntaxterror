"""The evidence graph service (Phase 09 Slices B and C).

The service builds a graph from records that are already persisted: artifacts,
analysis runs, engine runs and the normalized findings they produced. It never
writes to those records, and it never copies their payloads into the graph.

What it does:

* **extracts indicators** from the evidence a finding actually carries, using
  the shared normalizer, and keeps the original value beside the canonical one,
* **builds nodes** for each artifact, analysis run, finding and indicator. A
  library is an *indicator* here, not a node of its own: the graph relates
  what two applications share, and a library is a shared value rather than a
  record the graph owns. There is no trace-run node yet: the dynamic evidence
  of Phase 08 reaches the graph through the findings the replay produced,
  which carry the trace's origin with them.
* **builds typed, exact edges** where two records share a canonical value,
* **annotates** the edges a local common-infrastructure policy de-emphasises,
  without ever removing them.

Bounds: a widely shared indicator is not expanded into every pair of the
artifacts that carry it. Above the subject limit the relation is stated as a
spanning relation, and the build reports it in the snapshot's warnings.

Determinism: the same records and the same policy produce the same nodes, the
same edges and the same digests. The graph is stored as a *snapshot* keyed by
(case, graph schema version, indicator normalizer version, policy digest, input
digest), so rebuilding under a changed normalizer or policy writes a new
snapshot and never edits a previous conclusion.

Authorization: the graph is scoped to one case. A caller may only build or read
a graph for a case it can reach, and no query here crosses a case boundary.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID

from droidtrace_evidence.graph import (
    EXACT_EDGE_TYPES,
    EdgeType,
    GraphEdge,
    GraphNode,
    MatchMethod,
    NodeType,
    RelationshipClass,
    caveats_for,
)
from droidtrace_evidence.graph_policy import (
    annotate_indicator,
    policy_digest,
)
from droidtrace_evidence.indicators import (
    INDICATOR_NORMALIZER_VERSION,
    Indicator,
    IndicatorType,
    normalize_certificate_fingerprint,
    normalize_host,
    normalize_ip,
    normalize_library_coordinate,
    normalize_package_id,
    normalize_rule_identity,
    normalize_url,
    normalize_vulnerability_reference,
)
from sqlalchemy import Select, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.db.models import (
    AnalysisRun,
    Artifact,
    Finding,
    GraphSnapshot,
)
from droidtrace.db.models import (
    GraphEdge as GraphEdgeRow,
)
from droidtrace.db.models import (
    GraphNode as GraphNodeRow,
)

#: The version of the graph schema this service produces.
GRAPH_SCHEMA_VERSION = "1.0"

#: The normalizer version this service's indicator extraction is tied to.
GRAPH_NORMALIZER_VERSION = INDICATOR_NORMALIZER_VERSION

#: The most nodes a single graph build may produce. A case beyond this is
#: reported as incomplete rather than silently truncated.
MAX_GRAPH_NODES = 20_000

#: The most edges a single graph build may produce.
MAX_GRAPH_EDGES = 60_000

#: The most artifacts one indicator may be expanded across.
#:
#: The expansion of an indicator shared by N artifacts is quadratic, and an
#: indicator that is present in very many artifacts says little that the
#: reader did not already know. Above this many subjects the sharing is
#: recorded once, against the indicator, and the number of subjects is
#: stated instead.
MAX_SHARED_SUBJECTS = 25


class GraphOutcome(str, Enum):
    """The outcome of a graph build.

    A graph that could not be built is never presented as an empty graph: a
    missing source is a first-class outcome, not an absence of nodes.
    """

    SUCCEEDED = "succeeded"
    NO_SOURCE_DATA = "no_source_data"
    LIMIT_EXCEEDED = "limit_exceeded"
    FAILED = "failed"


@dataclass(frozen=True)
class EvidenceLocation:
    """Where one indicator was actually observed.

    This is what makes an edge inspectable: it names the finding, the engine
    run, the artifact and the evidence item inside that finding.
    """

    finding_id: str
    engine_run_id: UUID | None
    artifact_id: UUID | None
    artifact_sha256: str
    rule_id: str
    engine: str
    ruleset_version: str | None
    evidence_identifier: str
    original_value: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "engine_run_id": str(self.engine_run_id) if self.engine_run_id else None,
            "artifact_id": str(self.artifact_id) if self.artifact_id else None,
            "artifact_sha256": self.artifact_sha256,
            "rule_id": self.rule_id,
            "engine": self.engine,
            "ruleset_version": self.ruleset_version,
            "evidence_identifier": self.evidence_identifier,
            "original_value": self.original_value,
        }


@dataclass
class BuiltGraph:
    """The result of one graph build."""

    outcome: GraphOutcome
    nodes: list[GraphNode] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)
    #: Where each indicator node was observed, keyed by node key.
    evidence: dict[str, list[EvidenceLocation]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    #: The findings that contributed to the graph, sorted and hashed into the
    #: snapshot's input digest.
    input_digest: str = ""
    node_count: int = 0
    edge_count: int = 0


# ──────────────────────────────────────────────────────────────────────
# Indicator extraction from persisted findings
# ──────────────────────────────────────────────────────────────────────


def extract_indicators(finding: Finding) -> list[tuple[Indicator, EvidenceLocation]]:
    """The indicators a persisted finding actually carries.

    Extraction is conservative: it reads the shapes the integrated engines
    really emit — an ``AND``-guard-free ``EvidenceRef`` whose type and identifier
    the contract defines — and it refuses anything it does not recognise rather
    than guessing that a string is an indicator.

    ``source_location`` JSON is read only for the string/DOMAIN evidence types,
    where it names the member the value was found in.
    """
    extracted: list[tuple[Indicator, EvidenceLocation]] = []

    evidence_items = finding.evidence or []
    for item in evidence_items:
        if not isinstance(item, dict):
            continue
        evidence_type = str(item.get("type") or "").lower()
        identifier = str(item.get("identifier") or "").strip()
        raw_data = item.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        if not identifier:
            continue

        for indicator in _indicators_from_evidence(
            evidence_type=evidence_type,
            identifier=identifier,
            data=data,
        ):
            extracted.append((indicator, _evidence_location(finding, identifier=identifier)))

    return extracted


def _indicators_from_evidence(
    *,
    evidence_type: str,
    identifier: str,
    data: dict[str, Any],
) -> list[Indicator]:
    """The indicators one evidence item supports."""
    results: list[Indicator | None] = []

    if evidence_type == "url":
        results.append(normalize_url(identifier))
        # The host of a URL is a separate indicator: a URL-to-host relationship
        # is a relationship between two indicators, not a merge of them.
        host = normalize_url(identifier).attributes.get("host")
        if host:
            results.append(normalize_host(host))

    elif evidence_type == "domain":
        results.append(normalize_host(identifier))

    elif evidence_type in {"string", "manifest", "resource", "other"}:
        kind = str(data.get("kind") or "").lower()
        if kind == "url":
            results.append(normalize_url(identifier))
        elif kind == "domain":
            results.append(normalize_host(identifier))
        elif kind == "ipv4":
            results.append(normalize_ip(identifier))
        elif kind == "ipv6":
            results.append(normalize_ip(identifier))
        elif kind == "package":
            results.append(normalize_package_id(identifier, source="manifest"))
        elif kind == "path":
            from droidtrace_evidence.indicators import normalize_file_path

            results.append(normalize_file_path(identifier))
        # A string with no recognised kind is not an indicator: indexing every
        # string would make the graph noise.

    elif evidence_type == "certificate":
        subject_kind = str(data.get("subject_kind") or "certificate")
        algorithm = str(data.get("algorithm") or "sha256")
        results.append(
            normalize_certificate_fingerprint(
                identifier, algorithm=algorithm, subject_kind=subject_kind
            )
        )

    elif evidence_type == "package_metadata":
        results.append(normalize_package_id(identifier, source="manifest"))

    elif evidence_type == "runtime":
        # A runtime observation. The field names are the ones the Phase 08
        # trace schema defines (:class:`NormalizedEventObserved`), so a
        # recorded event is read as the schema wrote it and never remapped.
        hostname = data.get("network_hostname") or data.get("hostname")
        address = data.get("network_destination_ip") or data.get("ip")
        if hostname:
            results.append(_as_runtime(normalize_host(str(hostname))))
        if address:
            results.append(_as_runtime(normalize_ip(str(address))))

    return [indicator for indicator in results if indicator]


def _as_runtime(indicator: Indicator | None) -> Indicator | None:
    """Mark an indicator as observed at runtime.

    A hostname seen in a recorded trace and the same hostname in a static
    string are the same value but not the same evidence. The marker travels
    with the indicator so that a later comparison can keep them apart
    instead of merging a runtime observation into a static finding.
    """
    if indicator is None:
        return None
    indicator.attributes["origin"] = "runtime"
    return indicator


def _evidence_location(finding: Finding, *, identifier: str = "") -> EvidenceLocation:
    return EvidenceLocation(
        finding_id=finding.finding_id,
        engine_run_id=finding.engine_run_id,
        artifact_id=finding.artifact_id,
        artifact_sha256=finding.source_artifact_sha256,
        rule_id=finding.rule_id,
        engine=finding.engine,
        ruleset_version=finding.ruleset_version,
        evidence_identifier=identifier[:2048],
        original_value=identifier[:2048],
    )


# ──────────────────────────────────────────────────────────────────────
# Library and vulnerability indicators from engine reports
# ──────────────────────────────────────────────────────────────────────


def library_indicators_from_finding(finding: Finding) -> list[Indicator]:
    """Library coordinates a finding carries.

    The SCA adapter's raw report uses the Maven ``group``/``name``/``version``
    triple. A component without a version stays without one: the coordinate is
    recorded with its version state rather than a substituted version.
    """
    indicators: list[Indicator] = []
    for item in finding.evidence or []:
        if not isinstance(item, dict):
            continue
        raw_data = item.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        group = data.get("group")
        name = data.get("name")
        if not group or not name:
            continue
        version = data.get("version")
        state = str(data.get("version_state") or "").strip() or "unknown"
        indicators.append(
            normalize_library_coordinate(
                str(group),
                str(name),
                str(version) if version else None,
                purl=data.get("purl"),
                version_state=state,
            )
        )
    return indicators


def vulnerability_indicators_from_finding(finding: Finding) -> list[Indicator]:
    """Vulnerability references a finding carries, with their snapshot.

    Only an evidence item that *declares* an advisory reference contributes
    one. An arbitrary identifier is never treated as an advisory: the
    normalizer refuses what it cannot recognise, and treating a package name
    as a CVE would invent a vulnerability reference that no source gave.
    """
    indicators: list[Indicator] = []
    for item in finding.evidence or []:
        if not isinstance(item, dict):
            continue
        raw_data = item.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        reference = data.get("advisory_id") or data.get("cve")
        if not reference:
            continue
        snapshot = data.get("snapshot_id") or data.get("_snapshot_id")
        indicators.append(
            normalize_vulnerability_reference(
                str(reference), snapshot_id=str(snapshot) if snapshot else None
            )
        )
    return indicators


# ──────────────────────────────────────────────────────────────────────
# Graph construction
# ──────────────────────────────────────────────────────────────────────


async def load_case_findings(db: AsyncSession, case_id: UUID) -> list[Finding]:
    """Every persisted finding of a case, in a deterministic order.

    The order is (artifact digest, finding_id) — both stable columns — so the
    graph never depends on an incidental database ordering.
    """
    result = await db.execute(
        select(Finding)
        .join(AnalysisRun, Finding.analysis_run_id == AnalysisRun.id)
        .join(Artifact, Finding.artifact_id == Artifact.id)
        .where(Artifact.case_id == case_id)
        .order_by(
            Artifact.sha256,
            Finding.finding_id,
        )
    )
    return list(result.scalars().all())


async def load_case_analysis_runs(db: AsyncSession, case_id: UUID) -> list[AnalysisRun]:
    result = await db.execute(
        select(AnalysisRun)
        .where(AnalysisRun.case_id == case_id)
        .order_by(AnalysisRun.created_at, AnalysisRun.id)
    )
    return list(result.scalars().all())


async def load_case_artifacts(db: AsyncSession, case_id: UUID) -> list[Artifact]:
    result = await db.execute(
        select(Artifact).where(Artifact.case_id == case_id).order_by(Artifact.sha256, Artifact.id)
    )
    return list(result.scalars().all())


def compute_input_digest(findings: list[Finding]) -> str:
    """A digest over exactly which findings contributed to the graph.

    The identity of a finding is its engine run, its normalizer version and
    its finding_id, so a re-run of the same engine under a new normalizer
    produces a different input digest — and therefore a different snapshot.
    """
    material = "\n".join(
        f"{finding.engine_run_id}|{finding.normalizer_version}|{finding.finding_id}"
        for finding in sorted(findings, key=lambda item: (str(item.engine_run_id), item.finding_id))
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_graph(
    *,
    case_id: UUID,
    findings: list[Finding],
) -> BuiltGraph:
    """Build the graph of a case from its persisted findings.

    Pure and synchronous so that it can be tested without a database. The
    caller is responsible for loading the records and for persisting the
    result.

    Two passes, on purpose. The first collects every finding, analysis run and
    artifact the records name, and every indicator observation they carry. The
    second creates the shared-indicator edges, so that an edge between two
    findings can name *both* findings and *both* artifacts rather than only
    the records that happened to be seen first.
    """
    if not findings:
        return BuiltGraph(outcome=GraphOutcome.NO_SOURCE_DATA)

    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    evidence: dict[str, list[EvidenceLocation]] = {}
    warnings: list[str] = []

    # --- pass 1: the records, and what each finding carries --------------
    #: indicator digest -> (node key, node, observations)
    observed: dict[str, _IndicatorObservation] = {}
    #: artifact digest -> artifact node key
    artifact_keys: dict[str, str] = {}
    #: analysis run id -> analysis node key
    analysis_keys: dict[str, str] = {}
    finding_keys: dict[str, str] = {}

    for finding in findings:
        artifact_key = _artifact_node(nodes, case_id=case_id, finding=finding, keys=artifact_keys)
        analysis_key = _analysis_node(nodes, case_id=case_id, finding=finding, keys=analysis_keys)
        finding_key = _finding_node(nodes, case_id=case_id, finding=finding, keys=finding_keys)
        _add_edge(
            edges,
            GraphEdge(
                edge_type=EdgeType.ANALYSES,
                source_node_key=analysis_key,
                target_node_key=artifact_key,
                relationship_class=RelationshipClass.EXACT,
                match_method=MatchMethod.RECORD_REFERENCE,
                normalizer_version=GRAPH_NORMALIZER_VERSION,
                caveats=caveats_for(EdgeType.ANALYSES),
            ),
        )
        _add_edge(
            edges,
            GraphEdge(
                edge_type=EdgeType.SUPPORTED_BY,
                source_node_key=finding_key,
                target_node_key=analysis_key,
                relationship_class=RelationshipClass.EXACT,
                match_method=MatchMethod.RECORD_REFERENCE,
                normalizer_version=GRAPH_NORMALIZER_VERSION,
                supporting_finding_ids=(finding.finding_id,),
                supporting_artifact_sha256=(finding.source_artifact_sha256,),
                caveats=caveats_for(EdgeType.SUPPORTED_BY),
            ),
        )

        for indicator, location in _all_indicators(finding):
            _record_indicator(
                observed=observed,
                evidence=evidence,
                warnings=warnings,
                case_id=case_id,
                indicator=indicator,
                location=location,
                finding_key=finding_key,
                artifact_key=artifact_key,
            )

    # --- pass 2: the shared-indicator edges ------------------------------
    _add_same_artifact_hash_edges(nodes=nodes, edges=edges)

    for digest in sorted(observed):
        observation = observed[digest]
        nodes.setdefault(observation.node.node_key, observation.node)

        # The indicator was observed in each finding that carried it.
        for finding_key, finding_id in observation.finding_keys:
            _add_edge(
                edges,
                GraphEdge(
                    edge_type=EdgeType.OBSERVED_IN,
                    source_node_key=observation.node.node_key,
                    target_node_key=finding_key,
                    relationship_class=RelationshipClass.EXACT,
                    match_method=MatchMethod.RECORD_REFERENCE,
                    normalizer_version=GRAPH_NORMALIZER_VERSION,
                    supporting_finding_ids=(finding_id,),
                    supporting_artifact_sha256=tuple(sorted(observation.artifact_digests)),
                    caveats=caveats_for(EdgeType.OBSERVED_IN),
                ),
            )

        # Two or more observations of the same canonical value are related
        # by it: the edge names every finding and artifact that carries it.
        if len(observation.finding_keys) < 2:
            continue

        policy = annotate_indicator(
            observation.node.indicator_type or "",
            observation.node.attributes.get("canonical", ""),
            attributes=observation.node.attributes,
        )
        edge_type = _edge_type_for_indicator(observation.node.indicator_type)
        if edge_type is None:
            # The kind of indicator is not one the graph knows how to relate.
            # No edge is made: a wrongly named relationship is worse than an
            # absent one, and the indicator node still links to its findings.
            warnings.append(
                f"the indicator {observation.node.attributes.get('canonical', '')[:200]!r} "
                f"is of a kind the graph has no relationship type for; it was "
                f"not related to anything"
            )
            continue
        extra_caveats: tuple[str, ...] = ()
        policy_id = None
        policy_rationale = None
        if policy is not None:
            policy_id = policy.entry.policy_id
            policy_rationale = policy.entry.rationale
            extra_caveats = (
                f"this indicator is annotated as {policy.entry.deemphasis.value} by "
                f"local policy {policy.entry.policy_id}; the annotation records that "
                f"the indicator is widely shared and does not assert anything about "
                f"the applications that carry it",
            )

        # The edge relates the *subjects* that carry the indicator, not the
        # indicator node with itself. A self-loop would say only that a value
        # equals itself, which is not the claim the evidence supports.
        #
        # Two findings of one application do not make two applications share
        # an indicator, so a subject is an artifact: the same artifact seen
        # through two engines stays one subject. When only one artifact
        # carries the value there is no sharing to record, and the indicator
        # node still links to its findings through ``OBSERVED_IN``.
        subjects = list(zip(observation.subject_keys, observation.subject_digests, strict=True))
        if len(subjects) < 2:
            continue

        # The pairwise expansion of an indicator shared by N artifacts is
        # O(N²). For a widely shared indicator that mesh is also worthless: it
        # says that many applications share a common library, which the
        # reader could not have missed. Above the subject limit the relation
        # is therefore stated as a *spanning* relation — the first subject
        # relates to every other one — which is O(N) and keeps every subject
        # connected. The caveat on each edge says that the relation is
        # stated this way, so a reader never mistakes it for a complete
        # enumeration of the pairs.
        spanning = len(subjects) > MAX_SHARED_SUBJECTS
        if spanning:
            warnings.append(
                f"the indicator {observation.node.attributes.get('canonical', '')[:200]!r} "
                f"is carried by {len(subjects)} artifacts; the relationship "
                f"between them is stated as a spanning relation rather than "
                f"one edge for every pair, because the complete enumeration "
                f"is quadratic and says nothing the reader did not know"
            )
            pairs = [(subjects[0][0], subjects[0][1], other[0], other[1]) for other in subjects[1:]]
            extra_caveats = extra_caveats + (
                f"this indicator is carried by {len(subjects)} artifacts; the "
                f"relationship is stated as a spanning relation rather than one "
                f"edge for every pair, so two artifacts that are not directly "
                f"related here may still share the indicator",
            )
        else:
            pairs = [
                (source_key, source_digest, target_key, target_digest)
                for index, (source_key, source_digest) in enumerate(subjects)
                for target_key, target_digest in subjects[index + 1 :]
            ]

        for source_key, source_digest, target_key, target_digest in pairs:
            if len(edges) >= MAX_GRAPH_EDGES:
                # The build stops here rather than allocating without bound:
                # a graph that cannot be produced is reported as such, not
                # silently truncated.
                return BuiltGraph(
                    outcome=GraphOutcome.LIMIT_EXCEEDED,
                    warnings=[
                        f"the graph of this case exceeds the build limit of "
                        f"{MAX_GRAPH_EDGES} edges; it was not produced rather "
                        f"than silently truncated"
                    ],
                )
            _add_edge(
                edges,
                GraphEdge(
                    edge_type=edge_type,
                    source_node_key=source_key,
                    target_node_key=target_key,
                    relationship_class=RelationshipClass.EXACT,
                    match_method=MatchMethod.CANONICAL_VALUE_EQUALITY,
                    normalizer_version=GRAPH_NORMALIZER_VERSION,
                    supporting_finding_ids=tuple(
                        sorted(finding_id for _, finding_id in observation.finding_keys)
                    ),
                    supporting_artifact_sha256=tuple(sorted({source_digest, target_digest})),
                    policy_id=policy_id,
                    policy_rationale=policy_rationale,
                    caveats=caveats_for(edge_type, extra_caveats),
                ),
            )

    if len(nodes) > MAX_GRAPH_NODES or len(edges) > MAX_GRAPH_EDGES:
        return BuiltGraph(
            outcome=GraphOutcome.LIMIT_EXCEEDED,
            warnings=[
                f"the graph of this case exceeds the build limits "
                f"({MAX_GRAPH_NODES} nodes, {MAX_GRAPH_EDGES} edges); it was not "
                f"produced rather than silently truncated"
            ],
        )

    return BuiltGraph(
        outcome=GraphOutcome.SUCCEEDED,
        nodes=sorted(nodes.values(), key=lambda node: node.node_key),
        edges=sorted(edges.values(), key=lambda edge: edge.edge_key),
        evidence=evidence,
        warnings=warnings,
        input_digest=compute_input_digest(findings),
        node_count=len(nodes),
        edge_count=len(edges),
    )


@dataclass
class _IndicatorObservation:
    """One canonical indicator and every finding that carried it."""

    node: GraphNode
    #: (finding node key, finding id), sorted for determinism.
    finding_keys: list[tuple[str, str]] = field(default_factory=list)
    artifact_digests: set[str] = field(default_factory=set)
    #: The distinct subjects that carried the indicator. A subject is one
    #: artifact of the case; the same artifact seen through two findings is
    #: one subject, because two findings of one application do not make two
    #: applications share an indicator.
    subject_keys: list[str] = field(default_factory=list)
    #: The artifact digest of each subject, aligned with ``subject_keys``.
    subject_digests: list[str] = field(default_factory=list)


def _all_indicators(
    finding: Finding,
) -> list[tuple[Indicator, EvidenceLocation]]:
    """Every indicator a finding carries, from every source the API stores.

    The same value seen through two routes is one observation, not two: the
    package identifier is available both as a ``package_metadata`` evidence
    item and as the manifest's declared package, and counting it twice would
    make a single finding look like corroboration.
    """
    collected: list[tuple[Indicator, EvidenceLocation]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(indicator: Indicator, location: EvidenceLocation) -> None:
        identity = (
            indicator.indicator_type.value,
            indicator.canonical or indicator.original,
            location.finding_id,
        )
        if identity in seen:
            return
        seen.add(identity)
        collected.append((indicator, location))

    for indicator, location in extract_indicators(finding):
        _add(indicator, location)
    for indicator in library_indicators_from_finding(finding):
        _add(indicator, _evidence_location(finding, identifier=indicator.original))
    for indicator in vulnerability_indicators_from_finding(finding):
        _add(indicator, _evidence_location(finding, identifier=indicator.original))
    package = _declared_package(finding)
    if package is not None:
        _add(package, _evidence_location(finding, identifier=package.original))
    rule = normalize_rule_identity(
        finding.engine,
        finding.rule_id,
        ruleset_version=finding.ruleset_version,
    )
    if rule.valid:
        _add(rule, _evidence_location(finding, identifier=rule.original))
    return collected


def _record_indicator(
    *,
    observed: dict[str, _IndicatorObservation],
    evidence: dict[str, list[EvidenceLocation]],
    warnings: list[str],
    case_id: UUID,
    indicator: Indicator,
    location: EvidenceLocation,
    finding_key: str,
    artifact_key: str,
) -> None:
    """Record one indicator observation."""
    if not indicator.valid:
        warnings.append(
            f"an indicator observed in finding {location.finding_id} could not be "
            f"normalized: {'; '.join(indicator.validation_errors) or 'no reason given'}"
        )
        return

    node = GraphNode(
        node_type=NodeType.INDICATOR,
        label=indicator.canonical[:400],
        case_id=case_id,
        artifact_id=location.artifact_id,
        analysis_run_id=None,
        engine_run_id=location.engine_run_id,
        finding_id=location.finding_id,
        indicator_type=indicator.indicator_type.value,
        indicator_digest=indicator.digest,
        attributes={
            "canonical": indicator.canonical,
            "original": indicator.original,
            "normalization_method": indicator.normalization_method.value,
            "normalizer_version": indicator.normalizer_version,
            **indicator.attributes,
        },
    )
    entry = observed.setdefault(indicator.digest, _IndicatorObservation(node=node))
    pair = (finding_key, location.finding_id)
    if pair not in entry.finding_keys:
        entry.finding_keys.append(pair)
    entry.artifact_digests.add(location.artifact_sha256)
    if artifact_key not in entry.subject_keys:
        entry.subject_keys.append(artifact_key)
        entry.subject_digests.append(location.artifact_sha256)
    evidence.setdefault(entry.node.node_key, [])
    if location not in evidence[entry.node.node_key]:
        evidence[entry.node.node_key].append(location)


def _declared_package(finding: Finding) -> Indicator | None:
    """The package identifier a finding's manifest evidence declares."""
    for item in finding.evidence or []:
        if not isinstance(item, dict):
            continue
        raw_data = item.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        package = data.get("package")
        if package:
            return normalize_package_id(str(package), source="manifest")
    return None


def _artifact_node(
    nodes: dict[str, GraphNode],
    *,
    case_id: UUID,
    finding: Finding,
    keys: dict[str, str],
) -> str:
    """The node for the artifact record a finding came from.

    The node is keyed by the artifact *record*, not by its digest: two
    separate artifact records may carry the same bytes, and collapsing them
    would lose the second record's identity. The relation between artifacts
    that share a digest is expressed as an explicit ``SAME_ARTIFACT_HASH``
    edge instead of being implied by node identity.
    """
    digest = finding.source_artifact_sha256
    identity = str(finding.artifact_id) if finding.artifact_id else f"digest:{digest}"
    if identity in keys:
        return keys[identity]
    node = GraphNode(
        node_type=NodeType.ARTIFACT,
        label=f"artifact {digest[:12]}",
        case_id=case_id,
        artifact_id=finding.artifact_id,
        attributes={"sha256": digest},
    )
    keys[identity] = node.node_key
    nodes[node.node_key] = node
    return node.node_key


def _analysis_node(
    nodes: dict[str, GraphNode],
    *,
    case_id: UUID,
    finding: Finding,
    keys: dict[str, str],
) -> str:
    run_id = str(finding.analysis_run_id)
    if run_id in keys:
        return keys[run_id]
    node = GraphNode(
        node_type=NodeType.ANALYSIS_RUN,
        label=f"analysis run {run_id[:8]}",
        case_id=case_id,
        analysis_run_id=finding.analysis_run_id,
        artifact_id=finding.artifact_id,
        attributes={"status": "recorded"},
    )
    keys[run_id] = node.node_key
    nodes[node.node_key] = node
    return node.node_key


def _finding_node(
    nodes: dict[str, GraphNode],
    *,
    case_id: UUID,
    finding: Finding,
    keys: dict[str, str],
) -> str:
    node = GraphNode(
        node_type=NodeType.FINDING,
        label=finding.title[:200],
        case_id=case_id,
        artifact_id=finding.artifact_id,
        analysis_run_id=finding.analysis_run_id,
        engine_run_id=finding.engine_run_id,
        finding_id=finding.finding_id,
        attributes={
            "rule_id": finding.rule_id,
            "engine": finding.engine,
            "ruleset_version": finding.ruleset_version,
            "severity": finding.severity,
            "evidence_classification": finding.evidence_classification,
        },
    )
    keys[finding.finding_id] = node.node_key
    nodes[node.node_key] = node
    return node.node_key


def _edge_type_for_indicator(indicator_type: str | None) -> EdgeType | None:
    """The precise edge type a shared indicator of this kind creates.

    ``None`` means the kind of indicator is not one the graph knows how to
    relate. It is not defaulted to a guess: an indicator of an unknown kind
    produces no cross-subject edge, because a wrongly named relationship is
    worse than an absent one.
    """
    return _INDICATOR_EDGE_TYPES.get(str(indicator_type or ""))


#: Which edge type a shared indicator of each kind produces.
_INDICATOR_EDGE_TYPES: dict[str, EdgeType] = {
    IndicatorType.ARTIFACT_HASH.value: EdgeType.SAME_ARTIFACT_HASH,
    IndicatorType.PACKAGE_ID.value: EdgeType.SAME_PACKAGE_ID,
    IndicatorType.CERTIFICATE_FINGERPRINT.value: EdgeType.SAME_CERTIFICATE_FINGERPRINT,
    IndicatorType.PUBLIC_KEY_FINGERPRINT.value: EdgeType.SAME_CERTIFICATE_FINGERPRINT,
    IndicatorType.DOMAIN.value: EdgeType.SAME_NETWORK_INDICATOR,
    IndicatorType.SUBDOMAIN.value: EdgeType.SAME_NETWORK_INDICATOR,
    IndicatorType.IPV4.value: EdgeType.SAME_NETWORK_INDICATOR,
    IndicatorType.IPV6.value: EdgeType.SAME_NETWORK_INDICATOR,
    IndicatorType.URL.value: EdgeType.SAME_NETWORK_INDICATOR,
    IndicatorType.LIBRARY_COORDINATE.value: EdgeType.SAME_LIBRARY_COORDINATE,
    IndicatorType.VULNERABILITY_REFERENCE.value: EdgeType.SAME_VULNERABILITY_REFERENCE,
    IndicatorType.RULE_IDENTITY.value: EdgeType.SAME_FINDING_IDENTITY,
    IndicatorType.FILE_PATH.value: EdgeType.SAME_FILE_PATH,
}


def _add_same_artifact_hash_edges(
    *,
    nodes: dict[str, GraphNode],
    edges: dict[str, GraphEdge],
) -> None:
    """Relate artifacts that carry the same bytes.

    Two artifact records with the same SHA-256 are the same file, and the
    relation is exact: it is a statement about the bytes, not a guess. The
    edge is still recorded rather than left implicit, because the graph is
    read one edge at a time and a reader must be able to see why the two
    artifacts are related.
    """
    by_digest: dict[str, list[str]] = {}
    for node_key, node in nodes.items():
        if node.node_type != NodeType.ARTIFACT:
            continue
        digest = str(node.attributes.get("sha256", ""))
        if not digest:
            continue
        by_digest.setdefault(digest, []).append(node_key)

    for digest, node_keys in sorted(by_digest.items()):
        if len(node_keys) < 2:
            continue
        ordered = sorted(node_keys)
        for index, source_key in enumerate(ordered):
            for target_key in ordered[index + 1 :]:
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_type=EdgeType.SAME_ARTIFACT_HASH,
                        source_node_key=source_key,
                        target_node_key=target_key,
                        relationship_class=RelationshipClass.EXACT,
                        match_method=MatchMethod.DIGEST_EQUALITY,
                        normalizer_version=GRAPH_NORMALIZER_VERSION,
                        supporting_artifact_sha256=(digest,),
                        caveats=caveats_for(EdgeType.SAME_ARTIFACT_HASH),
                    ),
                )


def _add_edge(edges: dict[str, GraphEdge], edge: GraphEdge) -> None:
    """Record an edge, deduplicated by its identity."""
    if edge.relationship_class is RelationshipClass.EXACT:
        assert (
            edge.edge_type in EXACT_EDGE_TYPES
        ), f"{edge.edge_type.value} is declared exact but is not an exact relation"
    edges.setdefault(edge.edge_key, edge)


__all__ = [
    "GRAPH_NORMALIZER_VERSION",
    "GRAPH_SCHEMA_VERSION",
    "BuiltGraph",
    "EvidenceLocation",
    "GraphOutcome",
    "build_graph",
    "compute_input_digest",
    "extract_indicators",
    "library_indicators_from_finding",
    "load_case_analysis_runs",
    "load_case_artifacts",
    "load_case_findings",
    "vulnerability_indicators_from_finding",
]


# ──────────────────────────────────────────────────────────────────────
# Persistence: a graph is a snapshot, never source data
# ──────────────────────────────────────────────────────────────────────


async def save_graph_snapshot(
    db: AsyncSession,
    *,
    case_id: UUID,
    built: BuiltGraph,
    created_by: str,
) -> GraphSnapshot:
    """Store the built graph as the snapshot its identity names.

    The snapshot's identity is (case, schema version, normalizer version,
    policy digest, input digest). A rebuild over the same inputs refreshes the
    same snapshot; a rebuild under a changed normalizer or policy writes a
    *new* one, so a previous conclusion is never overwritten.
    """
    digest = policy_digest()
    existing = await _find_snapshot(
        db,
        case_id=case_id,
        graph_schema_version=GRAPH_SCHEMA_VERSION,
        indicator_normalizer_version=GRAPH_NORMALIZER_VERSION,
        policy_digest=digest,
        input_digest=built.input_digest,
    )

    if existing is not None:
        # A refresh replaces the snapshot's rows. Updating only the counters
        # would leave the stored nodes and edges describing a different
        # graph than the counters claim, and the reader would have no way to
        # tell.
        await db.execute(delete(GraphNodeRow).where(GraphNodeRow.snapshot_id == existing.id))
        await db.execute(delete(GraphEdgeRow).where(GraphEdgeRow.snapshot_id == existing.id))
        existing.node_count = built.node_count
        existing.edge_count = built.edge_count
        existing.warnings = list(built.warnings)
        existing.last_refreshed_at = datetime.now(UTC)
        await db.flush()
        snapshot = existing
    else:
        snapshot = GraphSnapshot(
            case_id=case_id,
            graph_schema_version=GRAPH_SCHEMA_VERSION,
            indicator_normalizer_version=GRAPH_NORMALIZER_VERSION,
            input_digest=built.input_digest,
            node_count=built.node_count,
            edge_count=built.edge_count,
            warnings=list(built.warnings),
            created_by=created_by,
            policy_digest=digest,
        )
        db.add(snapshot)
        await db.flush()

    for node in built.nodes:
        db.add(
            GraphNodeRow(
                snapshot_id=snapshot.id,
                case_id=case_id,
                node_type=node.node_type.value,
                artifact_id=node.artifact_id,
                analysis_run_id=node.analysis_run_id,
                engine_run_id=node.engine_run_id,
                finding_id=node.finding_id,
                indicator_type=node.indicator_type,
                indicator_digest=node.indicator_digest,
                label=node.label,
                attributes=dict(node.attributes),
                evidence=[location.to_dict() for location in built.evidence.get(node.node_key, [])],
                node_key=node.node_key,
            )
        )
    for edge in built.edges:
        db.add(
            GraphEdgeRow(
                snapshot_id=snapshot.id,
                case_id=case_id,
                edge_type=edge.edge_type.value,
                relationship_class=edge.relationship_class.value,
                match_method=edge.match_method.value,
                normalizer_version=edge.normalizer_version,
                source_node_key=edge.source_node_key,
                target_node_key=edge.target_node_key,
                supporting_finding_ids=list(edge.supporting_finding_ids),
                supporting_artifact_sha256=list(edge.supporting_artifact_sha256),
                policy_id=edge.policy_id,
                policy_rationale=edge.policy_rationale,
                caveats=list(edge.caveats),
                edge_key=edge.edge_key,
            )
        )
    await db.flush()
    return snapshot


async def _find_snapshot(
    db: AsyncSession,
    *,
    case_id: UUID,
    graph_schema_version: str,
    indicator_normalizer_version: str,
    policy_digest: str,
    input_digest: str,
) -> GraphSnapshot | None:
    """The snapshot with exactly this identity, when one exists.

    The policy digest is part of the identity and is matched in the query
    itself, not filtered afterwards: a snapshot built under a different
    policy is a different conclusion, and the database constraint says so.
    """
    result = await db.execute(
        select(GraphSnapshot).where(
            GraphSnapshot.case_id == case_id,
            GraphSnapshot.graph_schema_version == graph_schema_version,
            GraphSnapshot.indicator_normalizer_version == indicator_normalizer_version,
            GraphSnapshot.policy_digest == policy_digest,
            GraphSnapshot.input_digest == input_digest,
        )
    )
    return result.scalars().first()


async def list_graph_nodes(
    db: AsyncSession,
    *,
    case_id: UUID,
    snapshot_id: UUID | None = None,
    node_type: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[list[GraphNodeRow], int]:
    """The nodes of a case's latest snapshot, in a deterministic order."""
    snapshot = await latest_snapshot(db, case_id=case_id, snapshot_id=snapshot_id)
    if snapshot is None:
        return [], 0
    stmt = select(GraphNodeRow).where(GraphNodeRow.snapshot_id == snapshot.id)
    if node_type:
        stmt = stmt.where(GraphNodeRow.node_type == node_type)
    total = await _count(db, stmt)
    stmt = stmt.order_by(GraphNodeRow.node_key).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all()), total


async def list_graph_edges(
    db: AsyncSession,
    *,
    case_id: UUID,
    snapshot_id: UUID | None = None,
    edge_type: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[list[GraphEdgeRow], int]:
    """The edges of a case's latest snapshot, in a deterministic order."""
    snapshot = await latest_snapshot(db, case_id=case_id, snapshot_id=snapshot_id)
    if snapshot is None:
        return [], 0
    stmt = select(GraphEdgeRow).where(GraphEdgeRow.snapshot_id == snapshot.id)
    if edge_type:
        stmt = stmt.where(GraphEdgeRow.edge_type == edge_type)
    total = await _count(db, stmt)
    stmt = stmt.order_by(GraphEdgeRow.edge_key).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all()), total


async def latest_snapshot(
    db: AsyncSession,
    *,
    case_id: UUID,
    snapshot_id: UUID | None = None,
) -> GraphSnapshot | None:
    """The newest snapshot of a case, or one exact snapshot by id.

    Ordered by creation time and then by id, both stable columns, so the
    result never depends on an incidental database ordering.
    """
    stmt = select(GraphSnapshot).where(GraphSnapshot.case_id == case_id)
    if snapshot_id is not None:
        stmt = stmt.where(GraphSnapshot.id == snapshot_id)
    stmt = stmt.order_by(GraphSnapshot.created_at.desc(), GraphSnapshot.id.desc()).limit(1)
    result = await db.execute(stmt)
    return result.scalars().first()


async def _count(db: AsyncSession, stmt: Select[Any]) -> int:
    """The number of rows a statement would return, without fetching them."""
    from sqlalchemy import func

    count_stmt = select(func.count()).select_from(stmt.subquery())
    result = await db.execute(count_stmt)
    return int(result.scalar() or 0)


async def build_and_store_case_graph(
    db: AsyncSession,
    *,
    case_id: UUID,
    created_by: str,
) -> tuple[GraphSnapshot, BuiltGraph]:
    """Load a case's findings, build the graph and store the snapshot."""
    findings = await load_case_findings(db, case_id)
    built = build_graph(case_id=case_id, findings=findings)
    if built.outcome is not GraphOutcome.SUCCEEDED:
        from droidtrace.services.errors import OperationConflictError

        raise OperationConflictError(
            f"no evidence graph could be produced for case {case_id} " f"({built.outcome.value})"
        )
    snapshot = await save_graph_snapshot(db, case_id=case_id, built=built, created_by=created_by)
    return snapshot, built


__all__ += [
    "GraphNodeRow",
    "GraphSnapshot",
    "build_and_store_case_graph",
    "latest_snapshot",
    "list_graph_edges",
    "list_graph_nodes",
    "save_graph_snapshot",
]
