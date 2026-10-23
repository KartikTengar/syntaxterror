"""The evidence graph contract: nodes, edges, and exact relationships.

The graph answers one question: *what evidence relates to what other evidence,
by which method, and with what limits?*

Its rules:

1. **A node never carries a payload.** Every node names the artifact, the
   analysis run, the engine run or the finding that owns its data. The graph
   can be deleted and rebuilt from those records without ever touching them.

2. **An edge states its type, not just that two nodes are "related".** A
   shared canonical value, a shared certificate fingerprint, a derived
   artifact's parent, a finding's supporting evidence: each has its own edge
   type, because each means something different.

3. **Exact and heuristic are separate.** An ``exact`` edge says two canonical
   values are identical. A ``heuristic`` edge says something weaker and names
   what it does not establish. A heuristic edge never borrows an exact edge's
   meaning.

4. **A limited relation says so.** An edge whose meaning is limited carries a
   caveat, in the vocabulary the dossier defines, so that a shared domain is
   never silently presented as shared authorship.

What the graph must never do is turn *connected components* into a malware
campaign. That conclusion is a separate analytical act with its own evidence
bar, and it is not produced here (dossier §6: "Do not equate connected graph
components with a malware campaign").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import UUID


class GraphSchemaVersion(str, Enum):
    """The version of this graph schema.

    A change in the node or edge vocabulary is a new schema version, so a
    graph built under one version is never silently re-read as another.
    """

    V1 = "1.0"


class NodeType(str, Enum):
    """What kind of thing a node is.

    The type is part of the node's identity: two nodes of different types are
    different nodes even when they reference the same underlying record.
    """

    ARTIFACT = "artifact"
    DERIVED_ARTIFACT = "derived_artifact"
    ANALYSIS_RUN = "analysis_run"
    FINDING = "finding"
    INDICATOR = "indicator"
    LIBRARY = "library"
    DYNAMIC_TRACE = "dynamic_trace"
    COMPARISON = "comparison"


class EdgeType(str, Enum):
    """A precise relationship between two nodes.

    The values are deliberately specific. ``related_to`` is not one of them:
    if a relation cannot be named precisely, the honest answer is to omit the
    edge rather than to make one up.
    """

    # ── identity ──────────────────────────────────────────────────────
    #: Two records with the same artifact SHA-256: identical file content,
    #: subject to the hash algorithm's integrity assumptions.
    SAME_ARTIFACT_HASH = "same_artifact_hash"
    #: The same canonical package identifier, declared by both artifacts.
    SAME_PACKAGE_ID = "same_package_id"
    #: The same certificate fingerprint: the same signing certificate.
    SAME_CERTIFICATE_FINGERPRINT = "same_certificate_fingerprint"
    #: The same canonical hostname, URL or IP literal.
    SAME_NETWORK_INDICATOR = "same_network_indicator"
    #: The same library coordinate and version.
    SAME_LIBRARY_COORDINATE = "same_library_coordinate"
    #: The same vulnerability reference, matched under the same snapshot.
    SAME_VULNERABILITY_REFERENCE = "same_vulnerability_reference"
    #: The same normalized finding identity (engine namespace, rule, ruleset).
    SAME_FINDING_IDENTITY = "same_finding_identity"
    #: The same file path inside both artifacts. This says the two
    #: applications contain a file at the same path; it says nothing about
    #: the file's content, and it is a weak signal on its own because
    #: standard archive members appear in every application.
    SAME_FILE_PATH = "same_file_path"

    # ── containment ───────────────────────────────────────────────────
    #: A derived artifact came from this parent, by a recorded transform.
    DERIVED_FROM = "derived_from"
    #: An analysis run examined this artifact. The run did not produce the
    #: artifact: it read it. The edge records what was examined, not what
    #: was created.
    ANALYSES = "analyses"
    #: A finding is supported by this evidence record.
    SUPPORTED_BY = "supported_by"
    #: An indicator was observed in this finding.
    OBSERVED_IN = "observed_in"
    #: A dynamic event belongs to this trace or capture run.
    BELONGS_TO_TRACE = "belongs_to_trace"
    #: A static indicator and a dynamic observation of the same value.
    CORROBORATED_BY_RUNTIME = "corroborated_by_runtime"


class RelationshipClass(str, Enum):
    """Whether an edge is an exact relationship or a weaker one.

    ``EXACT`` means the two canonical values are identical by construction.
    ``HEURISTIC`` means the relationship is asserted by a rule that does not
    prove identity; every heuristic edge carries a caveat saying what it does
    not establish.
    """

    EXACT = "exact"
    HEURISTIC = "heuristic"


class MatchMethod(str, Enum):
    """How the endpoint values were compared."""

    DIGEST_EQUALITY = "digest_equality"
    CANONICAL_VALUE_EQUALITY = "canonical_value_equality"
    RECORD_REFERENCE = "record_reference"
    CONFIGURED_RELATION = "configured_relation"


@dataclass(frozen=True)
class GraphNode:
    """One node.

    ``node_key`` is the deterministic identity of the node inside a snapshot.
    It is derived from the node type and the records the node names, so the
    same records always produce the same key.
    """

    node_type: NodeType
    label: str
    case_id: UUID
    artifact_id: UUID | None = None
    analysis_run_id: UUID | None = None
    engine_run_id: UUID | None = None
    finding_id: str | None = None
    indicator_type: str | None = None
    indicator_digest: str | None = None
    #: Extra, type-specific context that is *not* the node's identity: the
    #: origin of a dynamic trace, the version state of a library, and so on.
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def node_key(self) -> str:
        """The deterministic identity of this node."""
        from droidtrace_evidence.fingerprint import FingerprintInput, compute_fingerprint

        material = "|".join(
            part
            for part in (
                self.node_type.value,
                self.indicator_digest or "",
                self.finding_id or "",
                str(self.artifact_id) if self.artifact_id else "",
                str(self.analysis_run_id) if self.analysis_run_id else "",
                str(self.engine_run_id) if self.engine_run_id else "",
                self.indicator_type or "",
            )
        )
        return compute_fingerprint(
            FingerprintInput(
                rule_id="droidtrace-graph-node",
                subject_sha256=material,
                issue_key=self.node_type.value,
            )
        )


@dataclass(frozen=True)
class GraphEdge:
    """One typed relationship between two nodes.

    An edge carries the method that produced it, the normalizer version it was
    produced under, and — for a relation whose meaning is limited — an explicit
    caveat. ``supporting_finding_ids`` and ``supporting_artifact_sha256`` name
    the records that back the relation; the edge resolves to them through the
    graph service.
    """

    edge_type: EdgeType
    source_node_key: str
    target_node_key: str
    relationship_class: RelationshipClass
    match_method: MatchMethod
    normalizer_version: str
    supporting_finding_ids: tuple[str, ...] = ()
    supporting_artifact_sha256: tuple[str, ...] = ()
    #: Set when a local common-infrastructure policy annotated this edge.
    policy_id: str | None = None
    policy_rationale: str | None = None
    #: What the relation does not establish. Never empty for a relation whose
    #: meaning is limited.
    caveats: tuple[str, ...] = ()

    @property
    def edge_key(self) -> str:
        """The deterministic identity of this edge."""
        from droidtrace_evidence.fingerprint import FingerprintInput, compute_fingerprint

        material = "|".join(
            (
                self.edge_type.value,
                self.relationship_class.value,
                self.source_node_key,
                self.target_node_key,
                self.match_method.value,
            )
        )
        return compute_fingerprint(
            FingerprintInput(
                rule_id="droidtrace-graph-edge",
                subject_sha256=material,
                issue_key=self.edge_type.value,
            )
        )

    @property
    def is_exact(self) -> bool:
        return self.relationship_class is RelationshipClass.EXACT


#: The caveats that ship with each edge type. A caveat is not optional for a
#: relation whose meaning is limited, and these are the ones the dossier
#: names explicitly.
CAVEATS: dict[EdgeType, tuple[str, ...]] = {
    EdgeType.SAME_ARTIFACT_HASH: (
        "identical content, subject to the hash algorithm's collision resistance",
    ),
    EdgeType.SAME_PACKAGE_ID: (
        "the same declared or reported package identifier; it does not establish "
        "shared authorship, publisher identity, or a common malware family",
    ),
    EdgeType.SAME_CERTIFICATE_FINGERPRINT: (
        "the same signing certificate; a shared signing certificate is not by "
        "itself proof of common authorship, and a debug certificate is a weak, "
        "common signal",
    ),
    EdgeType.SAME_NETWORK_INDICATOR: (
        "the same observed indicator; a shared domain or address may be shared "
        "infrastructure and does not establish common control, authorship, or "
        "maliciousness",
    ),
    EdgeType.SAME_LIBRARY_COORDINATE: (
        "the same library component and version; a shared component is a common "
        "development choice and is not evidence of common behaviour",
    ),
    EdgeType.SAME_VULNERABILITY_REFERENCE: (
        "the same advisory reference matched under the recorded snapshot; a "
        "changed advisory snapshot can change this match without any software "
        "change",
    ),
    EdgeType.SAME_FILE_PATH: (
        "the same file path exists in both artifacts; the file's content was "
        "not compared, and standard archive members are present in almost "
        "every application, so this is a weak signal on its own",
    ),
    EdgeType.SAME_FINDING_IDENTITY: (
        "the same engine namespace, rule and ruleset version; two findings with "
        "the same rule name but different namespaces or versions are not the "
        "same finding",
    ),
    EdgeType.DERIVED_FROM: ("the parent produced this artifact through the recorded transform",),
    EdgeType.ANALYSES: (
        "this analysis run examined the artifact; the run read the artifact "
        "and did not produce it",
    ),
    EdgeType.SUPPORTED_BY: (
        "this evidence record is one input to the finding; the finding is not "
        "stronger than its weakest supporting record",
    ),
    EdgeType.OBSERVED_IN: (
        "the indicator was observed in this finding; the observation is one "
        "occurrence, and a second occurrence is a second observation, not a "
        "confirmation",
    ),
    EdgeType.BELONGS_TO_TRACE: (
        "the event came from this recorded trace; an imported or synthetic trace "
        "is not an observation of the application running on a real device",
    ),
    EdgeType.CORROBORATED_BY_RUNTIME: (
        "a static indicator and a recorded runtime observation of the same "
        "value; correlation is not causation, and a temporal relationship is "
        "not proof that one event caused another",
    ),
}


#: The edge types that are, by construction, exact relationships.
EXACT_EDGE_TYPES: frozenset[EdgeType] = frozenset(
    {
        EdgeType.SAME_ARTIFACT_HASH,
        EdgeType.SAME_PACKAGE_ID,
        EdgeType.SAME_CERTIFICATE_FINGERPRINT,
        EdgeType.SAME_NETWORK_INDICATOR,
        EdgeType.SAME_LIBRARY_COORDINATE,
        EdgeType.SAME_VULNERABILITY_REFERENCE,
        EdgeType.SAME_FINDING_IDENTITY,
        EdgeType.SAME_FILE_PATH,
        EdgeType.ANALYSES,
        EdgeType.DERIVED_FROM,
        EdgeType.SUPPORTED_BY,
        EdgeType.OBSERVED_IN,
        EdgeType.BELONGS_TO_TRACE,
    }
)


def caveats_for(edge_type: EdgeType, extra: tuple[str, ...] = ()) -> tuple[str, ...]:
    """The caveats of an edge type, plus any caller-supplied ones."""
    combined = list(CAVEATS.get(edge_type, ()))
    for caveat in extra:
        if caveat not in combined:
            combined.append(caveat)
    return tuple(combined)


__all__ = [
    "CAVEATS",
    "EXACT_EDGE_TYPES",
    "EdgeType",
    "GraphEdge",
    "GraphNode",
    "GraphSchemaVersion",
    "MatchMethod",
    "NodeType",
    "RelationshipClass",
    "caveats_for",
]
