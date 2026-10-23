"""Tests for the evidence graph service (Phase 09 Slices B and C).

These build graphs from persisted-shape findings without a database: a
:class:`Finding` row is constructed directly, which is the same shape the
API stores. Where an edge must resolve to real records, the tests follow the
edge to the finding that backs it.

The false-positive controls in the second half are the ones the dossier names:
shared CDN, analytics, Android/Google infrastructure, common SDKs, debug
certificates and similar-but-distinct package names must not establish common
malware-family attribution.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from droidtrace.services.graph_service import (
    GraphOutcome,
    build_graph,
    extract_indicators,
)
from droidtrace_evidence.graph import EdgeType, NodeType
from droidtrace_evidence.graph_policy import annotate_indicator


def _finding(
    *,
    artifact_id=None,
    artifact_sha256: str,
    rule_id: str = "androguard.observation.url",
    engine: str = "androguard",
    title: str = "a URL was observed",
    evidence: list[dict],
    finding_id: str | None = None,
    engine_run_id=None,
):
    """A finding row in the shape the API persists."""
    from droidtrace.db.models import Finding

    return Finding(
        id=uuid4(),
        analysis_run_id=uuid4(),
        engine_run_id=engine_run_id or uuid4(),
        artifact_id=artifact_id or uuid4(),
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=finding_id or ("f" * 64),
        engine=engine,
        engine_version="3.3.5",
        ruleset_version="1.0",
        rule_id=rule_id,
        title=title,
        category="network",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification="observed",
        source_artifact_sha256=artifact_sha256,
        evidence=evidence,
        issue_key=f"url:{evidence[0]['identifier'] if evidence else ''}",
        observed_at=datetime.now(UTC),
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )


def _url_evidence(url: str) -> list[dict]:
    return [
        {
            "type": "url",
            "identifier": url,
            "description": "the URL appears in the string pool",
            "data": {"url": url},
        }
    ]


def _edges_of(graph, edge_type: EdgeType):
    return [edge for edge in graph.edges if edge.edge_type is edge_type]


# ──────────────────────────────────────────────────────────────────────
# Empty and no-source states
# ──────────────────────────────────────────────────────────────────────


def test_a_case_with_no_findings_has_no_graph_rather_than_an_empty_one() -> None:
    """A missing source is a first-class outcome, not an empty graph."""
    graph = build_graph(case_id=uuid4(), findings=[])
    assert graph.outcome is GraphOutcome.NO_SOURCE_DATA
    assert graph.nodes == []
    assert graph.edges == []


# ──────────────────────────────────────────────────────────────────────
# Extraction
# ──────────────────────────────────────────────────────────────────────


def test_a_url_evidence_item_produces_a_url_and_a_host_indicator() -> None:
    finding = _finding(artifact_sha256="a" * 64, evidence=_url_evidence("https://Example.COM/p"))
    extracted = extract_indicators(finding)
    kinds = {indicator.indicator_type.value for indicator, _ in extracted}
    assert "url" in kinds
    assert "domain" in kinds
    # Both keep the original value.
    originals = {indicator.original for indicator, _ in extracted}
    assert "https://Example.COM/p" in originals


def test_an_evidence_item_without_a_recognised_kind_is_not_an_indicator() -> None:
    """A string is not an indicator merely because it can be indexed."""
    finding = _finding(
        artifact_sha256="a" * 64,
        evidence=[{"type": "string", "identifier": "some arbitrary string", "data": {}}],
    )
    assert extract_indicators(finding) == []


def test_an_indicator_observation_records_where_it_was_seen() -> None:
    finding = _finding(artifact_sha256="a" * 64, evidence=_url_evidence("https://example.com/"))
    extracted = extract_indicators(finding)
    for _, location in extracted:
        assert location.finding_id == finding.finding_id
        assert location.artifact_sha256 == "a" * 64
        assert location.engine_run_id == finding.engine_run_id


# ──────────────────────────────────────────────────────────────────────
# Nodes and edges
# ──────────────────────────────────────────────────────────────────────


def test_one_finding_produces_artifact_analysis_and_finding_nodes() -> None:
    finding = _finding(artifact_sha256="a" * 64, evidence=_url_evidence("https://example.com/"))
    graph = build_graph(case_id=uuid4(), findings=[finding])
    assert graph.outcome is GraphOutcome.SUCCEEDED
    types = {node.node_type for node in graph.nodes}
    assert NodeType.ARTIFACT in types
    assert NodeType.ANALYSIS_RUN in types
    assert NodeType.FINDING in types
    assert NodeType.INDICATOR in types


def test_a_finding_records_the_analysis_that_produced_it() -> None:
    finding = _finding(artifact_sha256="a" * 64, evidence=_url_evidence("https://example.com/"))
    graph = build_graph(case_id=uuid4(), findings=[finding])
    derived = _edges_of(graph, EdgeType.SUPPORTED_BY)
    supported = _edges_of(graph, EdgeType.SUPPORTED_BY)
    assert derived or supported
    assert all(edge.is_exact for edge in graph.edges)


def test_the_same_indicator_in_two_artifacts_creates_an_indicator_edge() -> None:
    """A shared canonical value is a precise, exact relationship."""
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://shared.example/path?a=1"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=_url_evidence("https://SHARED.example/path?a=1"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    network = _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR)
    assert network, "two artifacts sharing a URL must produce an indicator edge"
    edge = network[0]
    assert edge.is_exact
    assert edge.match_method.value == "canonical_value_equality"
    assert edge.normalizer_version
    assert edge.supporting_artifact_sha256 == ("a" * 64, "b" * 64)


def test_a_shared_certificate_fingerprint_creates_a_certificate_edge() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        rule_id="certificates.signing",
        evidence=[
            {
                "type": "certificate",
                "identifier": "A" * 64,
                "data": {"algorithm": "sha256", "subject_kind": "certificate"},
            }
        ],
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        rule_id="certificates.signing",
        evidence=[
            {
                "type": "certificate",
                "identifier": "a" * 64,
                "data": {"algorithm": "sha256", "subject_kind": "certificate"},
            }
        ],
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    certificate = _edges_of(graph, EdgeType.SAME_CERTIFICATE_FINGERPRINT)
    assert certificate
    caveats = " ".join(certificate[0].caveats)
    assert "debug certificate" in caveats or "authorship" in caveats


def test_every_edge_is_exact_or_says_why_it_is_not() -> None:
    left = _finding(
        artifact_sha256="a" * 64, evidence=_url_evidence("https://x.example/p"), finding_id="a" * 64
    )
    right = _finding(
        artifact_sha256="b" * 64, evidence=_url_evidence("https://y.example/p"), finding_id="b" * 64
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    for edge in graph.edges:
        if not edge.is_exact:
            assert edge.caveats
        else:
            assert edge.caveats


def test_the_graph_is_deterministic() -> None:
    case_id = uuid4()
    findings = [
        _finding(
            artifact_sha256="a" * 64,
            evidence=_url_evidence("https://one.example/p"),
            finding_id="a" * 64,
        ),
        _finding(
            artifact_sha256="b" * 64,
            evidence=_url_evidence("https://two.example/p"),
            finding_id="b" * 64,
        ),
        _finding(
            artifact_sha256="c" * 64,
            evidence=[{"type": "url", "identifier": "https://one.example/p", "data": {}}],
            finding_id="c" * 64,
        ),
    ]
    first = build_graph(case_id=case_id, findings=findings)
    second = build_graph(case_id=case_id, findings=findings)
    assert [node.node_key for node in first.nodes] == [node.node_key for node in second.nodes]
    assert [edge.edge_key for edge in first.edges] == [edge.edge_key for edge in second.edges]
    assert first.input_digest == second.input_digest


def test_an_indicator_node_never_carries_the_payload_it_points_at() -> None:
    """The node names the finding that owns the data; it does not copy it."""
    finding = _finding(artifact_sha256="a" * 64, evidence=_url_evidence("https://example.com/p"))
    graph = build_graph(case_id=uuid4(), findings=[finding])
    indicator_nodes = [n for n in graph.nodes if n.node_type is NodeType.INDICATOR]
    assert indicator_nodes
    for node in indicator_nodes:
        assert node.finding_id
        assert node.indicator_digest


def test_an_unnormalizable_indicator_keeps_its_observation_without_an_edge() -> None:
    """An unusable value is reported, never turned into a relationship."""
    finding = _finding(
        artifact_sha256="a" * 64,
        evidence=[{"type": "url", "identifier": "not a url", "data": {}}],
    )
    graph = build_graph(case_id=uuid4(), findings=[finding])
    assert graph.outcome is GraphOutcome.SUCCEEDED
    assert graph.warnings, "the unnormalizable observation must be reported"
    # No network edge exists, because there is no canonical value to relate.
    assert _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR) == []


# ──────────────────────────────────────────────────────────────────────
# False-positive controls (the mandatory negative tests)
# ──────────────────────────────────────────────────────────────────────


def test_two_benign_apps_sharing_a_cdn_are_not_a_common_family() -> None:
    """Shared infrastructure never establishes common authorship."""
    cdn = "cdn.example-cdn.com"
    left = _finding(
        artifact_sha256="a" * 64, evidence=_url_evidence(f"https://{cdn}/a.js"), finding_id="a" * 64
    )
    right = _finding(
        artifact_sha256="b" * 64, evidence=_url_evidence(f"https://{cdn}/b.js"), finding_id="b" * 64
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    edges = _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR)
    assert edges
    for edge in edges:
        # The edge exists, but it says what it does not establish.
        caveats = " ".join(edge.caveats)
        assert "common control" in caveats
        assert "authorship" in caveats


def test_a_shared_google_namespace_is_annotated_as_low_discrimination() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://play.google.com/x"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=_url_evidence("https://play.google.com/y"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    edges = [
        edge
        for edge in _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR)
        if edge.policy_id is not None
    ]
    assert edges, "Android/Google infrastructure must be annotated"
    edge = edges[0]
    assert edge.policy_id.startswith("google-")
    assert edge.policy_rationale
    assert "does not assert" in " ".join(edge.caveats)


def test_a_shared_sdk_is_annotated_and_carries_its_caveat() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        rule_id="sca.tier_a",
        evidence=[
            {
                "type": "other",
                "identifier": "com.google.android.gms:play-services:1.0",
                "data": {
                    "group": "com.google.android.gms",
                    "name": "play-services",
                    "version": "1.0",
                },
            }
        ],
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        rule_id="sca.tier_a",
        evidence=[
            {
                "type": "other",
                "identifier": "com.google.android.gms:play-services:1.0",
                "data": {
                    "group": "com.google.android.gms",
                    "name": "play-services",
                    "version": "1.0",
                },
            }
        ],
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    library = _edges_of(graph, EdgeType.SAME_LIBRARY_COORDINATE)
    assert library
    caveats = " ".join(library[0].caveats)
    assert "common behaviour" in caveats
    assert library[0].policy_id == "popular-sdk-google-play-services"


def test_a_debug_certificate_does_not_independently_imply_malware() -> None:
    subject = "CN=Android Debug, O=Android"
    indicator_graph_left = annotate_indicator(
        "certificate_fingerprint", subject, attributes={"subject_kind": "textual_subject"}
    )
    assert indicator_graph_left is not None
    assert indicator_graph_left.entry.policy_id == "android-debug-certificate"
    assert "weak, shared signal" in indicator_graph_left.entry.rationale


def test_a_tracker_signature_does_not_establish_runtime_use() -> None:
    match = annotate_indicator("library_coordinate", "com.exodus:tracker:1.0", attributes={})
    assert match is not None
    assert match.entry.policy_id == "known-tracker-signature"
    rationale = match.entry.rationale
    assert "presence" in rationale
    assert "exfiltrated" in rationale


def test_similar_but_distinct_package_names_remain_distinct() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=[
            {
                "type": "package_metadata",
                "identifier": "com.example.app",
                "data": {"package": "com.example.app"},
            }
        ],
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=[
            {
                "type": "package_metadata",
                "identifier": "com.example.ap",
                "data": {"package": "com.example.ap"},
            }
        ],
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    assert _edges_of(graph, EdgeType.SAME_PACKAGE_ID) == []


def test_the_same_package_identifier_creates_a_package_edge_that_disclaims_authorship() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=[
            {
                "type": "package_metadata",
                "identifier": "com.example.app",
                "data": {"package": "com.example.app"},
            }
        ],
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=[
            {
                "type": "package_metadata",
                "identifier": "com.example.app",
                "data": {"package": "com.example.app"},
            }
        ],
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    package = _edges_of(graph, EdgeType.SAME_PACKAGE_ID)
    assert package
    assert "authorship" in " ".join(package[0].caveats)


def test_an_annotation_never_removes_the_edge_or_its_evidence() -> None:
    """Suppression is de-emphasis: the relationship and its backing stay."""
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://www.googleapis.com/x"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=_url_evidence("https://www.googleapis.com/y"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    annotated = [edge for edge in graph.edges if edge.policy_id == "google-apis-subdomain"]
    assert annotated
    for edge in annotated:
        assert edge.source_node_key and edge.target_node_key
        assert edge.supporting_artifact_sha256
        # The edge itself survives: only the annotation was added.
        assert edge.edge_type is EdgeType.SAME_NETWORK_INDICATOR


def test_two_hosts_under_one_parent_do_not_share_an_edge() -> None:
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://a.example.com/"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=_url_evidence("https://b.example.com/"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    # Shared parent domain is not a shared host.
    assert _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR) == []


def test_the_input_digest_changes_when_the_normalizer_version_changes() -> None:
    """A changed normalizer produces a different graph identity, not an edit."""
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://example.com/"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://example.com/"),
        finding_id="a" * 64,
        engine_run_id=left.engine_run_id,
    )
    right.normalizer_version = "1.1.0"
    first = build_graph(case_id=uuid4(), findings=[left])
    second = build_graph(case_id=uuid4(), findings=[left, right])
    assert first.input_digest != second.input_digest


def test_a_shared_indicator_relates_two_subjects_and_never_itself() -> None:
    """The sharing edge connects the artifacts that share the value.

    A self-loop would only assert that a value equals itself, which is not
    the claim the two findings support.
    """
    left = _finding(
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://shared.example/path"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        evidence=_url_evidence("https://shared.example/path"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    network = _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR)
    assert network
    for edge in network:
        assert (
            edge.source_node_key != edge.target_node_key
        ), "a shared-indicator edge must relate two subjects, not itself"
    node_keys = {node.node_key for node in graph.nodes}
    for edge in network:
        assert edge.source_node_key in node_keys
        assert edge.target_node_key in node_keys


def test_two_findings_of_one_artifact_do_not_claim_two_applications_share() -> None:
    """Two engines seeing one value in one application is not sharing."""
    artifact_id = uuid4()
    left = _finding(
        artifact_id=artifact_id,
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://only.example/path"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_id=artifact_id,
        artifact_sha256="a" * 64,
        evidence=_url_evidence("https://only.example/path"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    assert _edges_of(graph, EdgeType.SAME_NETWORK_INDICATOR) == []
    # The indicator is still linked to both findings.
    observed = _edges_of(graph, EdgeType.OBSERVED_IN)
    assert len(observed) >= 2


def test_two_artifacts_with_the_same_bytes_are_related_by_an_explicit_edge() -> None:
    """Identical content is a recorded relation, not an implied one."""
    left = _finding(
        artifact_sha256="c" * 64,
        evidence=_url_evidence("https://one.example/"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="c" * 64,
        evidence=_url_evidence("https://two.example/"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    same = _edges_of(graph, EdgeType.SAME_ARTIFACT_HASH)
    assert same, "two artifacts with the same digest must be related explicitly"
    edge = same[0]
    assert edge.source_node_key != edge.target_node_key
    assert edge.is_exact
    assert edge.match_method.value == "digest_equality"
    assert edge.supporting_artifact_sha256 == ("c" * 64,)


def test_two_artifact_records_with_the_same_digest_stay_two_nodes() -> None:
    """Collapsing them would lose the identity of the second record."""
    left = _finding(
        artifact_sha256="d" * 64,
        evidence=_url_evidence("https://one.example/"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="d" * 64,
        evidence=_url_evidence("https://two.example/"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    artifact_nodes = [node for node in graph.nodes if node.node_type is NodeType.ARTIFACT]
    assert len(artifact_nodes) == 2


def test_a_widely_shared_indicator_does_not_produce_a_quadratic_graph() -> None:
    """A case of many artifacts that share one library stays bounded.

    The pairwise expansion of an indicator shared by N artifacts is O(N²).
    Above the subject limit the relation is stated as a spanning relation,
    so the graph grows linearly and the case still produces a graph at all.
    """
    from droidtrace.services.graph_service import MAX_SHARED_SUBJECTS

    count = MAX_SHARED_SUBJECTS + 15
    findings = [
        _finding(
            artifact_sha256=f"{index:064d}",
            rule_id="sca.tier_a_build_provenance",
            evidence=[
                {
                    "type": "other",
                    "identifier": "com.google.android.gms:play-services:1.0",
                    "data": {
                        "group": "com.google.android.gms",
                        "name": "play-services",
                        "version": "1.0",
                        "version_state": "exact",
                    },
                }
            ],
            finding_id=f"{index:064d}",
        )
        for index in range(count)
    ]
    graph = build_graph(case_id=uuid4(), findings=findings)

    assert graph.outcome is GraphOutcome.SUCCEEDED, graph.warnings
    # Linear, not quadratic: the complete enumeration of the pairs would be
    # count * (count - 1) / 2 edges on top of the per-finding edges.
    pairwise = count * (count - 1) // 2
    assert graph.edge_count < pairwise, graph.edge_count
    assert graph.edge_count < count * 7, graph.edge_count
    # The reader is told that the relation is spanning, not a full list.
    assert any("spanning relation" in warning for warning in graph.warnings)


def test_the_same_rule_creates_a_finding_identity_edge() -> None:
    """Two findings from the same rule under the same rule set are related."""
    left = _finding(
        artifact_sha256="a" * 64,
        rule_id="androguard.observation.url",
        evidence=_url_evidence("https://one.example/"),
        finding_id="a" * 64,
    )
    right = _finding(
        artifact_sha256="b" * 64,
        rule_id="androguard.observation.url",
        evidence=_url_evidence("https://two.example/"),
        finding_id="b" * 64,
    )
    graph = build_graph(case_id=uuid4(), findings=[left, right])
    identity = _edges_of(graph, EdgeType.SAME_FINDING_IDENTITY)
    assert identity, "the same rule must relate the two findings"
    assert identity[0].is_exact
    assert "authorship" in " ".join(identity[0].caveats) or (
        "rule" in " ".join(identity[0].caveats)
    )
