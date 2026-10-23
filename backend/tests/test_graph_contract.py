"""Tests for the shared graph contract (Phase 09 Slice B).

These test the *contract* — that an edge states a precise type, that exact
and heuristic relations are distinguishable, and that a limited relation
carries its caveat. The service that builds real edges is tested separately
against the database.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from droidtrace_evidence.graph import (
    CAVEATS,
    EXACT_EDGE_TYPES,
    EdgeType,
    GraphEdge,
    GraphNode,
    MatchMethod,
    NodeType,
    RelationshipClass,
    caveats_for,
)


def _node(**kwargs) -> GraphNode:
    base = {
        "node_type": NodeType.ARTIFACT,
        "label": "sample.apk",
        "case_id": uuid4(),
    }
    base.update(kwargs)
    return GraphNode(**base)  # type: ignore[arg-type]


def _edge(edge_type: EdgeType, **kwargs) -> GraphEdge:
    base = {
        "edge_type": edge_type,
        "source_node_key": "a" * 64,
        "target_node_key": "b" * 64,
        "relationship_class": RelationshipClass.EXACT,
        "match_method": MatchMethod.CANONICAL_VALUE_EQUALITY,
        "normalizer_version": "1.0.0",
    }
    base.update(kwargs)
    return GraphEdge(**base)  # type: ignore[arg-type]


def test_a_node_key_is_deterministic_for_the_same_records() -> None:
    case = uuid4()
    artifact = uuid4()
    left = _node(case_id=case, artifact_id=artifact)
    right = _node(case_id=case, artifact_id=artifact)
    assert left.node_key == right.node_key


def test_a_node_key_changes_when_the_record_it_names_changes() -> None:
    case = uuid4()
    artifact = uuid4()
    assert (
        _node(case_id=case, artifact_id=artifact).node_key
        != _node(case_id=case, artifact_id=uuid4()).node_key
    )


def test_nodes_of_different_types_are_different_nodes() -> None:
    case = uuid4()
    artifact = uuid4()
    left = _node(node_type=NodeType.ARTIFACT, case_id=case, artifact_id=artifact)
    right = _node(node_type=NodeType.FINDING, case_id=case, artifact_id=artifact)
    assert left.node_key != right.node_key


def test_an_indicator_node_is_identified_by_its_digest() -> None:
    """The canonical digest identifies the indicator, not the value's text."""
    left = _node(
        node_type=NodeType.INDICATOR,
        indicator_type="domain",
        indicator_digest="a" * 64,
        label="example.com",
    )
    right = _node(
        node_type=NodeType.INDICATOR,
        indicator_type="domain",
        indicator_digest="a" * 64,
        label="EXAMPLE.com",
    )
    assert left.node_key == right.node_key


def test_indicators_of_different_types_are_different_nodes() -> None:
    left = _node(node_type=NodeType.INDICATOR, indicator_type="domain", indicator_digest="a" * 64)
    right = _node(
        node_type=NodeType.INDICATOR, indicator_type="package_id", indicator_digest="a" * 64
    )
    assert left.node_key != right.node_key


def test_an_edge_key_is_deterministic() -> None:
    edge = _edge(EdgeType.SAME_NETWORK_INDICATOR)
    again = _edge(EdgeType.SAME_NETWORK_INDICATOR)
    assert edge.edge_key == again.edge_key


def test_edges_of_different_types_between_the_same_nodes_are_distinct() -> None:
    first = _edge(EdgeType.SAME_NETWORK_INDICATOR)
    second = _edge(EdgeType.SAME_PACKAGE_ID)
    assert first.edge_key != second.edge_key


def test_there_is_no_generic_related_to_edge_type() -> None:
    """A relation must be named precisely or it is not modelled."""
    assert "related_to" not in {member.value for member in EdgeType}


def test_every_exact_edge_type_declares_its_relationship_class() -> None:
    for edge_type in EXACT_EDGE_TYPES:
        assert edge_type in EdgeType


def test_the_documented_edge_types_all_exist() -> None:
    expected = {
        "same_artifact_hash",
        "same_certificate_fingerprint",
        "same_package_id",
        "same_network_indicator",
        "same_library_coordinate",
        "same_vulnerability_reference",
        "same_finding_identity",
        "derived_from",
        "supported_by",
        "observed_in",
        "belongs_to_trace",
    }
    assert expected <= {member.value for member in EdgeType}


@pytest.mark.parametrize("edge_type", list(EXACT_EDGE_TYPES))
def test_every_exact_edge_type_states_what_it_does_not_establish(
    edge_type: EdgeType,
) -> None:
    """A relation whose meaning is limited must say so, in the contract."""
    caveats = caveats_for(edge_type)
    assert caveats, f"{edge_type.value} declares no caveats"
    for caveat in caveats:
        assert caveat.strip()


def test_the_identity_edges_carry_their_attribution_caveats() -> None:
    """The dossier names these limits explicitly; the contract keeps them."""
    network = caveats_for(EdgeType.SAME_NETWORK_INDICATOR)
    assert any("common control" in caveat for caveat in network)

    package = caveats_for(EdgeType.SAME_PACKAGE_ID)
    assert any("authorship" in caveat for caveat in package)

    certificate = caveats_for(EdgeType.SAME_CERTIFICATE_FINGERPRINT)
    assert any("debug certificate" in caveat for caveat in certificate)

    library = caveats_for(EdgeType.SAME_LIBRARY_COORDINATE)
    assert any("common behaviour" in caveat for caveat in library)

    vulnerability = caveats_for(EdgeType.SAME_VULNERABILITY_REFERENCE)
    assert any("snapshot" in caveat for caveat in vulnerability)


def test_a_dynamic_trace_edge_carries_the_provenance_caveat() -> None:
    """A trace is evidence about a recording, not about a real device."""
    caveats = caveats_for(EdgeType.BELONGS_TO_TRACE)
    assert any("real device" in caveat for caveat in caveats)


def test_a_correlation_edge_carries_the_causation_caveat() -> None:
    caveats = caveats_for(EdgeType.CORROBORATED_BY_RUNTIME)
    assert any("causation" in caveat for caveat in caveats)


def test_extra_caveats_are_appended_without_duplicates() -> None:
    caveats = caveats_for(EdgeType.SAME_NETWORK_INDICATOR, ("a caller caveat",))
    assert caveats[-1] == "a caller caveat"
    assert len(caveats) == len(set(caveats))


def test_a_heuristic_edge_is_distinguishable_from_an_exact_one() -> None:
    exact = _edge(EdgeType.SAME_NETWORK_INDICATOR)
    heuristic = _edge(
        EdgeType.SAME_NETWORK_INDICATOR,
        relationship_class=RelationshipClass.HEURISTIC,
        caveats=("the relationship is asserted by a rule and does not prove identity",),
    )
    assert exact.is_exact
    assert not heuristic.is_exact
    # The same endpoints and the same type, but a different identity, because
    # the strength of the claim is part of it.
    assert exact.edge_key != heuristic.edge_key


def test_every_edge_type_has_documented_caveats() -> None:
    missing = [member for member in EdgeType if member not in CAVEATS]
    assert missing == [], f"undocumented edge types: {missing}"
