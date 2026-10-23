"""Integration tests for the Phase 09 API: graph, timeline, comparison.

These drive the real HTTP surface against persisted data. Beyond the happy
paths they exercise the guarantees the phase requires: pagination, invalid
requests, evidence navigation, incomplete-result states, and the cross-case
boundary (an artifact in another case must not be reachable through this
case's routes).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from droidtrace.db.session import async_session_maker
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

pytestmark = pytest.mark.integration

API = "/api/v1"


async def _make_case(name: str) -> uuid.UUID:
    async with async_session_maker() as db:
        case = Case(name=f"{name}-{uuid.uuid4().hex[:8]}")
        db.add(case)
        await db.flush()
        case_id = case.id
        await db.commit()
    return case_id


async def _make_artifact(case_id: uuid.UUID, sha256: str) -> uuid.UUID:
    async with async_session_maker() as db:
        artifact = Artifact(
            case_id=case_id,
            object_id=uuid.uuid4().hex,
            sha256=sha256,
            size_bytes=4096,
            mime_type="application/vnd.android.package-archive",
            original_filename="sample.apk",
            source=ArtifactSource.UPLOAD,
            status=ArtifactStatus.COMMITTED,
            acquired_by="test",
        )
        db.add(artifact)
        await db.flush()
        artifact_id = artifact.id
        await db.commit()
    return artifact_id


async def _make_finding(*, case_id: uuid.UUID, artifact_id: uuid.UUID, url: str) -> None:
    async with async_session_maker() as db:
        analysis = AnalysisRun(
            case_id=case_id,
            artifact_id=artifact_id,
            status=AnalysisRunStatus.SUCCEEDED,
            requested_by="test",
        )
        db.add(analysis)
        await db.flush()
        engine_run = EngineRun(
            analysis_run_id=analysis.id,
            artifact_id=artifact_id,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            config_digest="c" * 64,
            idempotency_key=uuid.uuid4().hex,
            status=EngineRunStatus.SUCCEEDED,
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            error_category=ErrorCategory.NONE,
        )
        db.add(engine_run)
        await db.flush()
        artifact = await db.get(Artifact, artifact_id)
        assert artifact is not None
        db.add(
            Finding(
                analysis_run_id=analysis.id,
                engine_run_id=engine_run.id,
                artifact_id=artifact_id,
                contract_version="1.0",
                normalizer_version="1.0.0",
                finding_id=uuid.uuid4().hex,
                engine="androguard",
                engine_version="3.3.5",
                ruleset_version="androguard-rules-1.0",
                rule_id="androguard.observation.url",
                title="a URL was observed",
                category="network",
                severity="info",
                evidence_strength="confirmed",
                evidence_classification="observed",
                source_artifact_sha256=artifact.sha256,
                evidence=[{"type": "url", "identifier": url, "data": {"url": url}}],
                issue_key=f"url:{url}",
                observed_at=datetime.now(UTC),
                provenance={},
                tags=[],
                mitre_attack=[],
                triage_status="unreviewed",
            )
        )
        await db.commit()


async def _cleanup(case_id: uuid.UUID) -> None:
    async with async_session_maker() as db:
        await db.execute(text("DELETE FROM cases WHERE id = :id"), {"id": case_id})
        await db.commit()


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.mark.asyncio
async def test_a_case_without_a_graph_reports_that_no_graph_was_built() -> None:
    """A graph that was never built is not a graph with nothing in it."""
    case_id = await _make_case("graph-empty")
    try:
        async with _client() as client:
            response = await client.get(f"{API}/graph/cases/{case_id}")
        assert response.status_code == 200
        body = response.json()
        assert body["snapshot"] is None
        assert body["nodes"]["total"] == 0
        assert body["edges"]["total"] == 0
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_an_unknown_case_is_not_found() -> None:
    async with _client() as client:
        response = await client.get(f"{API}/graph/cases/{uuid.uuid4()}")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_a_graph_is_built_and_read_back() -> None:
    case_id = await _make_case("graph-build")
    artifact_id = await _make_artifact(case_id, "a" * 64)
    await _make_finding(case_id=case_id, artifact_id=artifact_id, url="https://example.com/")
    try:
        async with _client() as client:
            build = await client.post(f"{API}/graph/cases/{case_id}/build")
            assert build.status_code == 201, build.text
            body = build.json()
            assert body["snapshot"]["node_count"] > 0
            assert body["nodes"]["total"] == body["snapshot"]["node_count"]

            # A rebuild over the same inputs refreshes the same snapshot.
            again = await client.post(f"{API}/graph/cases/{case_id}/build")
            assert again.status_code == 201
            assert again.json()["snapshot"]["id"] == body["snapshot"]["id"]

            listing = await client.get(f"{API}/graph/cases/{case_id}")
            assert listing.status_code == 200
            assert listing.json()["snapshot"]["id"] == body["snapshot"]["id"]
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_graph_pagination_is_bounded_and_stable() -> None:
    case_id = await _make_case("graph-page")
    artifact_id = await _make_artifact(case_id, "b" * 64)
    for index in range(3):
        await _make_finding(
            case_id=case_id, artifact_id=artifact_id, url=f"https://example{index}.com/"
        )
    try:
        async with _client() as client:
            await client.post(f"{API}/graph/cases/{case_id}/build")

            first = await client.get(f"{API}/graph/cases/{case_id}/nodes?limit=1&offset=0")
            second = await client.get(f"{API}/graph/cases/{case_id}/nodes?limit=1&offset=1")
            assert first.status_code == 200
            assert first.json()["total"] == second.json()["total"]
            assert first.json()["items"][0]["id"] != second.json()["items"][0]["id"]

            filtered = await client.get(f"{API}/graph/cases/{case_id}/edges?edge_type=observed_in")
            assert filtered.status_code == 200
            assert filtered.json()["total"] > 0
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_an_edge_resolves_to_the_evidence_behind_it() -> None:
    case_id = await _make_case("graph-evidence")
    artifact_id = await _make_artifact(case_id, "c" * 64)
    await _make_finding(case_id=case_id, artifact_id=artifact_id, url="https://evidence.example/")
    try:
        async with _client() as client:
            await client.post(f"{API}/graph/cases/{case_id}/build")
            edges = await client.get(f"{API}/graph/cases/{case_id}/edges?edge_type=observed_in")
            assert edges.status_code == 200
            items = edges.json()["items"]
            assert items
            for edge in items:
                detail = await client.get(
                    f"{API}/graph/edges/{edge['id']}/evidence?case_id={case_id}"
                )
                assert detail.status_code == 200
                body = detail.json()
                assert body["edge"]["supporting_finding_ids"]
                assert body["edge"]["caveats"]
                # The evidence names the records the value came from.
                assert body["observations"]
                observation = body["observations"][0]
                assert observation["finding_id"]
                assert observation["artifact_sha256"]
                # The node keeps the original value beside the canonical one.
                node = body["source_node"]
                assert node["attributes"]["original"]
                assert node["attributes"]["canonical"]
                assert node["attributes"]["normalization_method"]

            missing = await client.get(
                f"{API}/graph/edges/{uuid.uuid4()}/evidence?case_id={case_id}"
            )
            assert missing.status_code == 404
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_the_timeline_of_a_case_without_a_trace_is_honest() -> None:
    """No trace is not evidence that nothing happened."""
    case_id = await _make_case("timeline-empty")
    artifact_id = await _make_artifact(case_id, "d" * 64)
    await _make_finding(case_id=case_id, artifact_id=artifact_id, url="https://t.example/")
    try:
        async with _client() as client:
            response = await client.get(f"{API}/graph/cases/{case_id}/timeline")
        assert response.status_code == 200
        body = response.json()
        assert body["entries"] == []
        assert body["coverage"]["has_trace"] is False
        assert any(
            "not evidence that no runtime behaviour occurred" in item
            for item in body["limitations"]
        )
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_correlations_of_a_case_without_a_trace_are_empty_not_invented() -> None:
    case_id = await _make_case("corr-empty")
    artifact_id = await _make_artifact(case_id, "e" * 64)
    await _make_finding(case_id=case_id, artifact_id=artifact_id, url="https://c.example/")
    try:
        async with _client() as client:
            response = await client.get(f"{API}/graph/cases/{case_id}/correlations")
        assert response.status_code == 200
        assert response.json() == []
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_a_comparison_is_stored_and_read_back() -> None:
    case_id = await _make_case("compare")
    left = await _make_artifact(case_id, "f" * 64)
    right = await _make_artifact(case_id, "a" * 64)
    await _make_finding(case_id=case_id, artifact_id=left, url="https://left.example/")
    await _make_finding(case_id=case_id, artifact_id=right, url="https://right.example/")
    payload = {"left_artifact_id": str(left), "right_artifact_id": str(right)}
    try:
        async with _client() as client:
            created = await client.post(f"{API}/comparisons/?case_id={case_id}", json=payload)
            assert created.status_code == 201, created.text
            body = created.json()
            assert body["outcome"] in {"succeeded", "partial"}
            assert "libraries" in body["comparison_result"]["categories"]

            # The same request is idempotent: it returns the stored comparison.
            again = await client.post(f"{API}/comparisons/?case_id={case_id}", json=payload)
            assert again.status_code == 201
            assert again.json()["id"] == body["id"]

            fetched = await client.get(f"{API}/comparisons/{body['id']}?case_id={case_id}")
            assert fetched.status_code == 200
            assert fetched.json()["id"] == body["id"]

            listing = await client.get(f"{API}/comparisons/?case_id={case_id}")
            assert listing.status_code == 200
            assert listing.json()["total"] >= 1

            by_case = await client.get(f"{API}/comparisons/cases/{case_id}")
            assert by_case.status_code == 200

            unknown = await client.get(f"{API}/comparisons/{uuid.uuid4()}?case_id={case_id}")
            assert unknown.status_code == 404
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_an_invalid_comparison_request_is_rejected() -> None:
    case_id = await _make_case("compare-invalid")
    artifact_id = await _make_artifact(case_id, "b" * 64)
    payload = {"left_artifact_id": str(artifact_id), "right_artifact_id": str(artifact_id)}
    try:
        async with _client() as client:
            response = await client.post(f"{API}/comparisons/?case_id={case_id}", json=payload)
        assert response.status_code == 400
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_a_comparison_cannot_reach_an_artifact_in_another_case() -> None:
    """The cross-case boundary: an artifact in another case is not found."""
    first_case = await _make_case("cross-a")
    second_case = await _make_case("cross-b")
    left = await _make_artifact(first_case, "c" * 64)
    await _make_artifact(first_case, "d" * 64)
    foreign = await _make_artifact(second_case, "e" * 64)
    payload = {"left_artifact_id": str(left), "right_artifact_id": str(foreign)}
    try:
        async with _client() as client:
            response = await client.post(f"{API}/comparisons/?case_id={first_case}", json=payload)
        assert response.status_code == 404
    finally:
        await _cleanup(first_case)
        await _cleanup(second_case)


@pytest.mark.asyncio
async def test_a_graph_query_crosses_no_case_boundary() -> None:
    first_case = await _make_case("graph-cross-a")
    second_case = await _make_case("graph-cross-b")
    artifact_id = await _make_artifact(first_case, "f" * 64)
    await _make_finding(case_id=first_case, artifact_id=artifact_id, url="https://x.example/")
    try:
        async with _client() as client:
            await client.post(f"{API}/graph/cases/{first_case}/build")
            other = await client.get(f"{API}/graph/cases/{second_case}")
        assert other.status_code == 200
        body = other.json()
        assert body["nodes"]["total"] == 0
        assert body["edges"]["total"] == 0
    finally:
        await _cleanup(first_case)
        await _cleanup(second_case)


@pytest.mark.asyncio
async def test_an_edge_id_does_not_grant_access_to_another_case() -> None:
    """An edge uuid is not an authority on its own.

    Without the case check, a caller holding an edge id from one case could
    read the evidence behind it, which names findings and artifact digests
    belonging to a different case.
    """
    owner_case = await _make_case("edge-owner")
    other_case = await _make_case("edge-other")
    artifact_id = await _make_artifact(owner_case, "9" * 64)
    await _make_finding(case_id=owner_case, artifact_id=artifact_id, url="https://o.example/")
    try:
        async with _client() as client:
            await client.post(f"{API}/graph/cases/{owner_case}/build")
            edges = await client.get(f"{API}/graph/cases/{owner_case}/edges")
            edge_id = edges.json()["items"][0]["id"]

            # The owner may read it, with the case named.
            allowed = await client.get(f"{API}/graph/edges/{edge_id}/evidence?case_id={owner_case}")
            assert allowed.status_code == 200

            # A different case may not, even with the correct edge id.
            denied = await client.get(f"{API}/graph/edges/{edge_id}/evidence?case_id={other_case}")
            assert denied.status_code == 404

            # And the case may not be omitted.
            unscoped = await client.get(f"{API}/graph/edges/{edge_id}/evidence")
            assert unscoped.status_code == 422
    finally:
        await _cleanup(owner_case)
        await _cleanup(other_case)


@pytest.mark.asyncio
async def test_a_comparison_id_does_not_grant_access_to_another_case() -> None:
    """A comparison uuid must not expose another case's deltas."""
    owner_case = await _make_case("cmp-owner")
    other_case = await _make_case("cmp-other")
    left = await _make_artifact(owner_case, "1" * 64)
    right = await _make_artifact(owner_case, "2" * 64)
    payload = {"left_artifact_id": str(left), "right_artifact_id": str(right)}
    try:
        async with _client() as client:
            created = await client.post(f"{API}/comparisons/?case_id={owner_case}", json=payload)
            assert created.status_code == 201
            comparison_id = created.json()["id"]

            allowed = await client.get(f"{API}/comparisons/{comparison_id}?case_id={owner_case}")
            assert allowed.status_code == 200

            denied = await client.get(f"{API}/comparisons/{comparison_id}?case_id={other_case}")
            assert denied.status_code == 404

            unscoped = await client.get(f"{API}/comparisons/{comparison_id}")
            assert unscoped.status_code == 422
    finally:
        await _cleanup(owner_case)
        await _cleanup(other_case)


@pytest.mark.asyncio
async def test_an_audit_event_records_a_graph_build() -> None:
    case_id = await _make_case("audit-graph")
    artifact_id = await _make_artifact(case_id, "a" * 64)
    await _make_finding(case_id=case_id, artifact_id=artifact_id, url="https://a.example/")
    try:
        async with _client() as client:
            await client.post(f"{API}/graph/cases/{case_id}/build")
        async with async_session_maker() as db:
            result = await db.execute(
                text("SELECT action FROM audit_events WHERE case_id = :c " "AND action = :action"),
                {"c": case_id, "action": AuditAction.GRAPH_GENERATE.name},
            )
            assert result.first() is not None
    finally:
        await _cleanup(case_id)
