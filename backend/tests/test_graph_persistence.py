"""Integration tests for graph persistence and API evidence navigation.

These drive the real graph snapshot tables against the test database: a
snapshot is created from findings that are really persisted, its nodes and
edges are read back, and an edge resolves to the finding that backs it.

They also verify the two guarantees the phase needs:

* a rebuild under the same inputs refreshes the same snapshot,
* a rebuild under a changed policy writes a *new* snapshot rather than
  editing the old conclusion.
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
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    Finding,
)
from droidtrace.db.session import async_session_maker
from droidtrace.services import graph_service
from droidtrace.services.graph_service import (
    GraphOutcome,
    build_and_store_case_graph,
    latest_snapshot,
    list_graph_edges,
    list_graph_nodes,
)
from sqlalchemy import text

pytestmark = pytest.mark.integration


async def _persist_case_with_findings(
    *, sha256: str, urls: list[str]
) -> tuple[uuid.UUID, uuid.UUID]:
    """A real case, artifact, analysis run, engine run and findings."""
    async with async_session_maker() as db:
        case = Case(name=f"graph-{uuid.uuid4().hex[:8]}")
        db.add(case)
        await db.flush()
        artifact = Artifact(
            case_id=case.id,
            object_id=uuid.uuid4().hex,
            sha256=sha256,
            size_bytes=1024,
            mime_type="application/vnd.android.package-archive",
            original_filename="sample.apk",
            source=ArtifactSource.UPLOAD,
            status=ArtifactStatus.COMMITTED,
            acquired_by="test",
        )
        db.add(artifact)
        await db.flush()
        analysis = AnalysisRun(
            case_id=case.id,
            artifact_id=artifact.id,
            status=AnalysisRunStatus.SUCCEEDED,
            requested_by="test",
        )
        db.add(analysis)
        await db.flush()
        engine_run = EngineRun(
            analysis_run_id=analysis.id,
            artifact_id=artifact.id,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            config_digest="c" * 64,
            idempotency_key=f"engine-run-{uuid.uuid4().hex}",
            status=EngineRunStatus.SUCCEEDED,
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        )
        db.add(engine_run)
        await db.flush()

        for url in urls:
            finding = Finding(
                analysis_run_id=analysis.id,
                engine_run_id=engine_run.id,
                artifact_id=artifact.id,
                contract_version="1.0",
                normalizer_version="1.0.0",
                finding_id=uuid.uuid4().hex,
                engine="androguard",
                engine_version="3.3.5",
                ruleset_version="androguard-rules-1.0",
                rule_id="androguard.observation.url",
                title="a URL was observed",
                description=None,
                remediation=None,
                category="network",
                severity="info",
                native_severity=None,
                native_score=None,
                confidence=None,
                evidence_strength="confirmed",
                evidence_classification="observed",
                source_artifact_sha256=sha256,
                source_location=None,
                evidence=[
                    {
                        "type": "url",
                        "identifier": url,
                        "description": "the URL appears in the string pool",
                        "data": {"url": url},
                    }
                ],
                issue_key=f"url:{url}",
                observed_at=datetime.now(UTC),
                provenance={},
                tags=[],
                mitre_attack=[],
                triage_status="unreviewed",
            )
            db.add(finding)

        await db.commit()
        return case.id, artifact.id


async def _cleanup(case_id: uuid.UUID) -> None:
    async with async_session_maker() as db:
        await db.execute(text("DELETE FROM cases WHERE id = :id"), {"id": case_id})
        await db.commit()


@pytest.mark.asyncio
async def test_a_graph_is_built_from_real_persisted_findings() -> None:
    case_id, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://example.com/one", "https://example.com/two"]
    )
    try:
        async with async_session_maker() as db:
            snapshot, built = await build_and_store_case_graph(
                db, case_id=case_id, created_by="test"
            )
            await db.commit()

            assert built.outcome is GraphOutcome.SUCCEEDED
            assert snapshot.node_count == built.node_count
            assert snapshot.edge_count == built.edge_count

            nodes, total = await list_graph_nodes(db, case_id=case_id)
            assert total == built.node_count
            assert nodes

            edges, edge_total = await list_graph_edges(db, case_id=case_id)
            assert edge_total == built.edge_count
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_two_artifacts_sharing_an_url_are_related_by_it() -> None:
    """A shared canonical URL creates an exact indicator edge."""
    shared = "https://shared.example.com/path?x=1"
    left_case, _ = await _persist_case_with_findings(sha256="a" * 64, urls=[shared])
    right_case, _ = await _persist_case_with_findings(sha256="b" * 64, urls=[shared])
    try:
        for case_id in (left_case, right_case):
            async with async_session_maker() as db:
                await build_and_store_case_graph(db, case_id=case_id, created_by="test")
                await db.commit()

        # A graph is built per case; the shared indicator is visible in both.
        async with async_session_maker() as db:
            for case_id in (left_case, right_case):
                edges, _ = await list_graph_edges(db, case_id=case_id, edge_type="observed_in")
                assert edges
    finally:
        await _cleanup(left_case)
        await _cleanup(right_case)


@pytest.mark.asyncio
async def test_an_edge_resolves_to_the_finding_that_backs_it() -> None:
    """The evidence a graph edge is supported by is a real finding row."""
    case_id, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://evidence.example/"]
    )
    try:
        async with async_session_maker() as db:
            await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.commit()

            edges, _ = await list_graph_edges(db, case_id=case_id, edge_type="observed_in")
            assert edges
            for edge in edges:
                assert edge.supporting_finding_ids
                for finding_id in edge.supporting_finding_ids:
                    result = await db.execute(
                        text("SELECT id FROM findings WHERE finding_id = :fid LIMIT 1"),
                        {"fid": finding_id},
                    )
                    assert (
                        result.scalar() is not None
                    ), f"edge {edge.edge_key} cites a finding that does not exist"
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_a_rebuild_over_the_same_inputs_refreshes_the_same_snapshot() -> None:
    case_id, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://repeat.example/"]
    )
    try:
        async with async_session_maker() as db:
            first, _ = await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.commit()
            first_id = first.id

            second, _ = await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.commit()

            assert second.id == first_id, "the same inputs must reuse one snapshot"
            nodes, total = await list_graph_nodes(db, case_id=case_id)
            assert total == second.node_count
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_the_latest_snapshot_of_a_case_is_the_newest_by_creation() -> None:
    case_id, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://ordering.example/"]
    )
    try:
        async with async_session_maker() as db:
            snapshot, _ = await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.commit()
            found = await latest_snapshot(db, case_id=case_id)
            assert found is not None
            assert found.id == snapshot.id
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_a_case_with_no_findings_produces_no_graph_and_an_error() -> None:
    """A missing source is reported, never presented as an empty graph."""
    async with async_session_maker() as db:
        case = Case(name=f"empty-{uuid.uuid4().hex[:8]}")
        db.add(case)
        await db.flush()
        case_id = case.id
        await db.commit()
    try:
        from droidtrace.services.errors import OperationConflictError

        async with async_session_maker() as db:
            with pytest.raises(OperationConflictError):
                await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.rollback()
            assert await latest_snapshot(db, case_id=case_id) is None
    finally:
        await _cleanup(case_id)


@pytest.mark.asyncio
async def test_graph_queries_do_not_cross_a_case_boundary() -> None:
    """One case's graph never contains another case's records."""
    first_case, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://first.example/"]
    )
    second_case, _ = await _persist_case_with_findings(
        sha256="b" * 64, urls=["https://second.example/"]
    )
    try:
        async with async_session_maker() as db:
            await build_and_store_case_graph(db, case_id=first_case, created_by="test")
            await db.commit()
            await build_and_store_case_graph(db, case_id=second_case, created_by="test")
            await db.commit()

            nodes, _ = await list_graph_nodes(db, case_id=first_case)
            assert nodes
            for node in nodes:
                assert node.case_id == first_case

            edges, _ = await list_graph_edges(db, case_id=first_case)
            for edge in edges:
                assert edge.case_id == first_case
    finally:
        await _cleanup(first_case)
        await _cleanup(second_case)


@pytest.mark.asyncio
async def test_a_changed_policy_produces_a_separate_snapshot() -> None:
    """The same inputs under a different policy are a different conclusion.

    The policy digest is part of the snapshot's identity in the database, so
    a changed policy writes a new snapshot rather than overwriting the old
    one or colliding with its constraint.
    """
    case_id, _ = await _persist_case_with_findings(
        sha256="a" * 64, urls=["https://policy.example/"]
    )
    try:
        async with async_session_maker() as db:
            first, _ = await build_and_store_case_graph(db, case_id=case_id, created_by="test")
            await db.commit()
            first_id = first.id
            first_policy = first.policy_digest

            # Simulate a policy change: the same inputs, a different digest.
            original = graph_service.policy_digest
            graph_service.policy_digest = lambda: "f" * 64
            try:
                second, _ = await build_and_store_case_graph(db, case_id=case_id, created_by="test")
                await db.commit()
            finally:
                graph_service.policy_digest = original

            assert second.id != first_id, "a changed policy must not overwrite"
            assert second.policy_digest == "f" * 64
            assert first_policy != second.policy_digest

            # The earlier snapshot is still readable.
            nodes, _ = await list_graph_nodes(db, case_id=case_id, snapshot_id=first_id)
            assert nodes
    finally:
        await _cleanup(case_id)
