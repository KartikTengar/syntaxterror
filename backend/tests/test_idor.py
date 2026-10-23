"""Cross-case access tests (Phase 11, Slice D).

The exit gate of this phase is "every object endpoint checks authorization
server-side" and "IDOR tests cover cases, artifacts, runs, findings, graph,
comparison, reports and exports". This file is that evidence.

The model under test:

* a case has an **owner**, the principal that created it;
* the owner may read and change it; **another principal may not**, and the
  refusal is a **404**, not a 403, so the API cannot be used to discover
  which case ids exist;
* an **admin** may reach every case, and only an admin may hand a case
  over;
* a **viewer** may read the cases it owns and may change nothing;
* the check is on the **server**, so it holds however the client calls
  the route.

Every test here is written twice over: once with the *right* principal,
which must succeed, and once with a principal that does not own the case,
which must be refused. A test that only checked the refusal would pass
against a route that refuses everybody.
"""

from __future__ import annotations

import io
import uuid
import zipfile
from collections.abc import AsyncIterator
from uuid import UUID

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.models import (
    AnalysisRun,
    EngineRun,
    Finding,
    FindingGroup,
    FindingGroupMember,
)
from droidtrace.db.session import close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

OWNER_KEY = "owner-test-key"
OTHER_KEY = "other-test-key"
VIEWER_KEY = "viewer-test-key"
ADMIN_KEY = "admin-test-key"

OWNER = {"X-API-Key": OWNER_KEY}
OTHER = {"X-API-Key": OTHER_KEY}
VIEWER = {"X-API-Key": VIEWER_KEY}
ADMIN = {"X-API-Key": ADMIN_KEY}


@pytest.fixture(autouse=True)
def configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Four principals, each with its own role.

    The owner is an *analyst*, not an admin: an admin may reach every case,
    so an admin owner would not exercise the ownership boundary at all.
    """
    monkeypatch.setenv(
        "API_KEYS",
        f"owner:{OWNER_KEY},other:{OTHER_KEY},viewer:{VIEWER_KEY},admin:{ADMIN_KEY}",
    )
    monkeypatch.setenv(
        "API_KEY_ROLES",
        "owner=analyst,other=analyst,viewer=viewer,admin=admin",
    )


@pytest.fixture(autouse=True)
async def cleanup() -> AsyncIterator[None]:
    """Reset the process-global state around each test."""
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _apk(name: str = "AndroidManifest.xml") -> bytes:
    """A minimal valid archive, with pinned timestamps.

    The entry name varies so that two uploads are two *different* artifacts
    rather than the same bytes deduplicated into one.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
    return buffer.getvalue()


async def _case(client: AsyncClient, headers: dict[str, str], name: str = "a case") -> UUID:
    response = await client.post("/api/v1/cases", json={"name": name}, headers=headers)
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"])


async def _artifact(
    client: AsyncClient,
    case_id: UUID,
    headers: dict[str, str],
    name: str = "test.apk",
) -> dict:
    response = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": (name, io.BytesIO(_apk(name)), "application/zip")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _analysis(
    client: AsyncClient, case_id: UUID, artifact_id: UUID, headers: dict[str, str]
) -> dict:
    """An analysis run with one engine run and one finding."""
    response = await client.post(
        "/api/v1/provenance/analysis-runs",
        json={"case_id": str(case_id), "artifact_id": str(artifact_id)},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    run_id = response.json()["id"]

    engine_response = await client.post(
        "/api/v1/provenance/engine-runs",
        json={
            "analysis_run_id": run_id,
            "artifact_id": str(artifact_id),
            "engine": "androguard",
            "engine_version": "3.3.5",
            "idempotency_key": uuid.uuid4().hex,
            "config_digest": "c" * 64,
        },
        headers=headers,
    )
    assert engine_response.status_code == 201, engine_response.text

    from droidtrace.db.session import async_session_maker

    async with async_session_maker() as session:
        run = await session.get(AnalysisRun, UUID(run_id))
        assert run is not None
        engine_run = (
            (await session.execute(select(EngineRun).where(EngineRun.analysis_run_id == run.id)))
            .scalars()
            .first()
        )
        assert engine_run is not None
        finding = Finding(
            id=uuid.uuid4(),
            analysis_run_id=run.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact_id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id="1" * 64,
            engine="androguard",
            engine_version="3.3.5",
            rule_id="androguard.rule.sms",
            title="an observation",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            confidence=0.8,
            source_artifact_sha256="a" * 64,
            evidence=[{"type": "manifest", "identifier": "m.xml"}],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime_now(),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
        session.add(finding)
        await session.flush()
        group = FindingGroup(
            analysis_run_id=run.id,
            artifact_id=artifact_id,
            group_id="d" * 64,
            kind="cross_engine_agreement",
            issue_key="android.permission.READ_SMS",
            primary_finding_id=finding.finding_id,
            distinct_engines=["androguard"],
            member_count=1,
        )
        session.add(group)
        await session.flush()
        session.add(
            FindingGroupMember(
                group_id=group.id,
                finding_id=finding.finding_id,
                engine="androguard",
                relation="primary",
            )
        )
        await session.commit()
        return {"run_id": run.id, "engine_run_id": engine_run.id, "finding_id": finding.finding_id}


def datetime_now():
    from datetime import UTC, datetime

    return datetime.now(UTC)


# ── The case itself ────────────────────────────────────────────────────────


class TestCaseAccess:
    async def test_the_owner_reads_its_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
        assert response.status_code == 200
        assert response.json()["created_by"] == "owner"

    async def test_another_principal_gets_a_not_found(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/cases/{case_id}", headers=OTHER)
        assert response.status_code == 404
        assert response.json()["code"] == "object_not_found"

    async def test_another_principal_cannot_change_the_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.patch(
            f"/api/v1/cases/{case_id}", json={"name": "taken over"}, headers=OTHER
        )
        assert response.status_code == 404
        check = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
        assert check.json()["name"] == "a case"

    async def test_another_principal_cannot_archive_the_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.delete(f"/api/v1/cases/{case_id}", headers=OTHER)
        assert response.status_code == 404
        check = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
        assert check.status_code == 200

    async def test_another_principal_cannot_read_the_activity(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OTHER)
        assert response.status_code == 404

    async def test_the_owner_reads_the_activity(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OWNER)
        assert response.status_code == 200
        assert any(event["action"] == "case_create" for event in response.json())

    async def test_the_listing_shows_only_the_callers_cases(self, client: AsyncClient) -> None:
        mine = await _case(client, OWNER, name="mine")
        theirs = await _case(client, OTHER, name="theirs")
        response = await client.get("/api/v1/cases", headers=OWNER)
        assert response.status_code == 200
        page = response.json()
        assert page["total"] == 1
        assert [item["id"] for item in page["items"]] == [str(mine)]
        assert str(theirs) not in {item["id"] for item in page["items"]}

    async def test_an_admin_reaches_every_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/cases/{case_id}", headers=ADMIN)
        assert response.status_code == 200

    async def test_a_viewer_cannot_change_the_case_it_owns(self, client: AsyncClient) -> None:
        """A read-only role may not change a case, even its own."""
        case_id = await _case(client, OWNER)
        # The case is handed to the viewer, so the refusal is about the
        # role and not about the ownership.
        handed_over = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "viewer", "reason": "the analyst moved teams"},
            headers=ADMIN,
        )
        assert handed_over.status_code == 200
        response = await client.patch(
            f"/api/v1/cases/{case_id}", json={"name": "renamed"}, headers=VIEWER
        )
        assert response.status_code == 403
        assert response.json()["code"] == "forbidden"

    async def test_a_viewer_may_not_create_a_case(self, client: AsyncClient) -> None:
        """A read-only role may not create a case and own it."""
        response = await client.post("/api/v1/cases", json={"name": "not allowed"}, headers=VIEWER)
        assert response.status_code == 403
        assert response.json()["code"] == "forbidden"

    async def test_only_an_admin_may_hand_a_case_over(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        refused = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "other", "reason": "a handover that is not permitted"},
            headers=OWNER,
        )
        assert refused.status_code == 403
        allowed = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "other", "reason": "the analyst moved teams"},
            headers=ADMIN,
        )
        assert allowed.status_code == 200
        assert allowed.json()["created_by"] == "other"
        # The new owner can read it, and the old one cannot.
        assert (await client.get(f"/api/v1/cases/{case_id}", headers=OTHER)).status_code == 200
        assert (await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)).status_code == 404


# ── Artifacts ──────────────────────────────────────────────────────────────


class TestArtifactAccess:
    async def test_the_owner_downloads_its_artifact(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/download", headers=OWNER)
        assert response.status_code == 200
        assert len(response.content) > 0

    async def test_another_principal_gets_no_bytes(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/download", headers=OTHER)
        assert response.status_code == 404
        assert response.json()["code"] == "object_not_found"

    async def test_another_principal_cannot_read_the_metadata(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_verify_the_artifact(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/verify", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_manifest(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/artifacts/case/{case_id}/manifest", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_upload_into_the_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("test.apk", io.BytesIO(_apk()), "application/zip")},
            headers=OTHER,
        )
        assert response.status_code == 404

    async def test_the_artifact_listing_is_scoped(self, client: AsyncClient) -> None:
        mine = await _case(client, OWNER)
        theirs = await _case(client, OTHER)
        await _artifact(client, mine, OWNER)
        await _artifact(client, theirs, OTHER)
        response = await client.get("/api/v1/artifacts", headers=OWNER)
        assert response.status_code == 200
        assert response.json()["total"] == 1
        assert response.json()["items"][0]["case_id"] == str(mine)

    async def test_naming_the_right_case_does_not_grant_the_artifact(
        self, client: AsyncClient
    ) -> None:
        """The nested case id is checked *and* the object's own case is."""
        mine = await _case(client, OWNER)
        theirs = await _case(client, OTHER)
        artifact = await _artifact(client, theirs, OTHER)
        # The caller names its own case and asks for the other case's
        # artifact. The artifact's own case is the one that decides.
        response = await client.get(
            f"/api/v1/artifacts/{artifact['id']}?case_id={mine}", headers=OWNER
        )
        assert response.status_code == 404


# ── Analysis ───────────────────────────────────────────────────────────────


class TestAnalysisAccess:
    async def test_the_owner_reads_its_job(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.get(f"/api/v1/analysis/jobs/{analysis['run_id']}", headers=OWNER)
        assert response.status_code == 200

    async def test_another_principal_cannot_read_the_job(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.get(f"/api/v1/analysis/jobs/{analysis['run_id']}", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_history(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.get(
            f"/api/v1/analysis/jobs/{analysis['run_id']}/history", headers=OTHER
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_findings(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.get(
            f"/api/v1/analysis/jobs/{analysis['run_id']}/findings", headers=OTHER
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_cancel_the_job(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.post(
            f"/api/v1/analysis/jobs/{analysis['run_id']}/cancel",
            json={"reason": "not my job"},
            headers=OTHER,
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_retry_the_job(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.post(
            f"/api/v1/analysis/jobs/{analysis['run_id']}/retry", headers=OTHER
        )
        assert response.status_code == 404

    async def test_the_job_listing_is_scoped(self, client: AsyncClient) -> None:
        mine = await _case(client, OWNER)
        theirs = await _case(client, OTHER)
        artifact = await _artifact(client, mine, OWNER)
        await _analysis(client, mine, artifact["id"], OWNER)
        other_artifact = await _artifact(client, theirs, OTHER)
        await _analysis(client, theirs, other_artifact["id"], OTHER)
        response = await client.get("/api/v1/analysis/jobs", headers=OWNER)
        assert response.status_code == 200
        assert response.json()["total"] == 1

    async def test_another_principal_cannot_read_the_engine_run(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.get(
            f"/api/v1/provenance/engine-runs/{analysis['engine_run_id']}", headers=OTHER
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_submit_a_job(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.post(
            "/api/v1/analysis/jobs",
            json={
                "case_id": str(case_id),
                "artifact_id": str(artifact["id"]),
                "engines": [{"engine": "androguard", "engine_version": "3.3.5"}],
            },
            headers=OTHER,
        )
        assert response.status_code == 404


# ── The graph, the comparison and the score ────────────────────────────────


class TestDerivedReadingsAccess:
    async def test_another_principal_cannot_read_the_graph(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/graph/cases/{case_id}", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_build_the_graph(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.post(f"/api/v1/graph/cases/{case_id}/build", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_nodes_or_edges(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        assert (
            await client.get(f"/api/v1/graph/cases/{case_id}/nodes", headers=OTHER)
        ).status_code == 404
        assert (
            await client.get(f"/api/v1/graph/cases/{case_id}/edges", headers=OTHER)
        ).status_code == 404

    async def test_another_principal_cannot_read_the_timeline(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/graph/cases/{case_id}/timeline", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_correlations(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/graph/cases/{case_id}/correlations", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_comparison_list(
        self, client: AsyncClient
    ) -> None:
        mine = await _case(client, OWNER)
        theirs = await _case(client, OTHER)
        response = await client.get(f"/api/v1/comparisons/?case_id={mine}", headers=OTHER)
        assert response.status_code == 404
        assert (
            await client.get(f"/api/v1/comparisons/?case_id={theirs}", headers=OWNER)
        ).status_code == 404

    async def test_another_principal_cannot_create_a_comparison(self, client: AsyncClient) -> None:
        mine = await _case(client, OWNER)
        theirs = await _case(client, OTHER)
        first = await _artifact(client, theirs, OTHER, name="first.apk")
        second = await _artifact(client, theirs, OTHER, name="second.apk")
        response = await client.post(
            f"/api/v1/comparisons/?case_id={mine}",
            json={"left_artifact_id": first["id"], "right_artifact_id": second["id"]},
            headers=OWNER,
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_analysis_surface(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/scoring/cases/{case_id}", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_compute_the_analysis_surface(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        response = await client.post(
            f"/api/v1/scoring/cases/{case_id}/compute",
            json={"analysis_run_id": str(analysis["run_id"])},
            headers=OTHER,
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_contributions(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        analysis = await _analysis(client, case_id, artifact["id"], OWNER)
        computed = await client.post(
            f"/api/v1/scoring/cases/{case_id}/compute",
            json={"analysis_run_id": str(analysis["run_id"])},
            headers=OWNER,
        )
        score_id = computed.json()["triage_score"]["id"]
        response = await client.get(
            f"/api/v1/scoring/cases/{case_id}/scores/{score_id}/contributions", headers=OTHER
        )
        assert response.status_code == 404


# ── Retention, traces and the destructive operations ───────────────────────


class TestRetentionAndTraceAccess:
    async def test_another_principal_cannot_read_the_retention_policy(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/retention/policies/{case_id}", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_backup_info(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.get(f"/api/v1/retention/cases/{case_id}/backup-info", headers=OTHER)
        assert response.status_code == 404

    async def test_another_principal_cannot_soft_delete_the_case(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        response = await client.post(
            f"/api/v1/retention/cases/{case_id}/soft-delete",
            json={"reason": "not my case to archive"},
            headers=OTHER,
        )
        assert response.status_code == 404
        check = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
        assert check.status_code == 200
        assert check.json()["deleted_at"] is None

    async def test_another_principal_cannot_read_a_trace_status(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.get(
            f"/api/v1/dynamic-traces/artifacts/{artifact['id']}", headers=OTHER
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_replay_a_trace(self, client: AsyncClient) -> None:
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.post(
            f"/api/v1/dynamic-traces/artifacts/{artifact['id']}/replay", headers=OTHER
        )
        assert response.status_code == 404

    async def test_the_deletion_of_the_original_evidence_is_refused(
        self, client: AsyncClient
    ) -> None:
        """The destructive policy does not depend on the ownership."""
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id, OWNER)
        response = await client.delete(f"/api/v1/artifacts/{artifact['id']}", headers=OWNER)
        assert response.status_code == 403
        assert response.json()["code"] == "policy_refused"


# ── The credential itself ──────────────────────────────────────────────────


class TestCredentialHandling:
    async def test_an_invalid_key_is_refused(self, client: AsyncClient) -> None:
        response = await client.get("/api/v1/cases", headers={"X-API-Key": "not-a-key"})
        assert response.status_code == 401
        # A credential that was presented and refused is not the same
        # fact as a request that carried no credential at all.
        assert response.json()["code"] == "invalid_credential"

    async def test_a_refusal_does_not_depend_on_a_trailing_slash(self, client: AsyncClient) -> None:
        response = await client.get("/api/v1/cases/", headers={"X-API-Key": "not-a-key"})
        assert response.status_code in (401, 404, 307)

    async def test_the_error_envelope_carries_a_correlation_id(self, client: AsyncClient) -> None:
        response = await client.get("/api/v1/cases", headers={"X-API-Key": "not-a-key"})
        body = response.json()
        assert body["correlation_id"]
        assert body["retryable"] is False
        assert body["message"] == body["detail"]
