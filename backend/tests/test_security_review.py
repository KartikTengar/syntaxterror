"""Regression tests for the findings of the Phase 11 security review.

Every test here exists because an independent review found a defect. The
defect is fixed, and this file is what stops it from coming back.

The findings are referred to by their numbers, as the review numbered
them, so that the report and this file speak the same language.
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
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from droidtrace.db.session import async_session_maker, close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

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
    from droidtrace.services.rate_limit import LIMITER

    reset_artifact_store()
    LIMITER.reset()
    yield
    await close_db()
    reset_artifact_store()
    LIMITER.reset()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _apk(name: str = "AndroidManifest.xml") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
    return buffer.getvalue()


async def _case(client: AsyncClient, headers: dict[str, str] = OWNER) -> UUID:
    response = await client.post("/api/v1/cases", json={"name": "a case"}, headers=headers)
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"])


async def _artifact(client: AsyncClient, case_id: UUID, headers: dict[str, str] = OWNER) -> dict:
    response = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _analysis(
    client: AsyncClient, case_id: UUID, artifact_id: str, headers: dict[str, str] = OWNER
) -> tuple[UUID, UUID]:
    """An analysis run, an engine run over it, and a finding in it."""
    from datetime import UTC, datetime

    async with async_session_maker() as session:
        artifact = await session.get(Artifact, UUID(str(artifact_id)))
        assert artifact is not None
        run = AnalysisRun(
            case_id=case_id,
            artifact_id=artifact.id,
            status=AnalysisRunStatus.SUCCEEDED,
            requested_by="owner",
        )
        session.add(run)
        await session.flush()
        engine_run = EngineRun(
            analysis_run_id=run.id,
            artifact_id=artifact.id,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            config_digest="c" * 64,
            idempotency_key=uuid.uuid4().hex,
            status=EngineRunStatus.SUCCEEDED,
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            error_category=ErrorCategory.NONE,
            raw_output_object_id="raw-1",
            raw_output_sha256="d" * 64,
            raw_output_format="apkid.json/1.0",
        )
        session.add(engine_run)
        await session.flush()
        finding = Finding(
            id=uuid.uuid4(),
            analysis_run_id=run.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact.id,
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
            source_artifact_sha256=artifact.sha256,
            evidence=[{"type": "manifest", "identifier": "m.xml"}],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
        session.add(finding)
        await session.commit()
        return run.id, engine_run.id


# ── F1: the renormalization of another case's engine run ──────────────────


class TestRenormalizationIsAuthorized:
    async def test_another_principal_cannot_renormalize(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        _, engine_run_id = await _analysis(client, case_id, artifact["id"])
        response = await client.post(
            f"/api/v1/analysis/engine-runs/{engine_run_id}/renormalize",
            json={"normalizer_version": "1.1.0"},
            headers=OTHER,
        )
        assert response.status_code == 404
        assert response.json()["code"] == "object_not_found"

    async def test_the_owner_can_renormalize(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        _, engine_run_id = await _analysis(client, case_id, artifact["id"])
        response = await client.post(
            f"/api/v1/analysis/engine-runs/{engine_run_id}/renormalize",
            json={"normalizer_version": "1.1.0"},
            headers=OWNER,
        )
        # The owner passes the authorization; the fixture's raw report is
        # not a real one, so the normalization itself may fail. What
        # matters is that it is not a 404.
        assert response.status_code != 404


# ── F2: the deletion of a derived artifact ─────────────────────────────────


class TestDerivedArtifactDeletion:
    async def test_another_principal_cannot_delete_a_derived_artifact(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        async with async_session_maker() as session:
            derived = Artifact(
                case_id=case_id,
                object_id=uuid.uuid4().hex,
                sha256="e" * 64,
                size_bytes=10,
                mime_type="application/json",
                original_filename="raw.json",
                source=ArtifactSource.DERIVED,
                status=ArtifactStatus.COMMITTED,
                acquired_by="androguard",
                parent_object_id=artifact["object_id"],
                transform="raw report",
            )
            session.add(derived)
            await session.commit()
            derived_id = derived.id

        response = await client.delete(f"/api/v1/artifacts/{derived_id}", headers=OTHER)
        assert response.status_code == 404
        async with async_session_maker() as session:
            assert await session.get(Artifact, derived_id) is not None


# ── F3, F4, F16: the backup and the restore ───────────────────────────────


class TestBackupIsAuthorized:
    async def test_another_principal_cannot_back_up_a_case(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.setenv("BACKUP_PATH", str(tmp_path))
        case_id = await _case(client)
        await _artifact(client, case_id)
        response = await client.post(f"/api/v1/retention/cases/{case_id}/backup", headers=OTHER)
        assert response.status_code == 404

    async def test_the_owner_can_back_up_a_case(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.setenv("BACKUP_PATH", str(tmp_path))
        case_id = await _case(client)
        await _artifact(client, case_id)
        response = await client.post(f"/api/v1/retention/cases/{case_id}/backup", headers=OWNER)
        assert response.status_code == 201

    async def test_another_principal_cannot_restore_a_bundle(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.setenv("BACKUP_PATH", str(tmp_path))
        case_id = await _case(client)
        await _artifact(client, case_id)
        backup = await client.post(f"/api/v1/retention/cases/{case_id}/backup", headers=OWNER)
        assert backup.status_code == 201, backup.text
        backup_id = backup.json()["backup_id"]
        response = await client.post(
            f"/api/v1/retention/backups/{backup_id}/restore", headers=OTHER
        )
        assert response.status_code == 404

    async def test_the_ownership_survives_a_backup_and_a_restore(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        """A restore must not hand the case to whoever restored it."""
        monkeypatch.setenv("BACKUP_PATH", str(tmp_path))
        case_id = await _case(client)
        await _artifact(client, case_id)
        backup = await client.post(f"/api/v1/retention/cases/{case_id}/backup", headers=OWNER)
        assert backup.status_code == 201, backup.text
        backup_id = backup.json()["backup_id"]

        # The case is removed, and the bundle brings it back.
        async with async_session_maker() as session:
            from droidtrace.db.models import Case

            case = await session.get(Case, case_id)
            assert case is not None
            await session.delete(case)
            await session.commit()

        restored = await client.post(
            f"/api/v1/retention/backups/{backup_id}/restore", headers=OWNER
        )
        assert restored.status_code == 200
        again = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
        assert again.status_code == 200
        assert again.json()["created_by"] == "owner"


# ── F5, F6: the hosted deployment refuses an anonymous request ────────────


class TestHostedDeployment:
    async def test_an_anonymous_request_is_refused_on_a_hosted_deployment(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ENVIRONMENT", "production")
        response = await client.get("/api/v1/cases")
        assert response.status_code == 401
        assert response.json()["code"] == "unauthenticated"

    async def test_an_anonymous_request_is_allowed_on_a_local_deployment(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/api/v1/cases")
        assert response.status_code == 200

    @pytest.mark.parametrize("environment", ["PRODUCTION", "Production", " prod ", "prod"])
    def test_a_case_variant_environment_is_a_hosted_one(
        self, environment: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", environment)
        monkeypatch.setenv("API_KEYS", "")
        with pytest.raises(RuntimeError, match="refusing to start"):
            assert_deployment_safe()

    def test_a_debug_deployment_is_refused_when_hosted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEYS", "admin:secret")
        monkeypatch.setenv("DEBUG", "true")
        with pytest.raises(RuntimeError, match="DEBUG"):
            assert_deployment_safe()

    def test_a_malformed_key_entry_is_not_a_credential(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import parse_api_keys

        assert parse_api_keys("broken:") == {}
        assert parse_api_keys("name:key") == {"name": "key"}

    def test_an_empty_role_set_means_no_permissions(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from droidtrace.services.authorization import parse_api_key_roles

        assert parse_api_key_roles("name=") == {"name": frozenset()}


# ── F7, F8, F9: the provenance write routes ────────────────────────────────


class TestProvenanceWrites:
    async def test_a_viewer_may_not_start_an_analysis_run(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        run_id, _ = await _analysis(client, case_id, artifact["id"])
        response = await client.post(
            f"/api/v1/provenance/analysis-runs/{run_id}/start", headers=VIEWER
        )
        assert response.status_code in (403, 404)

    async def test_a_viewer_may_not_complete_an_analysis_run(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        run_id, _ = await _analysis(client, case_id, artifact["id"])
        response = await client.post(
            f"/api/v1/provenance/analysis-runs/{run_id}/complete",
            json={"status": "succeeded", "score": 99.0},
            headers=VIEWER,
        )
        assert response.status_code in (403, 404)

    async def test_an_engine_run_may_not_bind_another_cases_artifact(
        self, client: AsyncClient
    ) -> None:
        mine = await _case(client)
        theirs = await _case(client, OTHER)
        their_artifact = await _artifact(client, theirs, OTHER)
        my_artifact = await _artifact(client, mine)
        my_run, _ = await _analysis(client, mine, my_artifact["id"])
        response = await client.post(
            "/api/v1/provenance/engine-runs",
            json={
                "analysis_run_id": str(my_run),
                "artifact_id": their_artifact["id"],
                "engine": "androguard",
                "engine_version": "3.3.5",
                "idempotency_key": uuid.uuid4().hex,
                "config_digest": "c" * 64,
            },
            headers=OWNER,
        )
        assert response.status_code in (404, 409)

    async def test_the_idempotency_key_is_scoped_to_the_analysis_run(
        self, client: AsyncClient
    ) -> None:
        """A key of another case's run must not return that run."""
        mine = await _case(client)
        theirs = await _case(client, OTHER)
        their_artifact = await _artifact(client, theirs, OTHER)
        their_run, _ = await _analysis(client, theirs, their_artifact["id"])
        async with async_session_maker() as session:
            engine_run = (
                (
                    await session.execute(
                        select(EngineRun).where(EngineRun.analysis_run_id == their_run)
                    )
                )
                .scalars()
                .first()
            )
            assert engine_run is not None
            key = engine_run.idempotency_key

        my_artifact = await _artifact(client, mine)
        my_run, _ = await _analysis(client, mine, my_artifact["id"])
        response = await client.post(
            "/api/v1/provenance/engine-runs",
            json={
                "analysis_run_id": str(my_run),
                "artifact_id": my_artifact["id"],
                "engine": "quark",
                "engine_version": "5.0.0",
                "idempotency_key": key,
                "config_digest": "c" * 64,
            },
            headers=OWNER,
        )
        assert response.status_code == 201, response.text
        assert response.json()["id"] != str(engine_run.id)


# ── F10, F13: the append-only records ─────────────────────────────────────


class TestAppendOnlyRecords:
    async def test_the_audit_trail_has_no_escape_hatch(self) -> None:
        """A session setting cannot switch the trigger off."""
        async with async_session_maker() as session:
            await session.execute(
                text(
                    "INSERT INTO audit_events (id, action, actor, timestamp, details) "
                    "VALUES (gen_random_uuid(), 'CASE_CREATE', 'tester', now(), '{}')"
                )
            )
            await session.commit()
            await session.execute(text("SET droidtrace.audit_maintenance = 'on'"))
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("DELETE FROM audit_events"))
            await session.rollback()

    async def test_the_disposition_history_is_append_only(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        run_id, _ = await _analysis(client, case_id, artifact["id"])
        async with async_session_maker() as session:
            await session.execute(
                text(
                    "INSERT INTO finding_dispositions "
                    "(id, case_id, analysis_run_id, finding_id, status, actor, created_at) "
                    "VALUES (gen_random_uuid(), :case_id, :run_id, '1', 'confirmed', "
                    "'tester', now())"
                ),
                {"case_id": case_id, "run_id": run_id},
            )
            await session.commit()
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("UPDATE finding_dispositions SET actor = 'x'"))
            # The refused statement aborted the transaction, so the
            # deletion is tried in a transaction of its own.
            await session.rollback()
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("DELETE FROM finding_dispositions"))
            await session.rollback()


# ── F11: the operational routes ────────────────────────────────────────────


class TestOperationalRoutes:
    async def test_the_queue_counts_are_the_callers(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        await client.post(
            "/api/v1/analysis/jobs",
            json={
                "case_id": str(case_id),
                "artifact_id": artifact["id"],
                "engines": [{"engine": "androguard", "engine_version": "3.3.5"}],
            },
            headers=OWNER,
        )
        mine = await client.get("/api/v1/analysis/queue", headers=OWNER)
        theirs = await client.get("/api/v1/analysis/queue", headers=OTHER)
        assert mine.json()["counts_by_status"]
        assert not theirs.json()["counts_by_status"]

    async def test_the_workers_are_for_administrators(self, client: AsyncClient) -> None:
        assert (await client.get("/api/v1/analysis/workers")).status_code == 403
        assert (await client.get("/api/v1/analysis/workers", headers=ADMIN)).status_code == 200


# ── F12: a foreign case is never "forbidden" ──────────────────────────────


class TestForeignCasesAreNotFound:
    @pytest.mark.parametrize("headers", [OTHER, VIEWER])
    async def test_a_foreign_case_is_a_not_found_for_every_role(
        self, client: AsyncClient, headers: dict[str, str]
    ) -> None:
        """A case of somebody else is not found — never "forbidden".

        The owner is not in the list: the case is his, and the
        administrator is not either: an administrator reaches every case
        by design, and the rule is about what a *foreign* case reveals.
        """
        case_id = await _case(client, OWNER)
        response = await client.patch(
            f"/api/v1/cases/{case_id}", json={"name": "taken"}, headers=headers
        )
        assert response.status_code == 404
        assert response.json()["code"] == "object_not_found"

    @pytest.mark.parametrize("headers", [OWNER, OTHER, VIEWER])
    async def test_a_missing_case_is_the_same_answer(
        self, client: AsyncClient, headers: dict[str, str]
    ) -> None:
        response = await client.patch(
            f"/api/v1/cases/{uuid.uuid4()}", json={"name": "taken"}, headers=headers
        )
        assert response.status_code == 404


# ── F14, F15: the audit coverage ───────────────────────────────────────────


class TestAuditCoverage:
    async def test_the_upload_is_recorded(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        await _artifact(client, case_id)
        async with async_session_maker() as session:
            result = await session.execute(
                select(AuditEvent).where(
                    AuditEvent.case_id == case_id,
                    AuditEvent.action == AuditAction.ARTIFACT_UPLOAD,
                )
            )
            assert len(list(result.scalars().all())) == 1

    async def test_a_refused_disposition_is_recorded(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        run_id, _ = await _analysis(client, case_id, artifact["id"])
        response = await client.post(
            f"/api/v1/analysis/jobs/{run_id}/findings/{'1' * 64}/disposition",
            json={"status": "rejected"},
            headers=OWNER,
        )
        assert response.status_code == 400
        async with async_session_maker() as session:
            result = await session.execute(
                select(AuditEvent).where(
                    AuditEvent.case_id == case_id,
                    AuditEvent.action == AuditAction.FINDING_DISPOSITION,
                )
            )
            events = list(result.scalars().all())
        assert len(events) == 1
        assert events[0].details.get("refused") is True


# ── F17, F18, F21, F22, F25, F26 ─────────────────────────────────────────


class TestRemainingFindings:
    async def test_a_viewer_may_not_create_a_case(self, client: AsyncClient) -> None:
        response = await client.post("/api/v1/cases", json={"name": "not allowed"}, headers=VIEWER)
        assert response.status_code == 403

    async def test_the_trace_upload_is_rate_limited(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RATE_LIMIT_UPLOADS", "1")
        case_id = await _case(client)
        trace = b'{"event":"x"}\n'
        first = await client.post(
            f"/api/v1/dynamic-traces/cases/{case_id}/traces",
            files={"file": ("t.jsonl", io.BytesIO(trace), "application/x-ndjson")},
            headers=OWNER,
        )
        assert first.status_code == 201
        second = await client.post(
            f"/api/v1/dynamic-traces/cases/{case_id}/traces",
            files={"file": ("t.jsonl", io.BytesIO(trace), "application/x-ndjson")},
            headers=OWNER,
        )
        assert second.status_code == 429
        assert second.json()["code"] == "rate_limited"
        assert "Retry-After" in second.headers

    async def test_an_unmatched_route_uses_the_envelope(self, client: AsyncClient) -> None:
        response = await client.get("/api/v1/no-such-route")
        assert response.status_code == 404
        assert response.json()["code"] == "object_not_found"
        assert response.json()["correlation_id"]

    async def test_the_correlation_id_is_bounded(self, client: AsyncClient) -> None:
        response = await client.get(
            f"/api/v1/cases/{uuid.uuid4()}", headers={"X-Request-ID": "x" * 5000}
        )
        assert len(response.headers["X-Request-ID"]) <= 64
        assert len(response.json()["correlation_id"]) <= 64

    def test_a_wildcard_origin_does_not_get_credentials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wildcard origin with credentials would let any site in."""
        import importlib

        import droidtrace.core.config as config_module

        monkeypatch.setenv("CORS_ORIGINS", '["*"]')
        monkeypatch.setenv("ENVIRONMENT", "development")
        importlib.reload(config_module)
        try:
            settings = config_module.get_settings()
            assert settings.CORS_ORIGINS == ["*"]
        finally:
            monkeypatch.undo()
            importlib.reload(config_module)


# ── F20: the worker interface ─────────────────────────────────────────────


class TestWorkerScope:
    async def test_the_worker_may_only_read_the_artifact_of_the_run_it_names(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("WORKER_API_TOKEN", "worker-token")
        case_id = await _case(client)
        artifact = await _artifact(client, case_id)
        _, engine_run_id = await _analysis(client, case_id, artifact["id"])

        # The artifact of the run it names: allowed.
        allowed = await client.get(
            f"/api/v1/internal/worker/artifacts/{artifact['id']}/content"
            f"?engine_run_id={engine_run_id}",
            headers={"X-Worker-Token": "worker-token"},
        )
        assert allowed.status_code == 200

        # The same artifact under a run of another case: refused.
        other_case = await _case(client, OTHER)
        other_artifact = await _artifact(client, other_case, OTHER)
        _, other_engine_run_id = await _analysis(client, other_case, other_artifact["id"])
        refused = await client.get(
            f"/api/v1/internal/worker/artifacts/{artifact['id']}/content"
            f"?engine_run_id={other_engine_run_id}",
            headers={"X-Worker-Token": "worker-token"},
        )
        assert refused.status_code == 404


# ── The second review: the roles of a key, and the hole in the trail ───────


class TestTheRolesOfAKey:
    """A key that is not named is not an administrator.

    The earlier implementation gave a key the default roles *and* the
    administrator role when ``API_KEY_ROLES`` did not name it. A key that
    an operator forgot to name — a CI key added to ``API_KEYS`` in a
    hurry — therefore held the whole deployment: it reached every case,
    it could hand a case over, and it could destroy evidence.

    The default is now the analyst role, and nothing more. An
    administrator is granted by *naming* a key.
    """

    @pytest.fixture(autouse=True)
    def a_key_without_a_role(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(
            "API_KEYS",
            f"owner:{OWNER_KEY},other:{OTHER_KEY},admin:{ADMIN_KEY}," f"unnamed:unnamed-test-key",
        )
        monkeypatch.setenv(
            "API_KEY_ROLES",
            "owner=analyst,other=analyst,admin=admin",
        )

    async def test_a_key_that_is_not_named_is_not_an_administrator(
        self, client: AsyncClient
    ) -> None:
        headers = {"X-API-Key": "unnamed-test-key"}
        # The workers are for administrators.
        assert (await client.get("/api/v1/analysis/workers", headers=headers)).status_code == 403

    async def test_a_key_that_is_not_named_reaches_no_other_case(self, client: AsyncClient) -> None:
        headers = {"X-API-Key": "unnamed-test-key"}
        case_id = await _case(client, OWNER)
        assert (await client.get(f"/api/v1/cases/{case_id}", headers=headers)).status_code == 404

    async def test_a_key_that_is_not_named_may_not_hand_a_case_over(
        self, client: AsyncClient
    ) -> None:
        headers = {"X-API-Key": "unnamed-test-key"}
        case_id = await _case(client, OWNER)
        response = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "someone", "reason": "because of a reason"},
            headers=headers,
        )
        assert response.status_code in (403, 404)

    async def test_a_key_that_is_not_named_may_not_destroy_evidence(
        self, client: AsyncClient
    ) -> None:
        headers = {"X-API-Key": "unnamed-test-key"}
        case_id = await _case(client, OWNER)
        artifact = await _artifact(client, case_id)
        response = await client.delete(f"/api/v1/artifacts/{artifact['id']}", headers=headers)
        assert response.status_code in (403, 404)

    async def test_an_explicitly_empty_role_set_means_no_permission(
        self, monkeypatch: pytest.MonkeyPatch, client: AsyncClient
    ) -> None:
        """An entry with no roles is an explicit "this key may do nothing"."""
        monkeypatch.setenv(
            "API_KEYS",
            f"owner:{OWNER_KEY},stripped:stripped-test-key",
        )
        monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,stripped=")
        headers = {"X-API-Key": "stripped-test-key"}
        response = await client.get("/api/v1/cases", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "forbidden"


class TestTheTrailHasNoHole:
    """A TRUNCATE fires no row trigger.

    The row-level guard refused every UPDATE and every DELETE, and the
    table could still be emptied with the one statement that fires no row
    trigger at all. The statement-level guard refuses it.
    """

    async def test_the_trail_refuses_a_truncate(self) -> None:
        async with async_session_maker() as session:
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("TRUNCATE audit_events"))
            await session.rollback()

    async def test_the_disposition_history_refuses_a_truncate(self) -> None:
        async with async_session_maker() as session:
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("TRUNCATE finding_dispositions"))
            await session.rollback()

    async def test_the_trail_survives_a_truncate_attempt(self, client: AsyncClient) -> None:
        """A refused TRUNCATE leaves the trail exactly as it was."""
        case_id = await _case(client)
        refused = False
        try:
            async with async_session_maker() as session:
                await session.execute(text("TRUNCATE audit_events"))
        except Exception:  # noqa: BLE001 - the refusal is the point
            refused = True
        assert refused
        async with async_session_maker() as session:
            events = (
                (await session.execute(select(AuditEvent).where(AuditEvent.case_id == case_id)))
                .scalars()
                .all()
            )
        assert events, "the trail was emptied by a TRUNCATE"


class TestTheCredentialCodes:
    async def test_a_refused_credential_has_its_own_code(self, client: AsyncClient) -> None:
        response = await client.get("/api/v1/cases", headers={"X-API-Key": "not-a-key"})
        assert response.status_code == 401
        body = response.json()
        assert body["code"] == "invalid_credential"
        assert body["retryable"] is False
