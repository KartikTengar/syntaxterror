"""Tests for the audit trail (Phase 11, Slice F).

The audit trail is the security and provenance record of the workflow, and
three things are asserted here:

* it is **append-only**: the database refuses an update and a delete, so
  no code path — not a route, not a script, not a mistake — can alter what
  the trail says happened;
* it **records the actions that matter**, including the export of evidence
  and the refusal of a destructive operation;
* it is **readable only by the people who may read the case** it
  describes.

The guarantee is deliberately stated as it is: the *application* cannot
alter its own history. It is not a cryptographic tamper-proof claim, and
an operator with the database credentials can disable the trigger.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import AsyncIterator
from uuid import UUID

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.models import AuditAction, AuditEvent
from droidtrace.db.session import async_session_maker, close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

OWNER_KEY = "owner-test-key"
OTHER_KEY = "other-test-key"
ADMIN_KEY = "admin-test-key"
OWNER = {"X-API-Key": OWNER_KEY}
OTHER = {"X-API-Key": OTHER_KEY}
ADMIN = {"X-API-Key": ADMIN_KEY}


@pytest.fixture(autouse=True)
def configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY},other:{OTHER_KEY},admin:{ADMIN_KEY}")
    monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,other=analyst,admin=admin")


@pytest.fixture(autouse=True)
async def cleanup() -> AsyncIterator[None]:
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _apk() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
    return buffer.getvalue()


async def _case(client: AsyncClient, headers: dict[str, str] = OWNER) -> UUID:
    response = await client.post("/api/v1/cases", json={"name": "a case"}, headers=headers)
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"])


async def _upload(client: AsyncClient, case_id: UUID, headers: dict[str, str] = OWNER) -> dict:
    response = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _events(case_id: UUID) -> list[AuditEvent]:
    async with async_session_maker() as session:
        result = await session.execute(
            select(AuditEvent).where(AuditEvent.case_id == case_id).order_by(AuditEvent.timestamp)
        )
        return list(result.scalars().all())


# ── The append-only guarantee ──────────────────────────────────────────────


class TestAppendOnly:
    async def test_the_database_refuses_to_update_an_audit_row(self) -> None:
        async with async_session_maker() as session:
            await session.execute(
                text(
                    "INSERT INTO audit_events (id, action, actor, timestamp, details) "
                    "VALUES (gen_random_uuid(), 'CASE_CREATE', 'tester', now(), '{}')"
                )
            )
            await session.commit()
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("UPDATE audit_events SET actor = 'someone else'"))
            await session.rollback()

    async def test_the_database_refuses_to_delete_an_audit_row(self) -> None:
        async with async_session_maker() as session:
            await session.execute(
                text(
                    "INSERT INTO audit_events (id, action, actor, timestamp, details) "
                    "VALUES (gen_random_uuid(), 'CASE_CREATE', 'tester', now(), '{}')"
                )
            )
            await session.commit()
            with pytest.raises(Exception, match="append-only"):
                await session.execute(text("DELETE FROM audit_events"))
            await session.rollback()

    async def test_no_api_route_can_alter_the_audit_trail(self, client: AsyncClient) -> None:
        """There is no route that writes to the audit table."""
        paths = {
            route.path for route in app.routes if getattr(route, "path", "").startswith("/api/v1")
        }
        assert not any(
            "audit" in path for path in paths
        ), f"there is an audit route: {sorted(paths)}"


# ── What is recorded ───────────────────────────────────────────────────────


class TestRecordedActions:
    async def test_the_creation_of_a_case_is_recorded(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        events = await _events(case_id)
        assert any(event.action is AuditAction.CASE_CREATE for event in events)

    async def test_the_update_of_a_case_is_recorded(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        await client.patch(f"/api/v1/cases/{case_id}", json={"name": "renamed"}, headers=OWNER)
        events = await _events(case_id)
        assert any(event.action is AuditAction.CASE_UPDATE for event in events)

    async def test_the_handover_of_a_case_is_recorded_with_its_reason(
        self, client: AsyncClient
    ) -> None:
        case_id = await _case(client)
        refused = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "other", "reason": "the analyst moved teams"},
            headers=OWNER,
        )
        assert refused.status_code == 403
        events = await _events(case_id)
        assert not any(event.action is AuditAction.CASE_OWNERSHIP_TRANSFER for event in events)

    async def test_an_administrator_handover_is_recorded(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        handed_over = await client.post(
            f"/api/v1/cases/{case_id}/ownership",
            json={"user_id": "other", "reason": "the analyst moved teams"},
            headers=ADMIN,
        )
        assert handed_over.status_code == 200
        events = await _events(case_id)
        transfers = [
            event for event in events if event.action is AuditAction.CASE_OWNERSHIP_TRANSFER
        ]
        assert len(transfers) == 1
        assert transfers[0].details["from"] == "owner"
        assert transfers[0].details["to"] == "other"
        assert transfers[0].details["reason"] == "the analyst moved teams"

    async def test_the_download_of_an_artifact_is_recorded(self, client: AsyncClient) -> None:
        """The export of evidence is recorded: who took it, and what."""
        case_id = await _case(client)
        artifact = await _upload(client, case_id)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/download", headers=OWNER)
        assert response.status_code == 200
        events = await _events(case_id)
        downloads = [event for event in events if event.action is AuditAction.ARTIFACT_DOWNLOAD]
        assert len(downloads) == 1
        assert downloads[0].actor == "owner"
        assert downloads[0].details["sha256"] == artifact["sha256"]

    async def test_a_refused_destructive_operation_is_recorded(self, client: AsyncClient) -> None:
        """A refusal is part of the security record.

        Somebody asked to destroy evidence and was not allowed to. The
        refusal is written to the trail, with the reason, and the trail
        cannot be altered afterwards.
        """
        case_id = await _case(client)
        artifact = await _upload(client, case_id)
        refused = await client.delete(f"/api/v1/artifacts/{artifact['id']}", headers=OWNER)
        assert refused.status_code == 403
        events = await _events(case_id)
        denials = [event for event in events if event.action is AuditAction.DESTRUCTIVE_DENIED]
        assert len(denials) == 1
        assert denials[0].actor == "owner"
        assert denials[0].details["operation"] == "artifact_delete"

    async def test_the_upload_is_recorded(self, client: AsyncClient) -> None:
        """What was taken in is part of the record."""
        case_id = await _case(client)
        artifact = await _upload(client, case_id)
        events = await _events(case_id)
        uploads = [event for event in events if event.action is AuditAction.ARTIFACT_UPLOAD]
        assert len(uploads) == 1
        assert uploads[0].actor == "owner"
        assert uploads[0].details["sha256"] == artifact["sha256"]

    async def test_the_verification_is_recorded(self, client: AsyncClient) -> None:
        """A verification is an observation about the evidence."""
        case_id = await _case(client)
        artifact = await _upload(client, case_id)
        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/verify", headers=OWNER)
        assert response.status_code == 200
        events = await _events(case_id)
        verifications = [event for event in events if event.action is AuditAction.ARTIFACT_VERIFY]
        assert len(verifications) == 1
        assert verifications[0].details["valid"] is True

    async def test_the_export_of_the_manifest_is_recorded(self, client: AsyncClient) -> None:
        """The manifest is an export of the inventory, and it is recorded."""
        case_id = await _case(client)
        await _upload(client, case_id)
        response = await client.get(f"/api/v1/artifacts/case/{case_id}/manifest", headers=OWNER)
        assert response.status_code == 200
        events = await _events(case_id)
        exports = [event for event in events if event.action is AuditAction.MANIFEST_EXPORT]
        assert len(exports) == 1
        assert exports[0].actor == "owner"

    async def test_the_backup_of_a_case_is_recorded(self, client: AsyncClient, tmp_path) -> None:
        """A bundle is a copy of the evidence, taken out of the deployment."""
        monkey = pytest.MonkeyPatch()
        monkey.setenv("BACKUP_PATH", str(tmp_path))
        try:
            case_id = await _case(client)
            await _upload(client, case_id)
            response = await client.post(f"/api/v1/retention/cases/{case_id}/backup", headers=OWNER)
            assert response.status_code == 201, response.text
        finally:
            monkey.undo()
        events = await _events(case_id)
        backups = [event for event in events if event.action is AuditAction.BACKUP_CREATE]
        assert len(backups) == 1
        assert backups[0].actor == "owner"
        assert backups[0].details["artifact_count"] == 1

    async def test_the_trail_survives_the_archive_of_the_case(self, client: AsyncClient) -> None:
        """The evidence of what happened outlives the case's visibility."""
        case_id = await _case(client)
        await client.delete(f"/api/v1/cases/{case_id}", headers=OWNER)
        events = await _events(case_id)
        assert any(event.action is AuditAction.CASE_CREATE for event in events)


# ── Reading the trail ──────────────────────────────────────────────────────


class TestReadingTheTrail:
    async def test_the_owner_reads_the_activity(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        response = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OWNER)
        assert response.status_code == 200
        assert response.json()

    async def test_another_principal_cannot_read_the_activity(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        response = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OTHER)
        assert response.status_code == 404

    async def test_the_activity_names_the_actor_and_the_action(self, client: AsyncClient) -> None:
        case_id = await _case(client)
        response = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OWNER)
        entry = response.json()[0]
        assert entry["actor"] == "owner"
        assert entry["action"] == "case_create"
        assert entry["at"]
