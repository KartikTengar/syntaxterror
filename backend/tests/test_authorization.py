"""Tests for the Phase 02 authorization policy and destructive-operation guard.

The security posture under test:

* permanent case deletion is refused unless the deployment explicitly enables
  destructive operations *and* the request presents a valid admin API key;
* deletion of original evidence is treated the same way;
* soft deletion never removes bytes;
* bytes shared with another artifact record survive a permanent deletion;
* the audit trail of an authorized permanent deletion survives the deletion.
"""

import io
from uuid import UUID, uuid4

import pytest
from droidtrace.artifact_store.factory import get_artifact_store, reset_artifact_store
from droidtrace.artifact_store.interface import NotFoundError
from droidtrace.db.models import Artifact, ArtifactSource, ArtifactStatus, AuditEvent
from droidtrace.db.session import close_db, get_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

ADMIN_KEY = "admin-test-key"
ADMIN_HEADERS = {"X-API-Key": ADMIN_KEY}


@pytest.fixture(autouse=True)
async def cleanup():
    """Reset global state before and after each test."""
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client():
    """Create test client."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
async def test_case(client: AsyncClient) -> UUID:
    """Create a test case."""
    response = await client.post("/api/v1/cases", json={"name": "Auth Test Case"})
    assert response.status_code == 201
    return UUID(response.json()["id"])


def create_test_apk() -> bytes:
    """Create a minimal valid APK/ZIP file for testing.

    The entry timestamps are pinned: a ZIP header records the modification
    time of every entry, so an unpinned archive would differ between two
    calls made in different seconds. The tests that upload "the same bytes
    twice" would then be testing the clock rather than the deduplication.
    """
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
        dex = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(dex, "dex\n035")
    return buf.getvalue()


async def upload_apk(client: AsyncClient, case_id: UUID, name: str = "test.apk") -> dict:
    """Upload the synthetic APK into a case and return the artifact record."""
    response = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={
            "file": (name, io.BytesIO(create_test_apk()), "application/vnd.android.package-archive")
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def destructive_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable destructive operations and configure an admin API key."""
    monkeypatch.setenv("DESTRUCTIVE_OPERATIONS_ENABLED", "true")
    monkeypatch.setenv("API_KEYS", f"admin:{ADMIN_KEY}")
    # The administrator is granted by *naming* the key. A key that is not
    # named has the analyst role and nothing more — forgetting an entry
    # must not hand a key the whole deployment.
    monkeypatch.setenv("API_KEY_ROLES", "admin=admin")


class TestDestructiveOperationsDisabledByDefault:
    """Destructive operations must be unreachable with the shipped defaults."""

    async def test_hard_delete_denied_by_default(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """Permanent deletion is refused when destructive ops are disabled."""
        await upload_apk(client, test_case)

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "should be denied"},
        )

        assert response.status_code == 403
        assert "DESTRUCTIVE_OPERATIONS_ENABLED" in response.json()["detail"]

    async def test_hard_delete_leaves_data_intact(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """A denied permanent deletion must not remove the case or its bytes."""
        artifact = await upload_apk(client, test_case)

        await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "should be denied"},
        )

        case_resp = await client.get(f"/api/v1/cases/{test_case}")
        assert case_resp.status_code == 200

        artifacts = await client.get(f"/api/v1/artifacts?case_id={test_case}")
        assert artifacts.status_code == 200
        assert len(artifacts.json()["items"]) == 1

        download = await client.get(f"/api/v1/artifacts/{artifact['id']}/download")
        assert download.status_code == 200

    async def test_delete_original_artifact_denied_by_default(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """Deleting original evidence is a destructive operation too."""
        artifact = await upload_apk(client, test_case)

        response = await client.delete(f"/api/v1/artifacts/{artifact['id']}")

        assert response.status_code == 403

        still_there = await client.get(f"/api/v1/artifacts/{artifact['id']}")
        assert still_there.status_code == 200

    async def test_soft_delete_is_allowed(self, client: AsyncClient, test_case: UUID) -> None:
        """Soft deletion is not a destructive operation and stays available."""
        artifact = await upload_apk(client, test_case)

        response = await client.post(
            f"/api/v1/retention/cases/{test_case}/soft-delete",
            json={"reason": "temporary hold"},
        )

        assert response.status_code == 200
        assert response.json()["deleted_at"] is not None

        download = await client.get(f"/api/v1/artifacts/{artifact['id']}/download")
        assert download.status_code == 200
        assert len(download.content) > 0

    async def test_restore_soft_deleted_case(self, client: AsyncClient, test_case: UUID) -> None:
        """A soft-deleted case can be restored without destructive permission."""
        await client.post(
            f"/api/v1/retention/cases/{test_case}/soft-delete",
            json={"reason": "temporary hold"},
        )

        response = await client.post(f"/api/v1/retention/cases/{test_case}/restore")

        assert response.status_code == 200
        assert response.json()["deleted_at"] is None


class TestDestructiveOperationsRequireAuthentication:
    """Enabling the switch is not enough: the caller must authenticate."""

    async def test_unauthenticated_denied_when_enabled(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """Without an API key the destructive operation stays denied."""
        await upload_apk(client, test_case)

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "no credential"},
        )

        assert response.status_code == 403
        assert "authenticated" in response.json()["detail"]

    async def test_invalid_api_key_rejected(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """An unrecognised API key is rejected with 401, never downgraded."""
        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "bad key"},
            headers={"X-API-Key": "not-the-right-key"},
        )

        assert response.status_code == 401

    async def test_api_key_without_configured_keys_rejected(
        self, client: AsyncClient, test_case: UUID, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Presenting a key when none is configured is an error, not a bypass."""
        monkeypatch.setenv("API_KEYS", "")

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "no keys configured"},
            headers={"X-API-Key": "anything"},
        )

        assert response.status_code == 401


class TestAuthorizedPermanentDeletion:
    """The authorized path must work and must leave an audit trail."""

    async def test_hard_delete_succeeds_with_admin_key(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """An authenticated admin may permanently delete a case."""
        artifact = await upload_apk(client, test_case)
        store = get_artifact_store()

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "authorized cleanup"},
            headers=ADMIN_HEADERS,
        )

        assert response.status_code == 204

        case_resp = await client.get(f"/api/v1/cases/{test_case}")
        assert case_resp.status_code == 404

        # The case is gone, so its artifacts are not listed either: the
        # listing of a case that does not exist is a not-found, not an
        # empty page that would read as "the case has no artifacts".
        artifacts = await client.get(f"/api/v1/artifacts?case_id={test_case}")
        assert artifacts.status_code == 404

        with pytest.raises(NotFoundError):
            store.get_metadata(artifact["object_id"])

    async def test_hard_delete_requires_confirmation_body(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """The confirmation phrase is still validated."""
        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "WRONG", "reason": "bad confirmation"},
            headers=ADMIN_HEADERS,
        )

        assert response.status_code == 422

    async def test_hard_delete_blocked_by_legal_hold(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """A legal hold blocks permanent deletion even for an admin."""
        await upload_apk(client, test_case)
        policy = await client.post(
            "/api/v1/retention/policies",
            json={"case_id": str(test_case), "retention_days": 30, "legal_hold": True},
            headers=ADMIN_HEADERS,
        )
        assert policy.status_code == 201

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "legal hold"},
            headers=ADMIN_HEADERS,
        )

        assert response.status_code == 400
        assert "legal hold" in response.json()["detail"]

    async def test_audit_event_survives_permanent_deletion(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """The audit record of a permanent deletion must outlive the case."""
        await upload_apk(client, test_case)

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "audited deletion"},
            headers=ADMIN_HEADERS,
        )
        assert response.status_code == 204

        async for db in get_db():
            stmt = select(AuditEvent).where(AuditEvent.action == "case_delete")
            events = list((await db.execute(stmt)).scalars().all())

        assert len(events) == 1
        assert events[0].actor == "admin"
        assert events[0].details["reason"] == "audited deletion"
        assert events[0].details["case_id"] == str(test_case)
        # The case row is gone, so the audit row is unlinked rather than deleted.
        assert events[0].case_id is None

    async def test_shared_bytes_are_preserved(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """Bytes referenced by another case survive the permanent deletion."""
        other_case = await client.post("/api/v1/cases", json={"name": "Other Case"})
        other_case_id = UUID(other_case.json()["id"])

        first = await upload_apk(client, test_case, name="shared.apk")
        second = await upload_apk(client, other_case_id, name="shared.apk")

        assert first["sha256"] == second["sha256"]
        assert first["object_id"] != second["object_id"]

        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "DELETE CONFIRMED", "reason": "delete one case"},
            headers=ADMIN_HEADERS,
        )
        assert response.status_code == 204

        # The surviving artifact still has its bytes and still verifies.
        verify = await client.get(f"/api/v1/artifacts/{second['id']}/verify")
        assert verify.status_code == 200
        assert verify.json()["integrity_verified"] is True

        download = await client.get(f"/api/v1/artifacts/{second['id']}/download")
        assert download.status_code == 200
        assert len(download.content) > 0

    async def test_delete_original_artifact_with_admin_key(
        self, client: AsyncClient, test_case: UUID, destructive_enabled: None
    ) -> None:
        """An authenticated admin may delete original evidence."""
        artifact = await upload_apk(client, test_case)
        store = get_artifact_store()

        response = await client.delete(f"/api/v1/artifacts/{artifact['id']}", headers=ADMIN_HEADERS)

        assert response.status_code == 204

        gone = await client.get(f"/api/v1/artifacts/{artifact['id']}")
        assert gone.status_code == 404

        with pytest.raises(NotFoundError):
            store.get_metadata(artifact["object_id"])

    async def test_delete_derived_artifact_allowed_without_admin(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """Derived output is re-derivable scratch and needs no admin key."""
        artifact = await upload_apk(client, test_case)

        async for db in get_db():
            derived = Artifact(
                case_id=test_case,
                object_id=f"derived-{uuid4().hex}",
                sha256="0" * 64,
                size_bytes=1,
                mime_type="application/octet-stream",
                original_filename="derived.bin",
                source=ArtifactSource.DERIVED,
                status=ArtifactStatus.COMMITTED,
                acquired_by="api",
                parent_object_id=artifact["object_id"],
                transform="test-transform:v1",
            )
            db.add(derived)
            await db.commit()
            await db.refresh(derived)
            derived_id = derived.id

        response = await client.delete(f"/api/v1/artifacts/{derived_id}")

        assert response.status_code == 204
