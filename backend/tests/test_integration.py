"""Integration tests for Phase 02 API endpoints."""

import hashlib
import io
from uuid import UUID, uuid4

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.session import close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient


@pytest.fixture(autouse=True)
async def cleanup():
    """Reset global state before each test."""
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
    response = await client.post(
        "/api/v1/cases",
        json={"name": "Test Case", "description": "Test case for integration tests"},
    )
    assert response.status_code == 201
    return UUID(response.json()["id"])


def create_test_apk() -> tuple[bytes, str]:
    """Create a minimal valid APK/ZIP file for testing."""
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # The entry timestamps are pinned: a ZIP header records the
        # modification time of every entry, so an unpinned archive would
        # differ between two calls made in different seconds.
        zf.writestr(
            zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0)),
            """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.test">
    <application android:label="Test App">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>""",
        )
        zf.writestr(zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0)), "dex\n035")
    data = buf.getvalue()
    sha256 = hashlib.sha256(data).hexdigest()
    return data, sha256


class TestArtifactUpload:
    """Tests for artifact upload endpoint."""

    async def test_upload_valid_apk(self, client: AsyncClient, test_case: UUID) -> None:
        """Test uploading a valid APK file."""
        apk_data, expected_sha256 = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        response = await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        assert response.status_code == 201
        data = response.json()
        assert data["sha256"] == expected_sha256
        assert data["original_filename"] == "test.apk"
        assert data["source"] == "upload"
        assert data["status"] == "committed"
        assert "object_id" in data

    async def test_upload_missing_file(self, client: AsyncClient, test_case: UUID) -> None:
        """Test upload with missing file."""
        response = await client.post(f"/api/v1/artifacts/upload?case_id={test_case}")

        assert response.status_code == 422  # FastAPI validation error

    async def test_upload_nonexistent_case(self, client: AsyncClient) -> None:
        """Test upload to nonexistent case."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        fake_case_id = uuid4()
        response = await client.post(
            f"/api/v1/artifacts/upload?case_id={fake_case_id}", files=files
        )

        assert response.status_code == 404
        assert "Case not found" in response.json()["detail"]

    async def test_upload_invalid_zip(self, client: AsyncClient, test_case: UUID) -> None:
        """Test upload of invalid ZIP file."""
        files = {
            "file": (
                "test.apk",
                io.BytesIO(b"not a zip"),
                "application/vnd.android.package-archive",
            )
        }

        response = await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        assert response.status_code == 400
        assert "valid ZIP" in response.json()["detail"]

    async def test_upload_size_limit(self, client: AsyncClient, test_case: UUID) -> None:
        """Test upload exceeding size limit."""
        # Create a large file (>100MB default)
        large_data = b"x" * (101 * 1024 * 1024)
        files = {
            "file": ("large.apk", io.BytesIO(large_data), "application/vnd.android.package-archive")
        }

        response = await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        assert response.status_code == 413


class TestArtifactList:
    """Tests for artifact listing endpoint."""

    async def test_list_artifacts(self, client: AsyncClient, test_case: UUID) -> None:
        """Test listing artifacts for a case."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        # Upload first
        await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        # List
        response = await client.get(f"/api/v1/artifacts?case_id={test_case}")

        assert response.status_code == 200
        page = response.json()
        assert page["total"] == 1
        assert len(page["items"]) == 1
        assert page["items"][0]["original_filename"] == "test.apk"

    async def test_list_artifacts_empty(self, client: AsyncClient, test_case: UUID) -> None:
        """Test listing artifacts for empty case."""
        response = await client.get(f"/api/v1/artifacts?case_id={test_case}")

        assert response.status_code == 200
        page = response.json()
        assert page["total"] == 0
        assert page["items"] == []


class TestArtifactDownload:
    """Tests for artifact download endpoint."""

    async def test_download_artifact(self, client: AsyncClient, test_case: UUID) -> None:
        """Test downloading an artifact."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        response = await client.get(f"/api/v1/artifacts/{artifact_id}/download")

        assert response.status_code == 200
        assert response.content == apk_data
        assert response.headers["content-disposition"] == 'attachment; filename="test.apk"'

    async def test_download_nonexistent(self, client: AsyncClient) -> None:
        """Test downloading nonexistent artifact."""
        response = await client.get(f"/api/v1/artifacts/{uuid4()}/download")

        assert response.status_code == 404


class TestArtifactVerify:
    """Tests for artifact integrity verification endpoint."""

    async def test_verify_valid_artifact(self, client: AsyncClient, test_case: UUID) -> None:
        """Test verifying a valid artifact."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        response = await client.get(f"/api/v1/artifacts/{artifact_id}/verify")

        assert response.status_code == 200
        data = response.json()
        assert data["integrity_verified"] is True
        assert data["artifact_id"] == artifact_id

    async def test_verify_nonexistent(self, client: AsyncClient) -> None:
        """Test verifying nonexistent artifact."""
        response = await client.get(f"/api/v1/artifacts/{uuid4()}/verify")

        assert response.status_code == 404


class TestCaseManifest:
    """Tests for case manifest endpoint."""

    async def test_manifest(self, client: AsyncClient, test_case: UUID) -> None:
        """Test getting case manifest."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        response = await client.get(f"/api/v1/artifacts/case/{test_case}/manifest")

        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 1
        assert len(data["artifacts"]) == 1


class TestArtifactDelete:
    """Tests for artifact deletion endpoint."""

    async def test_delete_artifact_denied_without_authorization(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """Deleting original evidence requires authorization and is refused."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        response = await client.delete(f"/api/v1/artifacts/{artifact_id}")

        assert response.status_code == 403

        # The artifact and its bytes must still be there.
        list_resp = await client.get(f"/api/v1/artifacts?case_id={test_case}")
        assert len(list_resp.json()["items"]) == 1

    async def test_delete_artifact_authorized(
        self, client: AsyncClient, test_case: UUID, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An authorized admin may delete an artifact."""
        monkeypatch.setenv("DESTRUCTIVE_OPERATIONS_ENABLED", "true")
        monkeypatch.setenv("API_KEYS", "admin:admin-test-key")
        monkeypatch.setenv("API_KEY_ROLES", "admin=admin")

        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        response = await client.delete(
            f"/api/v1/artifacts/{artifact_id}", headers={"X-API-Key": "admin-test-key"}
        )

        assert response.status_code == 204

        # Verify it's gone
        list_resp = await client.get(f"/api/v1/artifacts?case_id={test_case}")
        assert len(list_resp.json()["items"]) == 0

    async def test_delete_nonexistent(self, client: AsyncClient) -> None:
        """Test deleting nonexistent artifact."""
        response = await client.delete(f"/api/v1/artifacts/{uuid4()}")

        assert response.status_code == 404


class TestProvenanceAnalysisRun:
    """Tests for provenance analysis run endpoints."""

    async def test_create_analysis_run(self, client: AsyncClient, test_case: UUID) -> None:
        """Test creating an analysis run."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        response = await client.post(
            "/api/v1/provenance/analysis-runs",
            json={
                "case_id": str(test_case),
                "artifact_id": str(artifact_id),
                "engine_versions": {"androguard": "3.3.5"},
                "ruleset_versions": {"androguard": "2024.10"},
                "config_digests": {"androguard": "a" * 64},
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["status"] == "pending"
        assert data["engine_versions"]["androguard"] == "3.3.5"

    async def test_start_analysis_run(self, client: AsyncClient, test_case: UUID) -> None:
        """Test starting an analysis run."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        create_resp = await client.post(
            "/api/v1/provenance/analysis-runs",
            json={
                "case_id": str(test_case),
                "artifact_id": str(artifact_id),
            },
        )
        run_id = create_resp.json()["id"]

        response = await client.post(f"/api/v1/provenance/analysis-runs/{run_id}/start")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "running"
        assert data["started_at"] is not None

    async def test_complete_analysis_run(self, client: AsyncClient, test_case: UUID) -> None:
        """Test completing an analysis run."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        create_resp = await client.post(
            "/api/v1/provenance/analysis-runs",
            json={"case_id": str(test_case), "artifact_id": str(artifact_id)},
        )
        run_id = create_resp.json()["id"]

        await client.post(f"/api/v1/provenance/analysis-runs/{run_id}/start")

        response = await client.post(
            f"/api/v1/provenance/analysis-runs/{run_id}/complete",
            json={
                "status": "succeeded",
                "score": 75.5,
                "opacity": 0.1,
                "coverage": {"manifest": 1.0, "dex_methods": 0.87},
            },
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "succeeded"
        assert data["score"] == 75.5
        assert data["completed_at"] is not None


class TestProvenanceEngineRun:
    """Tests for provenance engine run endpoints."""

    async def test_create_engine_run(self, client: AsyncClient, test_case: UUID) -> None:
        """Test creating an engine run."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        create_resp = await client.post(
            "/api/v1/provenance/analysis-runs",
            json={"case_id": str(test_case), "artifact_id": str(artifact_id)},
        )
        analysis_run_id = create_resp.json()["id"]

        response = await client.post(
            "/api/v1/provenance/engine-runs",
            json={
                "analysis_run_id": analysis_run_id,
                "artifact_id": str(artifact_id),
                "engine": "androguard",
                "engine_version": "3.3.5",
                "ruleset_version": "2024.10",
                "config_digest": "a" * 64,
                "priority": 10,
                "timeout_seconds": 300,
                "idempotency_key": "test-key-123",
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["status"] == "queued"
        assert data["engine"] == "androguard"
        assert data["idempotency_key"] == "test-key-123"

    async def test_engine_run_idempotent(self, client: AsyncClient, test_case: UUID) -> None:
        """Test that duplicate idempotency_key returns same engine run."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        upload_resp = await client.post(
            f"/api/v1/artifacts/upload?case_id={test_case}", files=files
        )
        artifact_id = upload_resp.json()["id"]

        create_resp = await client.post(
            "/api/v1/provenance/analysis-runs",
            json={"case_id": str(test_case), "artifact_id": str(artifact_id)},
        )
        analysis_run_id = create_resp.json()["id"]

        # Create first
        resp1 = await client.post(
            "/api/v1/provenance/engine-runs",
            json={
                "analysis_run_id": analysis_run_id,
                "artifact_id": str(artifact_id),
                "engine": "androguard",
                "engine_version": "3.3.5",
                "config_digest": "a" * 64,
                "idempotency_key": "idem-test",
            },
        )
        assert resp1.status_code == 201
        run_id1 = resp1.json()["id"]

        # Create second with same key
        resp2 = await client.post(
            "/api/v1/provenance/engine-runs",
            json={
                "analysis_run_id": analysis_run_id,
                "artifact_id": str(artifact_id),
                "engine": "androguard",
                "engine_version": "3.3.5",
                "config_digest": "a" * 64,
                "idempotency_key": "idem-test",
            },
        )
        assert resp2.status_code == 201
        run_id2 = resp2.json()["id"]

        assert run_id1 == run_id2


class TestRetention:
    """Tests for retention policy and deletion endpoints."""

    async def test_set_retention_policy(self, client: AsyncClient, test_case: UUID) -> None:
        """Test setting retention policy."""
        response = await client.post(
            "/api/v1/retention/policies",
            json={
                "case_id": str(test_case),
                "retention_days": 90,
                "legal_hold": False,
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["retention_policy"] == "90d"
        assert data["legal_hold"] is False

    async def test_soft_delete_case(self, client: AsyncClient, test_case: UUID) -> None:
        """Test soft deleting a case."""
        response = await client.post(
            f"/api/v1/retention/cases/{test_case}/soft-delete",
            json={"reason": "Test deletion"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["deleted_at"] is not None

    async def test_restore_case(self, client: AsyncClient, test_case: UUID) -> None:
        """Test restoring a soft-deleted case."""
        # First soft delete
        await client.post(
            f"/api/v1/retention/cases/{test_case}/soft-delete",
            json={"reason": "Test"},
        )

        # Then restore
        response = await client.post(f"/api/v1/retention/cases/{test_case}/restore")

        assert response.status_code == 200
        data = response.json()
        assert data["deleted_at"] is None

    async def test_hard_delete_requires_confirmation(
        self, client: AsyncClient, test_case: UUID
    ) -> None:
        """Test that hard delete requires explicit confirmation."""
        response = await client.request(
            "DELETE",
            f"/api/v1/retention/cases/{test_case}",
            json={"confirmation": "WRONG", "reason": "Test"},
        )

        assert response.status_code == 422  # Validation error

    async def test_get_backup_info(self, client: AsyncClient, test_case: UUID) -> None:
        """Test getting backup info for a case."""
        apk_data, _ = create_test_apk()
        files = {
            "file": ("test.apk", io.BytesIO(apk_data), "application/vnd.android.package-archive")
        }

        await client.post(f"/api/v1/artifacts/upload?case_id={test_case}", files=files)

        response = await client.get(f"/api/v1/retention/cases/{test_case}/backup-info")

        assert response.status_code == 200
        data = response.json()
        assert data["case_id"] == str(test_case)
        assert data["artifact_count"] == 1
        assert data["total_size_bytes"] > 0
        assert "manifest_sha256" in data
