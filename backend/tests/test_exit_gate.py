"""Phase 02 exit-gate tests.

Covers the checklist items of the Phase 02 plan that are not about the happy
path of a single request:

* committed evidence survives a store restart;
* byte tampering is detected and reported as an explicit integrity failure;
* traversal paths and duplicate names never write outside the store;
* an interrupted upload leaves no evidence behind;
* a backup-and-restore round trip reconstructs the case and verifies every
  digest in the manifest.
"""

import io
import json
import os
import zipfile
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from droidtrace.artifact_store.factory import get_artifact_store, reset_artifact_store
from droidtrace.artifact_store.local import LocalArtifactStore
from droidtrace.db.models import (
    AIBrief,
    AnalysisRun,
    Artifact,
    Case,
    EngineRun,
    Finding,
    NormalizationRun,
    ReportRecord,
)
from droidtrace.db.session import close_db
from droidtrace.main import app
from droidtrace.services import backup_service
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select


@pytest.fixture(autouse=True)
async def cleanup():
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def create_test_apk(marker: str = "dex") -> bytes:
    """Create a minimal valid APK/ZIP file for testing.

    The entry timestamps are pinned: a ZIP header records the modification
    time of every entry, so an unpinned archive would differ between two
    calls made in different seconds. The tests that upload "the same bytes
    twice" would then be testing the clock rather than the deduplication.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(manifest, "<?xml version='1.0'?><manifest/>")
        dex = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(dex, marker)
    return buf.getvalue()


async def create_case(client: AsyncClient, name: str = "Exit Gate Case") -> UUID:
    response = await client.post("/api/v1/cases", json={"name": name})
    assert response.status_code == 201
    return UUID(response.json()["id"])


async def upload_apk(
    client: AsyncClient, case_id: UUID, filename: str = "test.apk", marker: str = "dex"
) -> dict:
    response = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={
            "file": (
                filename,
                io.BytesIO(create_test_apk(marker)),
                "application/vnd.android.package-archive",
            )
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


class TestCommittedEvidenceSurvivesRestart:
    """Exit gate: 'Upload survives a container restart'."""

    async def test_committed_artifact_survives_store_restart(
        self, client: AsyncClient, tmp_path: Path
    ) -> None:
        """A new store instance over the same root still finds the bytes."""
        case_id = await create_case(client)
        artifact = await upload_apk(client, case_id)

        root = tmp_path / "artifacts"
        store = LocalArtifactStore(root_path=str(root))
        staged = store.stage(
            _metadata_for(artifact),
        )
        staged.stream.write(create_test_apk())
        staged.stream.close()
        committed = store.commit(staged.staging_id, artifact["sha256"])

        # Simulate a restart: a fresh adapter over the same root.
        restarted = LocalArtifactStore(root_path=str(root))

        assert restarted.verify_integrity(committed.object_id) is True
        with restarted.open_read_only(committed.object_id) as handle:
            assert handle.read() == create_test_apk()

    async def test_staging_residue_is_purged_on_restart(self, tmp_path: Path) -> None:
        """Staged bytes are never evidence and are dropped on startup."""
        root = tmp_path / "artifacts"
        store = LocalArtifactStore(root_path=str(root))

        staged = store.stage(_metadata_for({"sha256": "0" * 64, "object_id": "staged-obj"}))
        staged.stream.write(b"partial upload")
        staged.stream.close()

        staged_files = list((root / "staging").iterdir())
        assert staged_files, "staging residue should exist before the restart"

        LocalArtifactStore(root_path=str(root))

        assert list((root / "staging").iterdir()) == []


def _metadata_for(artifact: dict) -> object:
    from datetime import UTC, datetime

    from droidtrace.artifact_store.interface import ArtifactMetadata

    return ArtifactMetadata(
        object_id=artifact.get("object_id", "obj"),
        sha256=artifact.get("sha256", ""),
        size_bytes=0,
        mime_type=None,
        original_filename=artifact.get("original_filename", "test.apk"),
        acquired_at=datetime.now(UTC),
        acquired_by="api",
        source="upload",
    )


class TestTamperingIsDetected:
    """Exit gate: 'modifying a stored byte is detected'."""

    async def test_api_reports_tampered_artifact(self, client: AsyncClient) -> None:
        """A modified byte makes the integrity check report failure."""
        case_id = await create_case(client)
        artifact = await upload_apk(client, case_id)

        store = get_artifact_store()
        metadata = store.get_metadata(artifact["object_id"])
        object_path = Path(str(metadata.storage_path))
        object_path.write_bytes(b"tampered bytes")

        response = await client.get(f"/api/v1/artifacts/{artifact['id']}/verify")

        assert response.status_code == 200
        assert response.json()["integrity_verified"] is False


class TestUploadSafety:
    """Checklist: traversal paths, duplicate names, malformed and oversized files."""

    async def test_traversal_filename_does_not_escape_storage(self, client: AsyncClient) -> None:
        """A traversal filename is metadata, never a storage path."""
        case_id = await create_case(client)

        response = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={
                "file": (
                    "../../../../etc/passwd",
                    io.BytesIO(create_test_apk()),
                    "application/vnd.android.package-archive",
                )
            },
        )

        assert response.status_code == 201
        object_id = response.json()["object_id"]

        store = get_artifact_store()
        metadata = store.get_metadata(object_id)
        stored_path = Path(str(metadata.storage_path)).resolve()
        store_root = Path(os.environ["LOCAL_ARTIFACT_PATH"]).resolve()

        assert store_root in stored_path.parents
        assert "etc" not in stored_path.parts

    async def test_duplicate_names_with_different_bytes_are_distinct(
        self, client: AsyncClient
    ) -> None:
        """The same filename twice keeps two distinct artifacts."""
        case_id = await create_case(client)

        first = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={
                "file": (
                    "same.apk",
                    io.BytesIO(create_test_apk("dex-a")),
                    "application/vnd.android.package-archive",
                )
            },
        )
        second = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={
                "file": (
                    "same.apk",
                    io.BytesIO(create_test_apk("dex-b")),
                    "application/vnd.android.package-archive",
                )
            },
        )

        assert first.status_code == 201
        assert second.status_code == 201
        assert first.json()["object_id"] != second.json()["object_id"]
        assert first.json()["sha256"] != second.json()["sha256"]

    async def test_identical_bytes_are_deduplicated_within_a_case(
        self, client: AsyncClient
    ) -> None:
        """Re-uploading identical bytes returns the original record."""
        case_id = await create_case(client)

        first = await upload_apk(client, case_id)
        second = await upload_apk(client, case_id)

        assert first["id"] == second["id"]

    async def test_malformed_zip_is_rejected_without_storing_bytes(
        self, client: AsyncClient
    ) -> None:
        """A malformed archive never becomes evidence."""
        case_id = await create_case(client)

        response = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("broken.apk", io.BytesIO(b"not a zip at all"), "application/zip")},
        )

        assert response.status_code == 400

        listing = await client.get(f"/api/v1/artifacts?case_id={case_id}")
        assert listing.json()["items"] == []

    async def test_interrupted_upload_leaves_no_evidence(self, client: AsyncClient) -> None:
        """An upload that fails mid-stream stores nothing."""
        case_id = await create_case(client)

        class _FailingStream(io.BytesIO):
            def read(self, size: int = -1) -> bytes:
                raise OSError("connection reset")

        response = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("interrupted.apk", _FailingStream(b"x" * 100), "application/zip")},
        )

        assert response.status_code >= 400

        listing = await client.get(f"/api/v1/artifacts?case_id={case_id}")
        assert listing.json()["items"] == []


class TestBackupAndRestore:
    """Exit gate: 'a restored database-plus-file backup reconstructs the test
    case and verifies every digest'."""

    async def test_backup_restore_reconstructs_case_and_verifies_digests(
        self, client: AsyncClient, tmp_path: Path
    ) -> None:
        """A backup bundle restores the case and every artifact digest."""
        backup_root = tmp_path / "backups"
        backup_root.mkdir()

        case_id = await create_case(client, "Backup Case")
        first = await upload_apk(client, case_id, "first.apk", "dex-first")
        second = await upload_apk(client, case_id, "second.apk", "dex-second")

        store = get_artifact_store()

        async with _session_ctx() as db:
            manifest = await backup_service.create_backup(db, case_id, backup_root, store)

        assert manifest.artifact_count == 2
        assert manifest.case_id == str(case_id)

        # The bundle must be independently verifiable.
        verification = backup_service.verify_backup(backup_root, manifest.backup_id)
        assert verification.verified is True
        assert verification.failures == ()

        # Remove the original rows and the stored bytes.
        async with _session_ctx() as db:
            artifacts = list(
                (await db.execute(select(Artifact).where(Artifact.case_id == case_id)))
                .scalars()
                .all()
            )
            for artifact in artifacts:
                store.delete(artifact.object_id, force=True)
            case = await db.get(Case, case_id)
            assert case is not None
            await db.delete(case)
            await db.commit()

        gone = await client.get(f"/api/v1/cases/{case_id}")
        assert gone.status_code == 404

        # Restore.
        async with _session_ctx() as db:
            restored = await backup_service.restore_backup(
                db, backup_root, manifest.backup_id, store
            )

        assert restored.id == case_id

        listing = await client.get(f"/api/v1/artifacts?case_id={case_id}")
        artifacts = listing.json()
        assert len(artifacts["items"]) == 2
        assert artifacts["total"] == 2

        digests = {a["sha256"] for a in artifacts["items"]}
        assert digests == {first["sha256"], second["sha256"]}

        for artifact in artifacts["items"]:
            verify = await client.get(f"/api/v1/artifacts/{artifact['id']}/verify")
            assert verify.status_code == 200
            assert verify.json()["integrity_verified"] is True

            download = await client.get(f"/api/v1/artifacts/{artifact['id']}/download")
            assert download.status_code == 200

    async def test_backup_restores_derived_records_not_only_artifacts(
        self, client: AsyncClient, tmp_path: Path
    ) -> None:
        """A restore also reconstructs findings, reports and AI briefs.

        Artifact bytes alone are not a reconstructed case: without the
        derived rows a restored report can point at findings that no longer
        exist. This test deletes the original case (cascading every derived
        row) and verifies that the manifest-named records survive.
        """
        backup_root = tmp_path / "backups"
        backup_root.mkdir()
        case_id = await create_case(client, "Derived Records Case")
        artifact = await upload_apk(client, case_id, "derived.apk", "dex-derived")
        artifact_id = UUID(artifact["id"])

        analysis = AnalysisRun(
            case_id=case_id,
            artifact_id=artifact_id,
            status="succeeded",
            engine_versions={"androguard": "test"},
        )
        async with _session_ctx() as db:
            db.add(analysis)
            await db.flush()
            engine = EngineRun(
                analysis_run_id=analysis.id,
                artifact_id=artifact_id,
                engine="androguard",
                engine_version="test",
                config_digest="1" * 64,
                idempotency_key="derived-record-test",
            )
            db.add(engine)
            await db.flush()
            normalization = NormalizationRun(
                analysis_run_id=analysis.id,
                engine_run_id=engine.id,
                raw_output_object_id="raw-object",
                raw_output_sha256="2" * 64,
                raw_output_format="json",
                normalizer_version="1",
                contract_version="1.0",
                status="succeeded",
            )
            db.add(normalization)
            await db.flush()
            finding = Finding(
                analysis_run_id=analysis.id,
                engine_run_id=engine.id,
                artifact_id=artifact_id,
                normalization_id=normalization.id,
                contract_version="1.0",
                normalizer_version="1",
                finding_id="finding-derived-1",
                engine="androguard",
                engine_version="test",
                rule_id="rule-1",
                title="A derived finding",
                category="permission",
                severity="medium",
                evidence_strength="direct",
                evidence_classification="static",
                source_artifact_sha256=artifact["sha256"],
                issue_key="issue-derived",
                observed_at=datetime.now(UTC),
                provenance={"engine": "androguard"},
                tags=["derived"],
                triage_status="open",
            )
            db.add(finding)
            await db.flush()
            report = ReportRecord(
                report_id="report-derived-1",
                case_id=case_id,
                analysis_run_id=analysis.id,
                schema_version="1.0",
                digest="3" * 64,
                payload={"findings": ["finding-derived-1"], "summary": "derived"},
                created_by="tester",
            )
            db.add(report)
            await db.flush()
            brief = AIBrief(
                brief_id="brief-derived-1",
                case_id=case_id,
                analysis_run_id=analysis.id,
                report_id=report.report_id,
                report_digest=report.digest,
                schema_version="1.0",
                status="generated",
                provider="test",
                model="test-model",
                prompt_template_version="1",
                prompt_sha256="4" * 64,
                input_digest="5" * 64,
                payload={"summary": "grounded"},
                created_by="tester",
            )
            db.add(brief)
            await db.commit()
            finding_id = finding.id
            report_pk = report.id
            brief_id = brief.id
            analysis_id = analysis.id

        store = get_artifact_store()
        async with _session_ctx() as db:
            manifest = await backup_service.create_backup(db, case_id, backup_root, store)
        assert manifest.record_count == 6

        manifest_payload = json.loads(
            (backup_root / manifest.backup_id / "manifest.json").read_text()
        )
        assert manifest_payload["schema_version"] == "1.1"
        assert len(manifest_payload["records"]["findings"]) == 1
        assert len(manifest_payload["records"]["reports"]) == 1
        assert len(manifest_payload["records"]["ai_briefs"]) == 1

        async with _session_ctx() as db:
            case = await db.get(Case, case_id)
            assert case is not None
            await db.delete(case)
            await db.commit()

        async with _session_ctx() as db:
            await backup_service.restore_backup(db, backup_root, manifest.backup_id, store)

        async with _session_ctx() as db:
            assert await db.get(AnalysisRun, analysis_id) is not None
            assert await db.get(Finding, finding_id) is not None
            restored_report = await db.get(ReportRecord, report_pk)
            assert restored_report is not None
            assert restored_report.payload == {
                "findings": ["finding-derived-1"],
                "summary": "derived",
            }
            restored_brief = await db.get(AIBrief, brief_id)
            assert restored_brief is not None
            assert restored_brief.report_id == "report-derived-1"

    async def test_backup_bundle_contains_no_absolute_paths(
        self, client: AsyncClient, tmp_path: Path
    ) -> None:
        """A backup bundle must not leak storage locations."""
        backup_root = tmp_path / "backups"
        backup_root.mkdir()

        case_id = await create_case(client)
        await upload_apk(client, case_id)

        store = get_artifact_store()
        async with _session_ctx() as db:
            manifest = await backup_service.create_backup(db, case_id, backup_root, store)

        manifest_text = (backup_root / manifest.backup_id / "manifest.json").read_text()
        assert str(Path(os.environ["LOCAL_ARTIFACT_PATH"])) not in manifest_text
        assert "/var/lib/droidtrace" not in manifest_text

    async def test_tampered_backup_is_rejected(self, client: AsyncClient, tmp_path: Path) -> None:
        """A bundle whose bytes were modified fails verification."""
        backup_root = tmp_path / "backups"
        backup_root.mkdir()

        case_id = await create_case(client)
        await upload_apk(client, case_id)

        store = get_artifact_store()
        async with _session_ctx() as db:
            manifest = await backup_service.create_backup(db, case_id, backup_root, store)

        bundle = backup_root / manifest.backup_id
        manifest_payload = json.loads((bundle / "manifest.json").read_text())
        digest = manifest_payload["artifacts"][0]["sha256"]
        (bundle / "objects" / digest).write_bytes(b"corrupted")

        verification = backup_service.verify_backup(backup_root, manifest.backup_id)
        assert verification.verified is False
        assert any("digest mismatch" in failure for failure in verification.failures)

        with pytest.raises(backup_service.BackupError):
            async with _session_ctx() as db:
                await backup_service.restore_backup(db, backup_root, manifest.backup_id, store)


def _session():
    """Return an async context manager yielding a database session."""
    return _session_ctx()


@asynccontextmanager
async def _session_ctx():
    from droidtrace.db.session import async_session_maker

    async with async_session_maker() as session:
        yield session
