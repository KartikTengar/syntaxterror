"""Tests for report PDFs and portable evidence packages (Phase 13).

The exports are built from a *saved* report. The package verifier is tested
against its own output and against deliberately corrupted packages: a
tampered report, a removed file, an extra file, a bad manifest digest, a
path-traversal entry and a wrong recorded digest must each fail verification.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from droidtrace.services.authorization import Principal
from droidtrace.services.report_export_service import (
    MANIFEST_NAME,
    REPORT_JSON_NAME,
    PackageExportError,
    export_evidence_package,
    export_report_pdf,
    read_stored_package,
    read_stored_pdf,
    verify_package_bytes,
    verify_stored_package,
)
from droidtrace.services.report_service import build_report
from sqlalchemy import select

PRINCIPAL = Principal(
    user_id="test-user",
    roles=frozenset({"analyst"}),
    auth_method="test",
    authenticated=True,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _store_artifact(data: bytes, *, case_id: uuid.UUID, filename: str = "sample.apk"):
    store = get_artifact_store()
    metadata = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256=_sha256(data),
        size_bytes=len(data),
        mime_type="application/vnd.android.package-archive",
        original_filename=filename,
        acquired_at=datetime.now(UTC),
        acquired_by="test",
        source="upload",
    )
    staged = store.stage(metadata)
    staged.stream.write(data)
    staged.stream.close()
    store.commit(staged.staging_id, metadata.sha256)
    return metadata


async def _seed(db, *, case_id: uuid.UUID, artifact_bytes: bytes = b"PK\x03\x04sample-apk"):
    metadata = _store_artifact(artifact_bytes, case_id=case_id)
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case_id,
        object_id=metadata.object_id,
        sha256=metadata.sha256,
        size_bytes=metadata.size_bytes,
        mime_type=metadata.mime_type,
        original_filename=metadata.original_filename,
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    db.add(artifact)
    await db.flush()
    analysis = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions={"androguard": "3.3.5"},
        requested_by="test-user",
    )
    db.add(analysis)
    await db.flush()
    engine_run = EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        engine="androguard",
        engine_version="3.3.5",
        ruleset_version="androguard-rules-1.0",
        config_digest="c" * 64,
        idempotency_key=uuid.uuid4().hex,
        status=EngineRunStatus.SUCCEEDED,
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        error_category=ErrorCategory.NONE,
        coverage={"dex_classes": 1.0},
        errors=[],
        skipped_reasons=[],
    )
    db.add(engine_run)
    await db.flush()
    db.add(
        Finding(
            id=uuid.uuid4(),
            analysis_run_id=analysis.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact.id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id="1" * 64,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            rule_id="androguard.rule.sms",
            title="an observation",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            confidence=0.8,
            source_artifact_sha256=artifact.sha256,
            evidence=[{"type": "manifest", "identifier": "manifest.xml"}],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
    )
    await db.commit()
    return analysis.id, artifact


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="a case", created_by="test-user")
    db.add(row)
    await db.commit()
    return row


async def test_pdf_is_rendered_stored_and_read_back(db, case):
    run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )

    data, updated = await export_report_pdf(db, row, actor="test-user")
    assert data.startswith(b"%PDF")
    assert updated.pdf_digest == _sha256(data)
    assert read_stored_pdf(updated) == data
    assert get_artifact_store().verify_integrity(updated.pdf_object_id)

    again, _ = await export_report_pdf(db, updated, actor="test-user")
    assert again == data


async def test_package_contains_a_verifiable_manifest_report_and_artifact(db, case):
    run_id, artifact = await _seed(db, case_id=case.id)
    report, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )

    data, result, updated = await export_evidence_package(db, row, actor="test-user")
    assert result.package_digest == _sha256(data)
    assert result.artifact_count == 1
    assert read_stored_package(updated) == data

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = set(archive.namelist())
        manifest = json.loads(archive.read(MANIFEST_NAME))
        report_json = json.loads(archive.read(REPORT_JSON_NAME))
        artifact_path = f"artifacts/{artifact.sha256}"
        assert artifact_path in names
        assert archive.read(artifact_path) == b"PK\x03\x04sample-apk"

    # The manifest validates against the published schema.
    schema_path = (
        Path(__file__).resolve().parents[2]
        / "shared"
        / "evidence-contracts"
        / "package-manifest-v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    import jsonschema

    jsonschema.validate(manifest, schema)

    assert manifest["report"]["digest"] == report.digest
    assert manifest["manifest_digest"] == result.manifest_digest
    assert report_json["report_id"] == report.report_id
    assert manifest["analysis"]["analysis_run_id"] == report.analysis_run_id
    assert manifest["analysis"]["finding_ids"] == ["1" * 64]
    assert manifest["selection"]["artifact_count"] == 1
    assert manifest["selection"]["excluded_artifact_count"] == 0
    assert manifest["selection"]["omissions"]
    assert manifest["selection"]["signed"] is False

    verification = verify_package_bytes(data)
    assert verification.verified, verification.failures
    assert verification.report_digest == report.digest
    assert verification.manifest_digest == result.manifest_digest


async def test_verification_is_recorded_in_the_audit_trail(db, case):
    run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )
    _, _, updated = await export_evidence_package(db, row, actor="test-user")

    result = await verify_stored_package(db, updated, actor="test-user")
    assert result.verified, result.failures

    events = await db.execute(
        select(AuditEvent).where(
            AuditEvent.case_id == case.id,
            AuditEvent.action == AuditAction.PACKAGE_VERIFY,
        )
    )
    recorded = list(events.scalars().all())
    assert len(recorded) == 1
    assert recorded[0].details["verified"] is True


def _rewrite_package(original: bytes, replacements: dict[str, bytes]) -> bytes:
    with zipfile.ZipFile(io.BytesIO(original)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    files.update(replacements)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            archive.writestr(name, files[name])
    return buffer.getvalue()


async def _built_package(db, case):
    run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )
    data, _, _ = await export_evidence_package(db, row, actor="test-user")
    return data


async def test_a_tampered_report_is_refused(db, case):
    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        report_json = json.loads(archive.read(REPORT_JSON_NAME))
    report_json["findings"] = []
    tampered = _rewrite_package(data, {REPORT_JSON_NAME: json.dumps(report_json).encode("utf-8")})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("inventory digest mismatch" in item for item in result.failures)


async def test_a_removed_file_is_refused(db, case):
    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    files.pop(REPORT_JSON_NAME)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            archive.writestr(name, files[name])
    result = verify_package_bytes(buffer.getvalue())
    assert not result.verified
    assert any("inventory file is missing" in item for item in result.failures)


async def test_an_extra_file_is_refused(db, case):
    data = await _built_package(db, case)
    tampered = _rewrite_package(data, {"extra.txt": b"not in the inventory"})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("unexpected file" in item for item in result.failures)


async def test_a_bad_manifest_digest_is_refused(db, case):
    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["manifest_digest"] = "0" * 64
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("manifest digest does not match" in item for item in result.failures)


async def test_a_path_traversal_entry_is_refused(db, case):
    data = await _built_package(db, case)
    tampered = _rewrite_package(data, {"../escape.txt": b"no"})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("unsafe entry name" in item for item in result.failures)


async def test_a_wrong_recorded_package_digest_is_refused(db, case):
    run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )
    _, _, updated = await export_evidence_package(db, row, actor="test-user")
    updated.package_digest = "0" * 64
    await db.commit()
    await db.refresh(updated)

    result = await verify_stored_package(db, updated, actor="test-user")
    assert not result.verified
    assert any("recorded digest" in item for item in result.failures)


async def test_a_stored_package_download_refuses_a_digest_mismatch(db, case):
    run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )
    _, _, updated = await export_evidence_package(db, row, actor="test-user")
    updated.package_digest = "0" * 64
    await db.commit()
    await db.refresh(updated)

    with pytest.raises(PackageExportError, match="recorded digest"):
        read_stored_package(updated)


async def test_an_unreadable_artifact_refuses_the_export(db, case):
    from droidtrace.services.report_export_service import PackageExportError

    run_id, artifact = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db, case_id=case.id, analysis_run_id=run_id, principal=PRINCIPAL, created_by="test-user"
    )
    get_artifact_store().delete(artifact.object_id, force=True)
    with pytest.raises(PackageExportError):
        await export_evidence_package(db, row, actor="test-user")


# ── The offline verifier CLI ──────────────────────────────────────────


def _run_cli(path: Path) -> subprocess.CompletedProcess[str]:
    return _run_tool("droidtrace.tools.verify_package", str(path))


def _run_tool(module: str, *args: str) -> subprocess.CompletedProcess[str]:
    backend = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTHONPATH": str(backend / "src"),
        "ARTIFACT_STORE_TYPE": "local",
    }
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=backend,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


async def test_the_offline_verifier_accepts_a_valid_package(db, case, tmp_path):
    data = await _built_package(db, case)
    path = tmp_path / "package.zip"
    path.write_bytes(data)

    completed = _run_cli(path)
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["verified"] is True
    assert result["signed"] is False
    assert result["signature_verified"] is False
    assert "SHA-256 content integrity only" in result["integrity_scope"]
    assert result["failures"] == []
    assert len(result["package_digest"]) == 64


async def test_the_offline_verifier_rejects_a_tampered_package(db, case, tmp_path):
    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["export_at"] = "2020-01-01T00:00:00+00:00"
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})
    path = tmp_path / "tampered.zip"
    path.write_bytes(tampered)

    completed = _run_cli(path)
    assert completed.returncode == 1, completed.stderr
    result = json.loads(completed.stdout)
    assert result["verified"] is False
    assert result["failures"]


def test_the_offline_verifier_reports_an_unreadable_file(tmp_path):
    completed = _run_cli(tmp_path / "does-not-exist.zip")
    assert completed.returncode == 2
    result = json.loads(completed.stdout)
    assert result["verified"] is False
    assert "could not be read" in result["error"]


async def test_the_signer_and_offline_verifier_accept_only_the_matching_package(db, case, tmp_path):
    data = await _built_package(db, case)
    package = tmp_path / "package.zip"
    package.write_bytes(data)

    key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "test-signing-key.pem"
    private_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode(
        "ascii"
    )
    trust_store = tmp_path / "trust-store.json"
    trust_store.write_text(
        json.dumps(
            {
                "format": "droidtrace-trust-store/1.0",
                "description": "ephemeral Phase 17 test key; not a production trust root",
                "keys": [
                    {
                        "key_id": "phase17-cli-test",
                        "algorithm": "ed25519",
                        "public_key_base64": public,
                        "status": "active",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    signature = tmp_path / "package.zip.sig.json"

    signed = _run_tool(
        "droidtrace.tools.sign_package",
        str(package),
        "--private-key",
        str(private_path),
        "--key-id",
        "phase17-cli-test",
        "--output",
        str(signature),
        "--signer",
        "Phase 17 disposable test",
        "--signed-at",
        "2026-10-23T12:00:00Z",
    )
    assert signed.returncode == 0, signed.stderr + signed.stdout
    assert signature.exists()
    assert "signature" not in json.loads(signed.stdout)

    verified = _run_tool(
        "droidtrace.tools.verify_package",
        str(package),
        "--signature",
        str(signature),
        "--trust-store",
        str(trust_store),
    )
    assert verified.returncode == 0, verified.stderr + verified.stdout
    result = json.loads(verified.stdout)
    assert result["verified"] is True
    assert result["package_verified"] is True
    assert result["signed"] is True
    assert result["signature_verified"] is True
    assert result["signature"]["key_id"] == "phase17-cli-test"
    assert result["signature"]["key_status"] == "active"
    assert result["signature"]["failures"] == []

    tampered = tmp_path / "tampered.zip"
    tampered.write_bytes(data[: len(data) // 2])
    refused = _run_tool(
        "droidtrace.tools.verify_package",
        str(tampered),
        "--signature",
        str(signature),
        "--trust-store",
        str(trust_store),
    )
    assert refused.returncode == 1
    refused_result = json.loads(refused.stdout)
    assert refused_result["verified"] is False
    assert refused_result["package_verified"] is False
    assert refused_result["signature_verified"] is False

    missing_trust = _run_tool(
        "droidtrace.tools.verify_package",
        str(package),
        "--signature",
        str(signature),
    )
    assert missing_trust.returncode == 2
    assert "must be supplied together" in json.loads(missing_trust.stdout)["error"]


# ── Archive edge cases ────────────────────────────────────────────────


def _zip_with(entries: list[tuple[zipfile.ZipInfo, bytes]], *, compression: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for info, content in entries:
            archive.writestr(info, content)
    return buffer.getvalue()


def _manifest_info() -> zipfile.ZipInfo:
    return zipfile.ZipInfo(MANIFEST_NAME, date_time=(1980, 1, 1, 0, 0, 0))


def test_an_over_compressed_entry_is_refused():
    info = zipfile.ZipInfo("bomb.bin", date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    data = _zip_with(
        [(_manifest_info(), b"{}"), (info, b"\x00" * (11 * 1024 * 1024))],
        compression=zipfile.ZIP_DEFLATED,
    )
    result = verify_package_bytes(data)
    assert not result.verified
    assert any("compression-ratio" in item for item in result.failures)


def test_a_symbolic_link_is_refused():
    link = zipfile.ZipInfo("artifacts/link", date_time=(1980, 1, 1, 0, 0, 0))
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    data = _zip_with(
        [(_manifest_info(), b"{}"), (link, b"../target")],
        compression=zipfile.ZIP_STORED,
    )
    result = verify_package_bytes(data)
    assert not result.verified
    assert any("symbolic link" in item for item in result.failures)


def test_a_duplicate_entry_name_is_refused():
    data = _zip_with(
        [
            (_manifest_info(), b"{}"),
            (zipfile.ZipInfo("same.txt", date_time=(1980, 1, 1, 0, 0, 0)), b"one"),
            (zipfile.ZipInfo("same.txt", date_time=(1980, 1, 1, 0, 0, 0)), b"two"),
        ],
        compression=zipfile.ZIP_STORED,
    )
    result = verify_package_bytes(data)
    assert not result.verified
    assert any("duplicate entry" in item for item in result.failures)


async def test_a_truncated_package_is_refused(db, case):
    data = await _built_package(db, case)
    result = verify_package_bytes(data[: len(data) // 2])
    assert not result.verified
    assert result.failures


async def test_an_unsupported_package_version_is_refused(db, case):
    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["package_version"] = "2.0"
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("package version is not supported" in item for item in result.failures)


async def test_a_malformed_manifest_is_refused(db, case):
    data = await _built_package(db, case)
    tampered = _rewrite_package(data, {MANIFEST_NAME: b"{"})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("not valid JSON" in item for item in result.failures)


async def test_an_artifact_with_a_non_string_path_is_a_failure_not_a_crash(db, case):
    from droidtrace.services.report_export_service import _manifest_digest

    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["artifacts"][0]["path_in_package"] = ["not", "a", "path"]
    manifest["manifest_digest"] = _manifest_digest(manifest)
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})

    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("string path_in_package" in item for item in result.failures)


async def test_a_malformed_finding_id_list_is_a_failure_not_a_crash(db, case):
    from droidtrace.services.report_export_service import _manifest_digest

    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["analysis"]["finding_ids"] = [{"not": "an id"}]
    manifest["manifest_digest"] = _manifest_digest(manifest)
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})

    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("finding_id list is malformed" in item for item in result.failures)


async def test_a_manifest_whose_finding_ids_disagree_with_report_json_is_refused(db, case):
    from droidtrace.services.report_export_service import _manifest_digest

    data = await _built_package(db, case)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read(MANIFEST_NAME))
    manifest["analysis"]["finding_ids"] = []
    manifest["manifest_digest"] = _manifest_digest(manifest)
    tampered = _rewrite_package(data, {MANIFEST_NAME: json.dumps(manifest).encode("utf-8")})
    result = verify_package_bytes(tampered)
    assert not result.verified
    assert any("finding ids do not match" in item for item in result.failures)
