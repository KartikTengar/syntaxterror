"""PDF rendering and portable evidence packages (Phase 13, Slice C/D).

Two exports are built from a *saved* report, never from live ORM objects or
from arbitrary analyst input:

* the **PDF** is rendered by :mod:`droidtrace.services.pdf_service` from the
  validated report payload and stored as a derived, content-addressed object;
* the **evidence package** is a deterministic ZIP containing the report JSON,
  the report PDF and the case's committed artifact bytes, plus a versioned
  manifest and a per-file inventory. Every digest in the manifest is
  recomputed on verification; a changed, missing or extra file is a failure.

Neither export re-runs an engine and neither mutates a finding. Both are
audited as exports, because taking evidence out of the deployment is an
event the audit trail has to record.

The package verifier is deliberately paranoid about its input: it is the
one place where a file that this service did not just build may be read.
Paths are rejected if they are absolute, contain ``..`` or a backslash, or
are duplicated; encrypted entries are refused; and the total uncompressed
size and file count are bounded before anything is read.
"""

from __future__ import annotations

import hashlib
import io
import json
import stat
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    Artifact,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    ReportRecord,
)
from droidtrace.services.errors import ResourceNotFoundError, ServiceError
from droidtrace.services.pdf_service import PdfRenderError, render_pdf
from droidtrace.services.report_schema import Report, report_digest, report_payload
from droidtrace.services.report_service import rehydrate_report

logger = get_logger(__name__)

PACKAGE_FORMAT = "droidtrace-evidence-package/1.0"
PACKAGE_VERSION = "1.0"
PACKAGE_INTEGRITY_SCOPE = (
    "SHA-256 content integrity only; this does not establish who produced "
    "the package or prove acquisition authenticity."
)
MANIFEST_NAME = "manifest.json"
REPORT_JSON_NAME = "report.json"
REPORT_PDF_NAME = "report.pdf"
_ARTIFACT_DIR = "artifacts"
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_FILE_BYTES = 512 * 1024 * 1024
_MAX_COMPRESSION_RATIO = 200
_RATIO_CHECK_MIN_BYTES = 10 * 1024 * 1024
_MANIFEST_KEYS = frozenset(
    {
        "package_format",
        "package_version",
        "export_id",
        "export_at",
        "case",
        "report",
        "analysis",
        "selection",
        "artifacts",
        "inventory",
        "manifest_digest",
    }
)

#: What this package deliberately does not contain. Named here rather than
#: left to the reader: a partial package must not imply a complete history.
PACKAGE_OMISSIONS = (
    "Derived and non-committed artifacts are not included; only committed "
    "artifacts of the case are in the inventory.",
    "Raw engine output bytes are referenced by object id and digest in "
    "report.json but are not embedded in the package.",
    "Audit trail events are not copied into the package; the authorized "
    "provenance API remains the source of the audit history.",
    "Dynamic analysis traces, external intelligence and AI briefs are not " "included.",
    "The package is unsigned. SHA-256 establishes byte-level integrity "
    "relative to the manifest, not acquisition authenticity or chain of "
    "custody.",
)


class PackageExportError(ServiceError):
    """The export could not be produced safely."""

    status_code = 422


class PackageTooLargeError(ServiceError):
    """The case exceeds the configured export bounds."""

    status_code = 413


@dataclass(frozen=True)
class PackageResult:
    """The bytes and identity of a freshly built evidence package."""

    package_id: str
    package_digest: str
    manifest_digest: str
    export_id: str
    export_at: str
    size_bytes: int
    artifact_count: int
    file_count: int


@dataclass(frozen=True)
class PackageVerification:
    """The result of independently verifying a package."""

    package_digest: str
    manifest_digest: str | None
    report_digest: str | None
    export_id: str | None
    artifact_count: int
    file_count: int
    verified: bool
    failures: tuple[str, ...] = field(default_factory=tuple)
    signed: bool = False
    signature_verified: bool = False
    integrity_scope: str = PACKAGE_INTEGRITY_SCOPE


def _canonical_json(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest_digest(manifest: dict[str, Any]) -> str:
    content = {key: value for key, value in manifest.items() if key != "manifest_digest"}
    return _sha256(_canonical_json(content))


def _safe_entry_name(name: str) -> bool:
    """A ZIP entry name that cannot escape the package root."""
    if not name or "\x00" in name or "\\" in name:
        return False
    if name.startswith("/") or name.startswith("./"):
        return False
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("..", "") for part in path.parts):
        return False
    return not any(":" in part for part in path.parts)


def _make_zip(files: dict[str, bytes]) -> bytes:
    """A deterministic ZIP: fixed order, fixed timestamps, no compression.

    Determinism is not a security property, but it makes a package built
    twice from the same bytes comparable. Compression is skipped because
    APK/ZIP payloads are already compressed and recompressing them adds CPU
    without shrinking anything.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o600 << 16
            info.flag_bits = 0
            archive.writestr(info, files[name])
    return buffer.getvalue()


def _store_bytes(
    data: bytes,
    *,
    filename: str,
    mime_type: str,
    actor: str,
    parent_object_id: str | None,
    transform: str,
) -> ArtifactMetadata:
    store = get_artifact_store()
    metadata = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256=_sha256(data),
        size_bytes=len(data),
        mime_type=mime_type,
        original_filename=filename,
        acquired_at=datetime.now(UTC),
        acquired_by=actor,
        source="derived",
        parent_object_id=parent_object_id,
        transform=transform,
    )
    staged = store.stage(metadata)
    try:
        staged.stream.write(data)
    finally:
        staged.stream.close()
    return store.commit(staged.staging_id, metadata.sha256)


def _read_stored(object_id: str, *, max_bytes: int | None = None) -> bytes:
    store = get_artifact_store()
    stream = store.open_read_only(object_id)
    try:
        if max_bytes is None:
            return stream.read()
        data = stream.read(max_bytes + 1)
    finally:
        stream.close()
    if len(data) > max_bytes:
        raise PackageTooLargeError("The stored export exceeds the configured limit")
    return data


# ── PDF ───────────────────────────────────────────────────────────────


async def export_report_pdf(
    db: AsyncSession, row: ReportRecord, *, actor: str
) -> tuple[bytes, ReportRecord]:
    """Return the PDF of a saved report, generating and storing it if needed.

    The caller authorizes the report (and therefore its case) before this
    function sees the row. A previously stored PDF is re-verified before it
    is reused; a corrupt object is never served and a fresh one is built from
    the saved report payload.
    """
    store = get_artifact_store()
    if row.pdf_object_id and row.pdf_digest:
        try:
            if store.verify_integrity(row.pdf_object_id):
                data = _read_stored(row.pdf_object_id)
                if _sha256(data) == row.pdf_digest:
                    return data, row
        except Exception:  # noqa: BLE001 - a missing/corrupt object is rebuilt
            logger.warning("stored_report_pdf_unusable", report_id=row.report_id)

    report = await rehydrate_report(row)
    try:
        data = render_pdf(report)
    except PdfRenderError as exc:
        logger.error("report_pdf_render_failed", report_id=row.report_id, error=str(exc))
        raise PackageExportError("The report PDF could not be rendered") from None

    digest = _sha256(data)
    metadata = _store_bytes(
        data,
        filename=f"report-{row.report_id}.pdf",
        mime_type="application/pdf",
        actor=actor,
        parent_object_id=None,
        transform="report-pdf:1.0",
    )
    row.pdf_object_id = metadata.object_id
    row.pdf_digest = digest
    db.add(
        AuditEvent(
            case_id=row.case_id,
            action=AuditAction.REPORT_EXPORT,
            actor=actor,
            details={
                "report_id": row.report_id,
                "format": "pdf",
                "digest": digest,
                "size_bytes": len(data),
                "report_digest": row.digest,
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    logger.info(
        "report_pdf_exported",
        report_id=row.report_id,
        case_id=str(row.case_id),
        digest=digest,
        size_bytes=len(data),
    )
    return data, row


# ── Evidence package ──────────────────────────────────────────────────


async def _committed_artifacts(db: AsyncSession, case_id: Any) -> list[Artifact]:
    result = await db.execute(
        select(Artifact)
        .where(Artifact.case_id == case_id, Artifact.status == ArtifactStatus.COMMITTED)
        .order_by(Artifact.sha256, Artifact.object_id)
    )
    return list(result.scalars().all())


def _case_manifest(case: Any) -> dict[str, Any]:
    return {
        "case_id": str(case.case_id),
        "name": case.name,
        "created_at": case.created_at,
        "created_by": case.created_by,
        "retention_policy": case.retention_policy,
        "legal_hold": bool(case.legal_hold),
    }


def _analysis_manifest(report: Report) -> dict[str, Any]:
    """The analysis identity and outcome summary, readable without report.json."""
    triage = report.triage_score
    opacity = report.opacity
    coverage = report.coverage
    return {
        "analysis_run_id": report.analysis_run_id,
        "artifact_sha256": report.artifact.sha256,
        "configuration_digest": report.configuration_digest,
        "engine_versions": dict(report.engine_versions),
        "ruleset_versions": dict(report.ruleset_versions),
        "config_digests": dict(report.config_digests),
        "engine_runs": [
            {
                "engine": run.engine,
                "engine_version": run.engine_version,
                "outcome": run.outcome,
                "status": run.status,
                "findings_count": run.findings_count,
            }
            for run in report.engine_runs
        ],
        "finding_ids": [finding.finding_id for finding in report.findings],
        "triage": (
            None
            if triage is None
            else {
                "schema_version": triage.schema_version,
                "score": triage.score,
                "band": triage.band,
                "policy_digest": triage.policy_digest,
            }
        ),
        "opacity": (
            None
            if opacity is None
            else {
                "schema_version": opacity.schema_version,
                "score": opacity.score,
                "state": opacity.state,
            }
        ),
        "coverage": (
            None
            if coverage is None
            else {
                "schema_version": coverage.schema_version,
                "state": coverage.state,
                "completed_module_percent": coverage.completed_module_percent,
            }
        ),
    }


def _selection_manifest(*, included: int, excluded: int) -> dict[str, Any]:
    return {
        "scope": "one saved report and the committed artifacts of its case",
        "artifact_count": included,
        "excluded_artifact_count": excluded,
        "raw_engine_outputs_included": False,
        "audit_events_included": False,
        "dynamic_traces_included": False,
        "ai_briefs_included": False,
        "signed": False,
        "signature": None,
        "omissions": list(PACKAGE_OMISSIONS),
    }


def _build_package_files(
    report: Report,
    artifacts: list[tuple[Artifact, bytes]],
    *,
    excluded_artifacts: int = 0,
) -> tuple[dict[str, bytes], dict[str, Any], str]:
    """Build every file, the manifest and the manifest digest."""
    report_json = _canonical_json(report_payload(report))
    try:
        report_pdf = render_pdf(report)
    except PdfRenderError as exc:
        logger.error("package_pdf_render_failed", report_id=report.report_id, error=str(exc))
        raise PackageExportError("The report PDF could not be rendered") from None

    files: dict[str, bytes] = {
        REPORT_JSON_NAME: report_json,
        REPORT_PDF_NAME: report_pdf,
    }
    artifact_entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for artifact, data in artifacts:
        path = f"{_ARTIFACT_DIR}/{artifact.sha256}"
        if path not in seen_paths:
            files[path] = data
            seen_paths.add(path)
        artifact_entries.append(
            {
                "object_id": artifact.object_id,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "original_filename": artifact.original_filename,
                "path_in_package": path,
                "mime_type": artifact.mime_type,
                "status": artifact.status.value,
                "acquired_at": artifact.acquired_at.isoformat(),
                "acquired_by": artifact.acquired_by,
                "parent_object_id": artifact.parent_object_id,
                "transform": artifact.transform,
            }
        )

    inventory = [
        {"path": path, "sha256": _sha256(data), "size_bytes": len(data)}
        for path, data in files.items()
    ]
    inventory.sort(key=lambda item: str(item["path"]))

    manifest: dict[str, Any] = {
        "package_format": PACKAGE_FORMAT,
        "package_version": PACKAGE_VERSION,
        "export_id": report.export_id or "",
        "export_at": report.export_at or "",
        "case": _case_manifest(report.case),
        "report": {
            "report_id": report.report_id,
            "schema_version": report.schema_version,
            "digest": report.digest,
            "analysis_run_id": report.analysis_run_id,
        },
        "analysis": _analysis_manifest(report),
        "selection": _selection_manifest(included=len(artifacts), excluded=excluded_artifacts),
        "artifacts": artifact_entries,
        "inventory": inventory,
    }
    manifest["manifest_digest"] = _manifest_digest(manifest)
    return files, manifest, manifest["manifest_digest"]


async def export_evidence_package(
    db: AsyncSession, row: ReportRecord, *, actor: str
) -> tuple[bytes, PackageResult, ReportRecord]:
    """Build, verify and store a portable evidence package for a saved report.

    The caller authorizes the report first. Building twice over the same
    report and artifacts produces a new export id (the export event is a
    new event) but the same content digests; the stored package is never
    overwritten.
    """
    settings = get_settings()
    report = await rehydrate_report(row)
    artifacts = await _committed_artifacts(db, row.case_id)
    total_artifacts = await db.scalar(
        select(func.count()).select_from(Artifact).where(Artifact.case_id == row.case_id)
    )
    excluded_artifacts = max(0, int(total_artifacts or 0) - len(artifacts))
    if len(artifacts) > settings.PACKAGE_MAX_ARTIFACTS:
        raise PackageTooLargeError(
            f"The case has more than {settings.PACKAGE_MAX_ARTIFACTS} artifacts"
        )

    loaded: list[tuple[Artifact, bytes]] = []
    total = 0
    for artifact in artifacts:
        try:
            data = _read_stored(artifact.object_id)
        except Exception:  # noqa: BLE001 - missing bytes are a refused export
            logger.error(
                "package_artifact_unreadable",
                report_id=row.report_id,
                object_id=artifact.object_id,
            )
            raise PackageExportError(
                "An artifact in this case could not be read; the package was not built"
            ) from None
        if _sha256(data) != artifact.sha256:
            logger.error(
                "package_artifact_digest_mismatch",
                report_id=row.report_id,
                object_id=artifact.object_id,
            )
            raise PackageExportError(
                "An artifact failed its digest check; the package was not built"
            )
        total += len(data)
        if total > settings.PACKAGE_MAX_BYTES:
            raise PackageTooLargeError(
                f"The case exceeds the {settings.PACKAGE_MAX_BYTES}-byte export limit"
            )
        loaded.append((artifact, data))

    export_at = datetime.now(UTC)
    export_id = generate_object_id()
    report = report.model_copy(update={"export_id": export_id, "export_at": export_at.isoformat()})
    files, manifest, manifest_digest = _build_package_files(
        report, loaded, excluded_artifacts=excluded_artifacts
    )
    files[MANIFEST_NAME] = _canonical_json(manifest)
    if len(files) > settings.PACKAGE_MAX_FILES:
        raise PackageTooLargeError(
            f"The package would contain more than {settings.PACKAGE_MAX_FILES} files"
        )
    package_bytes = _make_zip(files)

    verification = verify_package_bytes(package_bytes)
    if not verification.verified:
        logger.error(
            "package_self_verification_failed",
            report_id=row.report_id,
            failures=list(verification.failures),
        )
        raise PackageExportError("The package failed its own verification")

    package_digest = _sha256(package_bytes)
    metadata = _store_bytes(
        package_bytes,
        filename=f"report-{row.report_id}.zip",
        mime_type="application/zip",
        actor=actor,
        parent_object_id=None,
        transform="evidence-package:1.0",
    )

    row.export_id = export_id
    row.export_at = export_at
    row.package_id = metadata.object_id
    row.package_digest = package_digest
    db.add(
        AuditEvent(
            case_id=row.case_id,
            action=AuditAction.PACKAGE_EXPORT,
            actor=actor,
            details={
                "report_id": row.report_id,
                "export_id": export_id,
                "package_digest": package_digest,
                "manifest_digest": manifest_digest,
                "report_digest": row.digest,
                "artifact_count": len(loaded),
                "file_count": len(files),
                "size_bytes": len(package_bytes),
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    logger.info(
        "evidence_package_exported",
        report_id=row.report_id,
        case_id=str(row.case_id),
        package_digest=package_digest,
        manifest_digest=manifest_digest,
        artifact_count=len(loaded),
    )
    result = PackageResult(
        package_id=metadata.object_id,
        package_digest=package_digest,
        manifest_digest=manifest_digest,
        export_id=export_id,
        export_at=export_at.isoformat(),
        size_bytes=len(package_bytes),
        artifact_count=len(loaded),
        file_count=len(files),
    )
    return package_bytes, result, row


def verify_package_bytes(data: bytes) -> PackageVerification:
    """Verify a package independently, without extracting a single file."""
    settings = get_settings()
    failures: list[str] = []
    manifest: dict[str, Any] | None = None
    manifest_digest: str | None = None
    report_digest_value: str | None = None
    export_id: str | None = None
    artifact_count = 0
    file_count = 0
    analysis_manifest: dict[str, Any] | None = None
    package_digest = _sha256(data)

    if len(data) > settings.PACKAGE_MAX_BYTES + _MAX_MANIFEST_BYTES:
        return PackageVerification(
            package_digest=package_digest,
            manifest_digest=None,
            report_digest=None,
            export_id=None,
            artifact_count=0,
            file_count=0,
            verified=False,
            failures=("the package exceeds the configured size limit",),
        )

    try:
        archive = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return PackageVerification(
            package_digest=package_digest,
            manifest_digest=None,
            report_digest=None,
            export_id=None,
            artifact_count=0,
            file_count=0,
            verified=False,
            failures=("the package is not a readable ZIP archive",),
        )

    with archive:
        infos = archive.infolist()
        file_count = len(infos)
        if file_count > settings.PACKAGE_MAX_FILES:
            failures.append("the package contains too many files")
        names: list[str] = []
        info_by_name: dict[str, zipfile.ZipInfo] = {}
        total = 0
        total_compressed = 0
        for entry_info in infos:
            if entry_info.is_dir():
                failures.append(f"directory entry is not allowed: {entry_info.filename}")
                continue
            if not _safe_entry_name(entry_info.filename):
                failures.append(f"unsafe entry name: {entry_info.filename!r}")
            if entry_info.flag_bits & 0x1:
                failures.append(f"encrypted entry is not allowed: {entry_info.filename}")
            mode = (entry_info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                failures.append(f"symbolic link is not allowed: {entry_info.filename}")
            if entry_info.file_size > _MAX_FILE_BYTES:
                failures.append(f"entry exceeds the per-file size limit: {entry_info.filename}")
            if (
                entry_info.file_size >= _RATIO_CHECK_MIN_BYTES
                and entry_info.compress_size > 0
                and entry_info.file_size / entry_info.compress_size > _MAX_COMPRESSION_RATIO
            ):
                failures.append(f"entry exceeds the compression-ratio limit: {entry_info.filename}")
            names.append(entry_info.filename)
            info_by_name[entry_info.filename] = entry_info
            total += entry_info.file_size
            total_compressed += entry_info.compress_size
        if len(names) != len(set(names)):
            failures.append("the package contains duplicate entry names")
        if total > settings.PACKAGE_MAX_BYTES + _MAX_MANIFEST_BYTES:
            failures.append("the package exceeds the configured uncompressed size limit")
        if total_compressed and total / total_compressed > _MAX_COMPRESSION_RATIO:
            failures.append("the package exceeds the aggregate compression-ratio limit")
        if archive.testzip() is not None:
            failures.append("the package failed its ZIP integrity test")

        if MANIFEST_NAME not in names:
            failures.append("the package has no manifest.json")
        else:
            try:
                manifest_bytes = archive.read(MANIFEST_NAME)
            except Exception:  # noqa: BLE001 - a read failure is a verification failure
                manifest_bytes = b""
                failures.append("the manifest could not be read")
            if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
                failures.append("the manifest exceeds the size limit")
            else:
                try:
                    parsed = json.loads(manifest_bytes)
                    manifest = parsed if isinstance(parsed, dict) else None
                    if manifest is None:
                        failures.append("the manifest is not a JSON object")
                except (ValueError, UnicodeDecodeError):
                    failures.append("the manifest is not valid JSON")

        if manifest is not None:
            unknown = set(manifest) - _MANIFEST_KEYS
            if unknown:
                failures.append(
                    "the manifest has unsupported fields: " + ", ".join(sorted(unknown))
                )
            manifest_digest = manifest.get("manifest_digest")
            export_id = manifest.get("export_id")
            if not isinstance(export_id, str) or not export_id:
                failures.append("the manifest has no export_id")
            if not isinstance(manifest.get("export_at"), str):
                failures.append("the manifest has no export_at")
            if not isinstance(manifest.get("case"), dict):
                failures.append("the manifest has no case")
            analysis_manifest = manifest.get("analysis")
            if not isinstance(analysis_manifest, dict):
                analysis_manifest = None
                failures.append("the manifest has no analysis summary")
            elif not isinstance(analysis_manifest.get("finding_ids"), list):
                failures.append("the analysis summary has no finding_id list")
            selection = manifest.get("selection")
            if not isinstance(selection, dict):
                failures.append("the manifest has no selection summary")
            else:
                if selection.get("signed") is not False:
                    failures.append("an unsigned package cannot claim a signature")
                if selection.get("audit_events_included") is not False:
                    failures.append("the selection summary hides the audit omission")
                omissions = selection.get("omissions")
                if not isinstance(omissions, list) or not omissions:
                    failures.append("the selection summary does not name its omissions")
            if manifest.get("package_format") != PACKAGE_FORMAT:
                failures.append("the package format is not supported")
            if manifest.get("package_version") != PACKAGE_VERSION:
                failures.append("the package version is not supported")
            if not isinstance(manifest_digest, str) or len(manifest_digest) != 64:
                failures.append("the manifest digest is missing or malformed")
            elif _manifest_digest(manifest) != manifest_digest:
                failures.append("the manifest digest does not match its content")

            inventory = manifest.get("inventory")
            if not isinstance(inventory, list):
                inventory = []
                failures.append("the manifest has no inventory")
            inventory_paths: list[str] = []
            for item in inventory:
                if not isinstance(item, dict):
                    failures.append("an inventory entry is malformed")
                    continue
                path = item.get("path")
                if not isinstance(path, str) or not _safe_entry_name(path):
                    failures.append(f"unsafe inventory path: {path!r}")
                    continue
                inventory_paths.append(path)
                if path not in names:
                    failures.append(f"inventory file is missing: {path}")
                    continue
                try:
                    content = archive.read(path)
                except Exception:  # noqa: BLE001
                    failures.append(f"inventory file could not be read: {path}")
                    continue
                inventory_info = info_by_name.get(path)
                if inventory_info is not None and len(content) != inventory_info.file_size:
                    failures.append(f"archive entry size mismatch: {path}")
                if _sha256(content) != item.get("sha256"):
                    failures.append(f"inventory digest mismatch: {path}")
                if len(content) != item.get("size_bytes"):
                    failures.append(f"inventory size mismatch: {path}")
            if len(inventory_paths) != len(set(inventory_paths)):
                failures.append("the inventory contains duplicate paths")
            expected = set(inventory_paths) | {MANIFEST_NAME}
            for name in names:
                if _safe_entry_name(name) and name not in expected:
                    failures.append(f"unexpected file is not in the inventory: {name}")

            artifacts = manifest.get("artifacts")
            if isinstance(artifacts, list):
                artifact_count = len(artifacts)
                known = set(inventory_paths)
                for artifact in artifacts:
                    if not isinstance(artifact, dict):
                        failures.append("an artifact entry is malformed")
                        continue
                    path = artifact.get("path_in_package")
                    declared = artifact.get("sha256")
                    if not isinstance(path, str):
                        failures.append("an artifact entry has no string path_in_package")
                        continue
                    if path not in known:
                        failures.append(f"artifact is not in the inventory: {path}")
                    if (
                        not path.startswith(f"{_ARTIFACT_DIR}/")
                        or not isinstance(declared, str)
                        or path.rsplit("/", 1)[-1] != declared
                    ):
                        failures.append(f"artifact path and digest disagree: {path}")
                selection = manifest.get("selection")
                if isinstance(selection, dict):
                    if selection.get("artifact_count") != artifact_count:
                        failures.append(
                            "the selection artifact count does not match the artifact list"
                        )
                    excluded = selection.get("excluded_artifact_count")
                    if not isinstance(excluded, int) or excluded < 0:
                        failures.append(
                            "the selection excluded_artifact_count is missing or invalid"
                        )
            else:
                failures.append("the manifest has no artifact list")

            report_ref = manifest.get("report")
            if not isinstance(report_ref, dict):
                failures.append("the manifest has no report reference")
            else:
                report_digest_value = report_ref.get("digest")
                if REPORT_JSON_NAME not in names:
                    failures.append("the package has no report.json")
                else:
                    try:
                        report_bytes = archive.read(REPORT_JSON_NAME)
                        report_model = Report.model_validate(json.loads(report_bytes))
                    except Exception:  # noqa: BLE001
                        failures.append("report.json is not a valid report")
                    else:
                        if report_digest(report_model) != report_digest_value:
                            failures.append("report.json does not match the report digest")
                        if report_model.report_id != report_ref.get("report_id"):
                            failures.append("report.json identifies a different report")
                        if report_digest(report_model) != report_model.digest:
                            failures.append("report.json does not match its own digest")
                        if analysis_manifest is not None:
                            ids = analysis_manifest.get("finding_ids")
                            if isinstance(ids, list):
                                report_ids = [f.finding_id for f in report_model.findings]
                                if not all(isinstance(item, str) for item in ids):
                                    failures.append(
                                        "the analysis summary finding_id list is malformed"
                                    )
                                elif sorted(ids) != sorted(report_ids):
                                    failures.append(
                                        "the analysis summary finding ids do not match "
                                        "report.json"
                                    )
                            if (
                                analysis_manifest.get("analysis_run_id")
                                != report_model.analysis_run_id
                            ):
                                failures.append(
                                    "the analysis summary names a different analysis run"
                                )

    return PackageVerification(
        package_digest=package_digest,
        manifest_digest=manifest_digest,
        report_digest=report_digest_value,
        export_id=export_id,
        artifact_count=artifact_count,
        file_count=file_count,
        verified=not failures,
        failures=tuple(failures),
    )


async def verify_stored_package(
    db: AsyncSession, row: ReportRecord, *, actor: str
) -> PackageVerification:
    """Verify the package stored for a report and record the verification."""
    if not row.package_id or not row.package_digest:
        raise ResourceNotFoundError("No evidence package exists for this report")
    try:
        data = _read_stored(row.package_id)
    except Exception:  # noqa: BLE001 - a missing package is a verification failure
        raise ResourceNotFoundError("The stored evidence package is not readable") from None
    result = verify_package_bytes(data)
    if result.package_digest != row.package_digest:
        result = PackageVerification(
            package_digest=result.package_digest,
            manifest_digest=result.manifest_digest,
            report_digest=result.report_digest,
            export_id=result.export_id,
            artifact_count=result.artifact_count,
            file_count=result.file_count,
            verified=False,
            failures=(*result.failures, "the package bytes do not match its recorded digest"),
        )
    db.add(
        AuditEvent(
            case_id=row.case_id,
            action=AuditAction.PACKAGE_VERIFY,
            actor=actor,
            details={
                "report_id": row.report_id,
                "package_digest": result.package_digest,
                "manifest_digest": result.manifest_digest,
                "verified": result.verified,
                "failure_count": len(result.failures),
            },
        )
    )
    await db.commit()
    return result


def read_stored_pdf(row: ReportRecord) -> bytes:
    """Read the stored PDF of a report; the caller has already authorized it."""
    if not row.pdf_object_id:
        raise ResourceNotFoundError("No PDF exists for this report")
    return _read_stored(row.pdf_object_id)


def read_stored_package(row: ReportRecord) -> bytes:
    """Read the stored package of a report; the caller has already authorized it.

    A download is not a rebuild. The bytes are served only if they still
    match the package digest recorded on the report row; a changed object is
    refused rather than returned under a digest it no longer has.
    """
    if not row.package_id:
        raise ResourceNotFoundError("No evidence package exists for this report")
    if not row.package_digest:
        raise PackageExportError("The stored evidence package has no recorded digest")
    data = _read_stored(row.package_id)
    if _sha256(data) != row.package_digest:
        raise PackageExportError("The stored evidence package does not match its recorded digest")
    return data


__all__ = [
    "PACKAGE_FORMAT",
    "PACKAGE_VERSION",
    "MANIFEST_NAME",
    "REPORT_JSON_NAME",
    "REPORT_PDF_NAME",
    "PackageExportError",
    "PackageTooLargeError",
    "PackageResult",
    "PackageVerification",
    "export_report_pdf",
    "export_evidence_package",
    "verify_package_bytes",
    "verify_stored_package",
    "read_stored_pdf",
    "read_stored_package",
]
