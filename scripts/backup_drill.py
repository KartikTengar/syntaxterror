#!/usr/bin/env python3
"""Isolated backup/restore drill for DroidTrace (Phase 16 operations).

Drives the real, running stack end to end (evidence service and backup
service exactly as a real case would use them), inside the API container:

1. create a case over HTTP (X-API-Key when API_KEYS are configured),
2. upload two synthetic, non-malicious ZIP artifacts,
3. run backup_service.create_backup into the deployment's BACKUP_PATH,
4. run backup_service.verify_backup (independent manifest + digest check),
5. destroy the evidence: artifact rows, case row and stored bytes,
6. run backup_service.restore_backup (digests re-verified before writes),
7. prove the reconstruction over HTTP (list, verify, download bytes),
8. tamper detection: an edited object in a bundle COPY must fail verify,
9. tombstone safety: after a tombstone is recorded, restore must refuse.

Self-contained on purpose - `docker exec -i <api-container> python - <
scripts/backup_drill.py`. Synthetic zips only (documents nothing else).
JSON report on stdout; human progress on stderr. Exit 0 iff every
required step passed.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import random
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.db.models import Artifact, Case, DataTombstone
from droidtrace.db.session import async_session_maker
from droidtrace.services.authorization import parse_api_keys
from droidtrace.services.backup_service import (
    TombstonedRestoreError,
    create_backup,
    restore_backup,
    verify_backup,
)
from sqlalchemy import select

API_BASE = "http://localhost:8000"
UPLOAD_CONTENT_TYPE = "application/vnd.android.package-archive"


def log(step: str, message: str) -> None:
    print(f"[drill] {step}: {message}", file=sys.stderr, flush=True)


def make_synthetic_zip(marker: bytes) -> bytes:
    """Build the same non-malicious test archive the backend tests use.

    Content is synthetic and deterministic: a stub manifest and a DEX-shaped
    text marker. Nothing from this drill is executable as an APK; it exists
    to move real bytes through the artifact store and backup bundle.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        manifest.external_attr = 0o644 << 16
        zf.writestr(manifest, "<?xml version='1.0'?><manifest/>")
        dex = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
        dex.external_attr = 0o644 << 16
        zf.writestr(dex, marker)
    return buf.getvalue()


def http_request(
    method: str, path: str, *, body: bytes | None = None, extra: dict[str, str] | None = None
) -> tuple[int, bytes]:
    """Plain urllib HTTP against the in-container API (no httpx needed here)."""
    headers: dict[str, str] = dict(extra or {})
    api_keys = os.environ.get("API_KEYS", "")
    if api_keys and "Authorization" not in headers and "X-API-Key" not in headers:
        keys = parse_api_keys(api_keys)
        if not keys:
            raise RuntimeError("API_KEYS set but unparseable; drill cannot authenticate")
        # Any configured key is legitimate for the drill; names are recorded
        # in audit logs, values are not.
        key_name, key_value = next(iter(keys.items()))
        headers["X-API-Key"] = key_value
        log("auth", f"using configured API key {key_name!r}")
    if body is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    url = f"{API_BASE}{path}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        # Expected refusals (404 after deletion, 409/422 on bad input) are
        # evidence too; return them instead of aborting the drill.
        return exc.code, exc.read()


def api_call(
    method: str, path: str, *, body: bytes | None = None, extra: dict[str, str] | None = None
) -> tuple[int, Any]:
    status, raw = http_request(method, path, body=body, extra=extra)
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, raw


STEP_RESULTS: list[dict[str, Any]] = []


def record(
    step: str, ok: bool, detail: dict[str, Any], started: float, *, required: bool = True
) -> None:
    STEP_RESULTS.append(
        {
            "step": step,
            "ok": bool(ok),
            "required": required,
            "duration_ms": int((time.monotonic() - started) * 1000),
            **detail,
        }
    )
    log(step, "ok" if ok else "FAIL")


def create_test_store_bytes(count: int = 2) -> list[tuple[str, bytes]]:
    rng = random.Random(0xD4)
    out = []
    for i in range(count):
        marker = f"synthetic-dex-{i}-{rng.randrange(1 << 32):08x}\n".encode()
        out.append((f"drill-segment-{i}.apk", make_synthetic_zip(marker)))
    return out


async def main() -> int:
    from droidtrace.core.config import get_settings

    settings = get_settings()
    backup_root = Path(settings.BACKUP_PATH)
    store = get_artifact_store()
    env_info = {
        "api_base": API_BASE,
        "artifact_store_type": settings.ARTIFACT_STORE_TYPE,
        "backup_path": str(backup_root),
        "environment": settings.ENVIRONMENT,
        "started_at": datetime.now(UTC).isoformat(),
    }

    # 1. Case over the real API.
    t = time.monotonic()
    status, case = api_call(
        "POST",
        "/api/v1/cases",
        body=json.dumps({"name": f"Backup drill {datetime.now(UTC).isoformat()}"}).encode(),
    )
    ok = status == 201 and isinstance(case, dict) and case.get("id")
    record("case.create", ok, {"status": status, "case_id": case.get("id") if ok else None}, t)
    if not ok:
        return _finish(env_info)
    case_id = case["id"]

    # 2. Two synthetic artifacts through the real upload path.
    t = time.monotonic()
    uploads: list[dict[str, Any]] = []
    ok = True
    for name, blob in create_test_store_bytes(2):
        boundary = f"drill-{uuid.uuid4().hex}"
        payload = (
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'
                f"Content-Type: {UPLOAD_CONTENT_TYPE}\r\n\r\n"
            ).encode()
            + blob
            + f"\r\n--{boundary}--\r\n".encode()
        )
        status, artifact = api_call(
            "POST",
            f"/api/v1/artifacts/upload?case_id={case_id}",
            body=payload,
            extra={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        uploads.append(
            {
                "status": status,
                "id": artifact.get("id") if isinstance(artifact, dict) else None,
                "sha256": artifact.get("sha256") if isinstance(artifact, dict) else None,
            }
        )
        if status != 201:
            ok = False
            break
    record(
        "artifact.upload",
        ok,
        {"uploads": uploads, "expected_count": 2},
        t,
    )
    if not ok:
        return _finish(env_info)

    # 3. Backup bundle in the deployment's own backup path (the volume).
    t = time.monotonic()
    async with async_session_maker() as db:
        manifest = await create_backup(db, uuid.UUID(case_id), backup_root, store)
    manifest_summary = {
        "backup_id": manifest.backup_id,
        "manifest_sha256": manifest.manifest_sha256,
        "artifact_count": manifest.artifact_count,
        "total_size_bytes": manifest.total_size_bytes,
    }
    record("backup.create", manifest.artifact_count == 2, manifest_summary, t)

    # 4. Independent verification of the bundle (manifest + each digest).
    t = time.monotonic()
    verification = verify_backup(backup_root, manifest.backup_id)
    record(
        "backup.verify",
        verification.verified,
        {"verified": verification.verified, "failures": list(verification.failures)},
        t,
    )

    # 5. Destroy the evidence completely (rows + stored bytes).
    t = time.monotonic()
    async with async_session_maker() as db:
        artifacts = list(
            (await db.execute(select(Artifact).where(Artifact.case_id == uuid.UUID(case_id))))
            .scalars()
            .all()
        )
        deleted_objects = 0
        for artifact in artifacts:
            store.delete(artifact.object_id, force=True)
            deleted_objects += 1
        case_row = await db.get(Case, uuid.UUID(case_id))
        if case_row is None:
            record(
                "evidence.destroy", False, {"error": "expected case row present"}, t, required=False
            )
            return _finish(env_info)
        await db.delete(case_row)
        await db.commit()
    status, gone = api_call("GET", f"/api/v1/cases/{case_id}")
    record(
        "evidence.destroy",
        status == 404,
        {"deleted_objects": deleted_objects, "case_status_after": status},
        t,
    )

    # 6. Restore — every digest re-verified before a row or byte is written.
    t = time.monotonic()
    async with async_session_maker() as db:
        restored = await restore_backup(db, backup_root, manifest.backup_id, store)
    record(
        "backup.restore",
        str(restored.id) == case_id,
        {"restored_case_id": str(restored.id)},
        t,
    )

    # 7. Reconstruction observable through the real API, incl. byte digests.
    t = time.monotonic()
    status, listing = api_call("GET", f"/api/v1/artifacts?case_id={case_id}")
    items = (listing.get("items") or []) if isinstance(listing, dict) else []
    expected_digests = {u["sha256"] for u in uploads}
    digests = {a.get("sha256") for a in items}
    # The restored rows must also point at real, re-verified bytes.
    downloaded_digests: dict[str, str | None] = {}
    for item in items:
        raw = http_request("GET", f"/api/v1/artifacts/{item['id']}/download")[1]
        downloaded_digests[str(item["id"])] = hashlib.sha256(raw).hexdigest()
    bytes_ok = all(downloaded_digests.get(str(item["id"])) == item.get("sha256") for item in items)
    record(
        "restore.reconstruction",
        status == 200 and len(items) == 2 and digests == expected_digests and bytes_ok,
        {
            "artifact_count": len(items),
            "digests_match": digests == expected_digests,
            "bytes_match": bytes_ok,
        },
        t,
    )

    # 8. Tamper detection on a bundle COPY (the original stays intact).
    # The API root filesystem is read-only; /tmp is the writable tmpfs, so
    # the copy lives there rather than beside the backup volume.
    t = time.monotonic()
    tampered_root = Path(tempfile.mkdtemp(prefix="backup-drill-tampered-", dir="/tmp"))
    try:
        shutil.copytree(backup_root / manifest.backup_id, tampered_root / manifest.backup_id)
        objects = sorted(
            p for p in (tampered_root / manifest.backup_id / "objects").iterdir() if p.is_file()
        )
        objects[0].write_bytes(objects[0].read_bytes() + b"\x00")
        tampered_verify = verify_backup(tampered_root, manifest.backup_id)
        tampered_ok = (not tampered_verify.verified) and bool(tampered_verify.failures)
        record(
            "verify.tamper_detected",
            tampered_ok,
            {
                "tampered_verified": tampered_verify.verified,
                "failures": list(tampered_verify.failures),
                "tampered_root": str(tampered_root),
            },
            t,
            required=False,
        )
    finally:
        shutil.rmtree(tampered_root, ignore_errors=True)

    # 9. Tombstone refusal — restore must refuse destroyed-by-decision data.
    t = time.monotonic()
    async with async_session_maker() as db:
        db.add(
            DataTombstone(
                case_id=uuid.UUID(case_id),
                object_type="case",
                object_id=case_id,
                digest=None,
                reason="Backup drill: record a tombstone, then expect restore refusal.",
                actor="scripts/backup_drill.py",
            )
        )
        await db.commit()
        refused_message = "<no attempt yet>"
    refusal_ok = False
    try:
        async with async_session_maker() as db:
            await restore_backup(db, backup_root, manifest.backup_id, store)
        refused_message = "restore unexpectedly SUCCEEDED after tombstone"
    except TombstonedRestoreError as exc:
        refusal_ok = True
        refused_message = str(exc)
    record(
        "tombstone.restore_refused",
        refusal_ok,
        {"message": refused_message},
        t,
        required=False,
    )
    return _finish(env_info)


def _finish(env_info: dict[str, Any]) -> int:
    required = [s for s in STEP_RESULTS if s["required"]]
    verdict = "PASS" if required and all(s["ok"] for s in required) else "FAIL"
    report = {
        **env_info,
        "finished_at": datetime.now(UTC).isoformat(),
        "steps": STEP_RESULTS,
        "verdict": verdict,
    }
    # Structlog already writes request-scoped lines to stdout; the marker
    # lets a host-side wrapper extract the report without guessing.
    print("===DRILL_REPORT_JSON===")
    print(json.dumps(report, indent=2))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
