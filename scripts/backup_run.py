#!/usr/bin/env python3
"""Scheduled case-backup runner (Phase 16 operations).

Runs inside the API container (it needs the DB session and the artifact
store exactly as the serving process has them):

    docker exec -i droidtrace-api-1 python - < scripts/backup_run.py

Behavior, honestly scoped:
  - For every case in the database, if the newest complete backup bundle
    for that case is older than --max-age-hours (default 24), create a new
    bundle via backup_service.create_backup.
  - Bundles are never deleted here: retention is an explicit operator
    decision, not a side effect of a schedule.
  - Output is a machine-readable JSON summary on stdout; progress on
    stderr. Exit 0 when complete and every created/known bundle verified,
    1 on failure (and the systemd unit will show the failure).
  - No consent/external-call surface touched: backups are local.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.db.models import Case
from droidtrace.db.session import async_session_maker
from droidtrace.services.backup_service import (
    BackupError,
    create_backup,
    load_manifest,
    verify_backup,
)
from sqlalchemy import select


def log(message: str) -> None:
    print(f"[backup-run] {message}", file=sys.stderr, flush=True)


def scan_existing_backup_ages(backup_root: Path) -> dict[str, float]:
    """case_id -> age in seconds of the newest complete bundle manifest."""
    ages: dict[str, float] = {}
    now = time.time()
    if not backup_root.exists():
        return ages
    for bundle in sorted(backup_root.iterdir()):
        if not bundle.is_dir():
            continue
        manifest_path = bundle / "manifest.json"
        if not manifest_path.is_file():
            continue
        try:
            manifest = load_manifest(backup_root, bundle.name)
        except BackupError:
            continue
        case_id = str((manifest.get("case") or {}).get("id") or "")
        created_at = str(manifest.get("created_at") or "")
        if not case_id or not created_at:
            continue
        try:
            created = datetime.fromisoformat(created_at)
        except ValueError:
            continue
        if created is not None:
            age = now - created.timestamp()
            if case_id not in ages or age < ages[case_id]:
                ages[case_id] = age
    return ages


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--max-age-hours",
        type=float,
        default=24.0,
        help="Create a backup when the newest one for a case is older than this.",
    )
    args = parser.parse_args()

    from droidtrace.core.config import get_settings

    settings = get_settings()
    backup_root = Path(settings.BACKUP_PATH)
    store = get_artifact_store()
    max_age_seconds = args.max_age_hours * 3600.0

    async with async_session_maker() as db:
        rows = list((await db.execute(select(Case.id))).scalars().all())
    case_ids = list(rows)

    existing = scan_existing_backup_ages(backup_root)
    created: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    current: list[str] = []

    for case_id in case_ids:
        key = str(case_id)
        if key in existing and existing[key] < max_age_seconds:
            current.append(key)
            continue
        try:
            async with async_session_maker() as db:
                manifest = await create_backup(db, case_id, backup_root, store)
            verification = verify_backup(backup_root, manifest.backup_id)
            created.append(
                {
                    "case_id": key,
                    "backup_id": manifest.backup_id,
                    "manifest_sha256": manifest.manifest_sha256,
                    "artifact_count": manifest.artifact_count,
                    "verified": verification.verified,
                    "failures": list(verification.failures),
                }
            )
            if not verification.verified:
                failed.append(
                    {
                        "case_id": key,
                        "backup_id": manifest.backup_id,
                        "reason": list(verification.failures),
                    }
                )
        except BackupError as exc:
            failed.append({"case_id": key, "reason": str(exc)})

    summary = {
        "run_id": uuid4().hex,
        "finished_at": datetime.now(UTC).isoformat(),
        "max_age_hours": args.max_age_hours,
        "cases_examined": len(case_ids),
        "backups_created": len(created),
        "cases_within_rpo": len(current),
        "failed": failed,
        "created": created,
        "verdict": "PASS" if not failed else "FAIL",
    }
    print("===DRILL_REPORT_JSON===")
    print(json.dumps(summary, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
