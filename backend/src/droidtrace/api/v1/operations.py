"""Internal operational diagnostics and Prometheus-style metrics (Phase 16).

These surfaces are deliberately separate from the evidence API:

* metrics are bounded aggregates; no case id, artifact name, sample string or
  exception text is ever emitted as a label;
* the operator status endpoint is administrator-only and returns state labels,
  not filesystem paths or secrets;
* the metrics endpoint requires a bearer token whenever ``METRICS_TOKEN`` is
  configured, and hosted startup refuses to run with metrics enabled without
  that token.
"""

from __future__ import annotations

import asyncio
import secrets
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import redis.asyncio as redis
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from droidtrace.api.v1.analysis import get_queue
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.core.config import Settings, get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.session import get_db
from droidtrace.services import request_metrics
from droidtrace.services.analysis_service import QueueStatus, collect_status
from droidtrace.services.authorization import CurrentPrincipal, Role, is_local_environment

router = APIRouter(prefix="/internal", tags=["internal-operations"])
operator_router = APIRouter(prefix="/operations", tags=["operations"])
logger = get_logger(__name__)

METRICS_TOKEN_HEADER = "X-Metrics-Token"

#: The same bound as the readiness probe: a database outage must not make a
#: scrape or the operator status endpoint hang on driver/DNS retries.
_DATABASE_CHECK_TIMEOUT_SECONDS = 3.0


def _escape_label(value: str) -> str:
    """Escape a Prometheus label value and bound its size."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')[:255]


def _line(name: str, value: float | int, labels: dict[str, str] | None = None) -> str:
    if labels:
        rendered = ",".join(f'{key}="{_escape_label(value)}"' for key, value in labels.items())
        return f"{name}{{{rendered}}} {value}"
    return f"{name} {value}"


def _nearest_existing(path: Path) -> Path:
    current = path
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def _disk_status(path: str) -> dict[str, int] | None:
    try:
        usage = shutil.disk_usage(_nearest_existing(Path(path)))
        return {"free_bytes": usage.free, "total_bytes": usage.total}
    except OSError:
        return None


async def _database_up(db: AsyncSession) -> bool:
    """Bounded database probe; metrics must stay scrapeable while it fails.

    A stopped database can make the driver's DNS/connect attempt block for
    tens of seconds. The timeout keeps both the scrape and the operator
    status endpoint responsive; the failure is still reported honestly as 0.
    """
    from sqlalchemy import text

    try:
        async with asyncio.timeout(_DATABASE_CHECK_TIMEOUT_SECONDS):
            await db.execute(text("SELECT 1"))
        return True
    except Exception as exc:  # noqa: BLE001 - metrics must remain scrapeable
        logger.warning("operations_database_check_failed", error_type=type(exc).__name__)
        return False


async def _redis_up(settings: Settings) -> bool:
    client = None
    try:
        client = redis.from_url(
            str(settings.redis_url),
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        return bool(await client.ping())
    except Exception as exc:  # noqa: BLE001 - metrics must remain scrapeable
        logger.warning("operations_redis_check_failed", error_type=type(exc).__name__)
        return False
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass


def _artifact_store_up() -> tuple[bool, dict[str, int] | None]:
    try:
        store = get_artifact_store()
        return bool(store.health_check()), store.capacity()
    except Exception as exc:  # noqa: BLE001 - metrics must remain scrapeable
        logger.warning("operations_store_check_failed", error_type=type(exc).__name__)
        return False, None


def _backup_status(backup_root: Path) -> tuple[int, float | None]:
    count = 0
    newest: float | None = None
    try:
        for child in backup_root.iterdir():
            manifest = child / "manifest.json"
            if manifest.is_file():
                count += 1
                modified = manifest.stat().st_mtime
                newest = modified if newest is None else max(newest, modified)
    except OSError:
        return 0, None
    if newest is None:
        return count, None
    return count, max(0.0, datetime.now(UTC).timestamp() - newest)


def _queue_snapshot(snapshot: QueueStatus | None) -> dict[str, Any]:
    if snapshot is None:
        return {
            "reachable": False,
            "depth": 0,
            "oldest_waiting_seconds": None,
            "counts_by_status": {},
            "active_jobs": 0,
            "failed_jobs": 0,
            "timed_out_jobs": 0,
            "stale_tasks": 0,
            "workers": [],
        }
    return {
        "reachable": snapshot.queue_reachable,
        "depth": snapshot.queue_depth,
        "depth_by_band": snapshot.depth_by_band,
        "oldest_waiting_seconds": snapshot.oldest_waiting_seconds,
        "counts_by_status": snapshot.counts_by_status,
        "active_jobs": snapshot.active_jobs,
        "failed_jobs": snapshot.failed_jobs,
        "timed_out_jobs": snapshot.timed_out_jobs,
        "stale_tasks": snapshot.stale_tasks,
        "workers": [
            {
                "worker_id": worker.worker_id,
                "stale": worker.stale,
                "last_seen_seconds_ago": worker.last_seen_seconds_ago,
                "concurrency": worker.concurrency,
                "draining": worker.draining,
                "jobs_completed": worker.jobs_completed,
                "jobs_failed": worker.jobs_failed,
            }
            for worker in snapshot.workers
        ],
    }


def _alerts(
    settings: Settings, queue: dict[str, Any], disk: dict[str, int] | None
) -> dict[str, bool]:
    workers = queue.get("workers") or []
    stale_workers = sum(1 for worker in workers if worker.get("stale"))
    free_bytes = (disk or {}).get("free_bytes")
    total_bytes = (disk or {}).get("total_bytes")
    disk_low = bool(
        free_bytes is not None
        and (
            free_bytes < settings.DISK_FREE_MIN_BYTES
            or (
                total_bytes
                and total_bytes > 0
                and (free_bytes / total_bytes) * 100 < settings.DISK_FREE_MIN_PERCENT
            )
        )
    )
    oldest = queue.get("oldest_waiting_seconds")
    return {
        "queue_backlog": int(queue.get("depth") or 0) > settings.ALERT_QUEUE_DEPTH,
        "queue_wait": oldest is not None and oldest > settings.ALERT_OLDEST_JOB_SECONDS,
        "worker_stale": stale_workers >= settings.ALERT_WORKER_STALE_COUNT,
        "disk_low": disk_low,
        "database_down": not queue.get("database_up", True),
        "artifact_store_down": not queue.get("artifact_store_up", True),
    }


async def require_metrics_access(
    request: Request,
    x_metrics_token: Annotated[str | None, Header()] = None,
) -> None:
    """Authenticate a metrics scrape without leaking the expected token."""
    settings = get_settings()
    if not settings.METRICS_ENABLED:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    expected = settings.METRICS_TOKEN
    if not expected:
        # Hosted startup refuses this configuration. Local developer metrics
        # remain usable without ceremony, but never on a hosted deployment.
        if not is_local_environment(settings.ENVIRONMENT):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
        return
    presented = x_metrics_token or ""
    authorization = request.headers.get("Authorization", "")
    if not presented and authorization.lower().startswith("bearer "):
        presented = authorization[7:].strip()
    if not presented or not secrets.compare_digest(presented, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid metrics token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def _status_snapshot(
    db: AsyncSession, settings: Settings
) -> tuple[bool, bool, QueueStatus | None]:
    database_up = await _database_up(db)
    redis_up = await _redis_up(settings)
    snapshot: QueueStatus | None = None
    if database_up:
        try:
            snapshot = await collect_status(db, get_queue(), settings=settings)
        except Exception as exc:  # noqa: BLE001 - diagnostics must remain available
            logger.warning("operations_status_failed", error_type=type(exc).__name__)
    return database_up, redis_up, snapshot


@operator_router.get("/status")
async def operator_status(
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Administrator-only deployment diagnostics.

    The response names states and capacities, never absolute paths, case ids,
    artifact filenames, exception strings or credential values.
    """
    if not principal.has_role(Role.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required."
        )

    settings = get_settings()
    database_up, redis_up, snapshot = await _status_snapshot(db, settings)
    store_up, store_capacity = _artifact_store_up()
    queue = _queue_snapshot(snapshot)
    queue["database_up"] = database_up
    queue["artifact_store_up"] = store_up
    disk = store_capacity
    if disk is None and settings.ARTIFACT_STORE_TYPE == "local":
        disk = _disk_status(settings.LOCAL_ARTIFACT_PATH)
    backup_count, backup_age = _backup_status(Path(settings.BACKUP_PATH))

    return {
        "status": "ok" if database_up and redis_up and store_up else "degraded",
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "dependencies": {
            "database": "healthy" if database_up else "unhealthy",
            "redis": "healthy" if redis_up else "unhealthy",
            "artifact_store": "healthy" if store_up else "unhealthy",
        },
        "storage": {
            "backend": settings.ARTIFACT_STORE_TYPE,
            "free_bytes": disk.get("free_bytes") if disk else None,
            "total_bytes": disk.get("total_bytes") if disk else None,
            "backup_count": backup_count,
            "backup_latest_age_seconds": round(backup_age, 3) if backup_age is not None else None,
        },
        "queue": queue,
        "alerts": _alerts(settings, queue, disk),
    }


@operator_router.get("/storage/reconcile")
async def reconcile_storage(
    principal: CurrentPrincipal,
) -> dict[str, Any]:
    """Administrator-only, non-destructive storage consistency report.

    Missing objects, orphan bytes, corrupt metadata and stale lineage
    references are reported separately. Nothing is deleted automatically:
    orphan bytes may be the only surviving evidence after a partial failure.
    """
    if not principal.has_role(Role.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required."
        )
    try:
        store = get_artifact_store()
        report = await run_in_threadpool(store.reconciliation_report)
        report["capacity"] = store.capacity()
        return report
    except Exception as exc:  # noqa: BLE001 - report a failed check honestly
        logger.warning("storage_reconciliation_failed", error_type=type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Storage reconciliation could not run.",
        ) from exc


@router.get("/metrics", include_in_schema=False, response_class=PlainTextResponse)
async def metrics(
    _access: Annotated[None, Depends(require_metrics_access)],
    db: AsyncSession = Depends(get_db),
) -> PlainTextResponse:
    """Bounded, secret-free metrics for an internal scraper."""
    settings = get_settings()
    database_up, redis_up, snapshot = await _status_snapshot(db, settings)
    store_up, capacity = _artifact_store_up()
    queue = _queue_snapshot(snapshot)
    queue["database_up"] = database_up
    queue["artifact_store_up"] = store_up
    disk = capacity
    if disk is None and settings.ARTIFACT_STORE_TYPE == "local":
        disk = _disk_status(settings.LOCAL_ARTIFACT_PATH)
    backup_count, backup_age = _backup_status(Path(settings.BACKUP_PATH))
    alerts = _alerts(settings, queue, disk)

    lines: list[str] = [
        "# HELP droidtrace_build_info Build/version identity of the API process.",
        "# TYPE droidtrace_build_info gauge",
        _line(
            "droidtrace_build_info",
            1,
            {"version": settings.APP_VERSION, "environment": settings.ENVIRONMENT},
        ),
        "# HELP droidtrace_dependency_up Whether a serving dependency answered.",
        "# TYPE droidtrace_dependency_up gauge",
        _line("droidtrace_dependency_up", 1 if database_up else 0, {"service": "database"}),
        _line("droidtrace_dependency_up", 1 if redis_up else 0, {"service": "redis"}),
        _line("droidtrace_dependency_up", 1 if store_up else 0, {"service": "artifact_store"}),
        "# HELP droidtrace_queue_depth Jobs waiting in all priority bands.",
        "# TYPE droidtrace_queue_depth gauge",
        _line("droidtrace_queue_depth", int(queue["depth"])),
        "# HELP droidtrace_queue_oldest_waiting_seconds Age of the oldest queued task.",
        "# TYPE droidtrace_queue_oldest_waiting_seconds gauge",
        _line(
            "droidtrace_queue_oldest_waiting_seconds",
            round(float(queue["oldest_waiting_seconds"]), 3)
            if queue["oldest_waiting_seconds"] is not None
            else 0,
        ),
        "# HELP droidtrace_jobs Number of engine tasks in each state.",
        "# TYPE droidtrace_jobs gauge",
    ]
    for state, count in sorted((queue.get("counts_by_status") or {}).items()):
        lines.append(_line("droidtrace_jobs", int(count), {"state": str(state)}))
    lines.extend(
        [
            "# HELP droidtrace_stale_tasks Tasks whose lease expired.",
            "# TYPE droidtrace_stale_tasks gauge",
            _line("droidtrace_stale_tasks", int(queue.get("stale_tasks") or 0)),
            "# HELP droidtrace_workers Number of known workers.",
            "# TYPE droidtrace_workers gauge",
            _line("droidtrace_workers", len(queue.get("workers") or [])),
            "# HELP droidtrace_workers_stale Workers whose last heartbeat exceeded the threshold.",
            "# TYPE droidtrace_workers_stale gauge",
            _line(
                "droidtrace_workers_stale",
                sum(1 for worker in (queue.get("workers") or []) if worker.get("stale")),
            ),
            "# HELP droidtrace_workers_draining Workers finishing in-flight work after SIGTERM.",
            "# TYPE droidtrace_workers_draining gauge",
            _line(
                "droidtrace_workers_draining",
                sum(1 for worker in (queue.get("workers") or []) if worker.get("draining")),
            ),
            "# HELP droidtrace_worker_heartbeat_age_seconds Seconds since the last heartbeat.",
            "# TYPE droidtrace_worker_heartbeat_age_seconds gauge",
        ]
    )
    for worker in queue.get("workers") or []:
        lines.append(
            _line(
                "droidtrace_worker_heartbeat_age_seconds",
                round(float(worker.get("last_seen_seconds_ago") or 0), 3),
                {"worker_id": str(worker.get("worker_id") or "unknown")},
            )
        )
    lines.extend(
        [
            "# HELP droidtrace_disk_free_bytes Free bytes visible to the artifact store.",
            "# TYPE droidtrace_disk_free_bytes gauge",
            _line(
                "droidtrace_disk_free_bytes",
                int((disk or {}).get("free_bytes") or 0),
                {"scope": "artifact_store"},
            ),
            "# HELP droidtrace_disk_total_bytes Total bytes visible to the artifact store.",
            "# TYPE droidtrace_disk_total_bytes gauge",
            _line(
                "droidtrace_disk_total_bytes",
                int((disk or {}).get("total_bytes") or 0),
                {"scope": "artifact_store"},
            ),
            "# HELP droidtrace_backups_total Number of complete backup manifests present.",
            "# TYPE droidtrace_backups_total gauge",
            _line("droidtrace_backups_total", backup_count),
            "# HELP droidtrace_backup_latest_age_seconds Age of the newest backup manifest.",
            "# TYPE droidtrace_backup_latest_age_seconds gauge",
            _line(
                "droidtrace_backup_latest_age_seconds",
                round(backup_age, 3) if backup_age is not None else 0,
            ),
            "# HELP droidtrace_alert Condition-based alert, 1 when firing.",
            "# TYPE droidtrace_alert gauge",
        ]
    )
    for name, firing in sorted(alerts.items()):
        lines.append(_line("droidtrace_alert", 1 if firing else 0, {"name": name}))
    lines.extend(
        [
            "# HELP droidtrace_alerts_total Number of firing alert conditions.",
            "# TYPE droidtrace_alerts_total gauge",
            _line("droidtrace_alerts_total", sum(1 for firing in alerts.values() if firing)),
        ]
    )
    # What the API actually served, with bounded labels (route template,
    # method, status class). The scraper's own path is excluded upstream.
    lines.extend(request_metrics.render_request_metrics())
    payload = "\n".join(lines) + "\n"
    return PlainTextResponse(
        content=payload,
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


__all__ = ["operator_router", "require_metrics_access", "router"]
