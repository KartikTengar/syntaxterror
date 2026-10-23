"""Health and readiness endpoints (Phase 02, expanded in Phase 16).

The endpoints deliberately separate three questions:

* ``/health/live`` — is the process alive? It has no dependency checks, so a
  temporary database outage does not make an orchestrator restart-loop the
  process.
* ``/health/ready`` — can this instance serve evidence reads? The database and
  the configured artifact store must both answer. Queue health is reported by
  ``/health`` (and by metrics) but is not a readiness gate for read traffic.
* ``/health`` — a diagnostic summary of every dependency for an operator or the
  UI. It names states, never exception strings, paths, credentials or samples.

The checks are bounded and do not raise. A failed check is reported as
``unhealthy`` and the overall state is ``degraded``; an engine or storage
failure is never translated into a clean/healthy result.
"""

import asyncio

import redis.asyncio as redis
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.session import get_db

router = APIRouter(tags=["health"])
probes_router = APIRouter(tags=["health-probes"])
logger = get_logger(__name__)

#: Upper bound for one database probe. Without it, a stopped database (or a
#: DNS failure while Docker resolves the service name) can leave a readiness
#: request blocked for tens of seconds, which defeats the probe's purpose and
#: also stalls a Prometheus scrape. Three seconds is shorter than any sane
#: scrape/probe interval while still tolerating a briefly busy pool.
_DATABASE_CHECK_TIMEOUT_SECONDS = 3.0


async def _database_ok(db: AsyncSession) -> bool:
    try:
        async with asyncio.timeout(_DATABASE_CHECK_TIMEOUT_SECONDS):
            await db.execute(text("SELECT 1"))
        return True
    except Exception as exc:  # noqa: BLE001 - a health check must not raise
        logger.warning("health_check_database_failed", error_type=type(exc).__name__)
        return False


async def _redis_ok() -> bool:
    settings = get_settings()
    client = None
    try:
        client = redis.from_url(
            str(settings.redis_url),
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        return bool(await client.ping())
    except Exception as exc:  # noqa: BLE001 - a health check must not raise
        logger.warning("health_check_redis_failed", error_type=type(exc).__name__)
        return False
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001 - closing must not mask the check
                pass


def _artifact_store_ok() -> bool:
    try:
        return bool(get_artifact_store().health_check())
    except Exception as exc:  # noqa: BLE001 - a health check must not raise
        logger.warning("health_check_artifact_store_failed", error_type=type(exc).__name__)
        return False


@router.get("/health")
async def health_check(db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    """Dependency diagnostics for operators and the UI.

    The payload contains state labels and the application version only. It is
    intentionally not a debugging dump: exception text can contain a DSN, a
    path or a provider response and therefore never leaves the process.
    """
    settings = get_settings()
    services: dict[str, str] = {}

    services["database"] = "healthy" if await _database_ok(db) else "unhealthy"
    services["redis"] = "healthy" if await _redis_ok() else "unhealthy"
    services["artifact_store"] = "healthy" if _artifact_store_ok() else "unhealthy"

    overall = "ok" if all(value == "healthy" for value in services.values()) else "degraded"
    return {
        "status": overall,
        "version": settings.APP_VERSION,
        "services": services,
    }


@probes_router.get("/health/live")
async def liveness() -> dict[str, str]:
    """Liveness probe — the process is up. No dependency checks."""
    return {"status": "alive"}


@probes_router.get("/health/ready")
async def readiness(db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    """Readiness probe — the database and configured artifact store answer.

    Queue availability is deliberately not part of readiness: the API can
    still serve evidence reads while Redis is briefly unavailable. The queue
    and worker state are visible in ``/health``, ``/analysis/queue`` and the
    internal metrics, so a write-path outage is not hidden.
    """
    if not await _database_ok(db):
        raise HTTPException(status_code=503, detail="Not ready: database unavailable")
    if not _artifact_store_ok():
        raise HTTPException(status_code=503, detail="Not ready: artifact store unavailable")
    return {"status": "ready"}
