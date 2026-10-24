"""Serialised Alembic migration runner for container start-up (Phase 16).

Multiple API replicas may start at once. Alembic's ``upgrade head`` is
idempotent, but two processes racing through the same DDL is not a safe way to
discover that. This runner takes a PostgreSQL session advisory lock first, so
exactly one process migrates while the others wait and then observe the schema
is already current.

The lock is per-database, not per-schema. It is released explicitly and also
when the connection closes, so a crashed migrator cannot wedge future starts.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

import asyncpg
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger

logger = get_logger(__name__)

_MIGRATION_LOCK_KEY = 0x4452544D  # "DRTM"

#: Compose waits for the Postgres healthcheck, but a healthcheck can report
#: ready a moment before the database accepts application connections. Retry
#: only transient connection failures; an authentication or missing-database
#: error is actionable and must fail immediately.
_CONNECT_ATTEMPTS = 10
_CONNECT_RETRY_SECONDS = 1.0


async def _connect_with_retry(dsn: str) -> asyncpg.Connection:
    last_error: Exception | None = None
    for attempt in range(1, _CONNECT_ATTEMPTS + 1):
        try:
            return await asyncpg.connect(dsn)
        except (OSError, asyncpg.exceptions.PostgresConnectionError) as exc:
            last_error = exc
            logger.warning(
                "database_connect_retry",
                attempt=attempt,
                max_attempts=_CONNECT_ATTEMPTS,
                error=type(exc).__name__,
            )
            if attempt == _CONNECT_ATTEMPTS:
                break
            await asyncio.sleep(_CONNECT_RETRY_SECONDS)
    assert last_error is not None
    logger.error(
        "database_connect_failed",
        attempts=_CONNECT_ATTEMPTS,
        error=type(last_error).__name__,
    )
    raise last_error


async def _wait_for_lock(connection: asyncpg.Connection, timeout_seconds: float) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while True:
        acquired = await connection.fetchval("SELECT pg_try_advisory_lock($1)", _MIGRATION_LOCK_KEY)
        if acquired:
            return True
        if asyncio.get_running_loop().time() >= deadline:
            return False
        await asyncio.sleep(1.0)


async def run_migrations() -> int:
    settings = get_settings()
    dsn = str(settings.database_url).replace("postgresql+asyncpg://", "postgresql://", 1)
    connection = await _connect_with_retry(dsn)
    try:
        if not await _wait_for_lock(connection, settings.MIGRATION_LOCK_TIMEOUT_SECONDS):
            logger.error(
                "migration_lock_timeout",
                timeout_seconds=settings.MIGRATION_LOCK_TIMEOUT_SECONDS,
            )
            return 3

        logger.info("migration_lock_acquired")
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=settings.MIGRATION_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            # Alembic's own output is the actionable failure; it contains no
            # application secrets. Emit it on stderr and return the status.
            sys.stderr.write(result.stdout)
            sys.stderr.write(result.stderr)
            logger.error("migration_failed", exit_code=result.returncode)
            return result.returncode or 1
        logger.info("migration_completed")
        return 0
    except subprocess.TimeoutExpired:
        logger.error("migration_timeout", timeout_seconds=settings.MIGRATION_TIMEOUT_SECONDS)
        return 4
    finally:
        try:
            await connection.execute("SELECT pg_advisory_unlock($1)", _MIGRATION_LOCK_KEY)
        finally:
            await connection.close()


def main() -> int:
    return asyncio.run(run_migrations())


if __name__ == "__main__":
    raise SystemExit(main())
