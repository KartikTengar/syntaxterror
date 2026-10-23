"""The reconciler (Phase 03).

The reconciler is the component that turns "the database says a job exists"
into "the job actually progresses", and that stops a job from being stuck
forever. It runs inside the API process on a timer and performs four jobs:

1. **Republish** — a task that was written to the database but never handed
   to the dispatch queue (Redis was down, the API died between the commit and
   the publish) is published now. The task row is the transactional outbox.
2. **Reclaim** — a task whose worker stopped renewing its lease is taken
   over: cancelled if a cancellation was requested, re-queued if the attempt
   budget allows it, failed if it does not.
3. **Time out** — a task that blew its wall-clock deadline is failed.
4. **Finalise** — a cancellation whose worker never came back is completed.

The reconciler is idempotent: running it twice changes nothing the second
time. It takes row locks with ``FOR UPDATE SKIP LOCKED``, so several API
replicas can run it concurrently without fighting over the same task.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress

from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.session import async_session_maker
from droidtrace.queue.redis_queue import JobQueue
from droidtrace.services.analysis_service import (
    finalise_cancelled_tasks,
    promote_retry_scheduled_tasks,
    publish_pending_tasks,
    recover_stale_tasks,
    timeout_expired_tasks,
)

logger = get_logger(__name__)


class Reconciler:
    """Runs the periodic recovery pass."""

    def __init__(self, queue: JobQueue, interval_seconds: int | None = None) -> None:
        self._queue = queue
        settings = get_settings()
        self._interval = interval_seconds or settings.RECONCILER_INTERVAL_SECONDS
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self.runs = 0
        self.last_error: str | None = None

    async def run_once(self) -> dict[str, int]:
        """Perform one recovery pass. Safe to call concurrently."""
        summary = {
            "published": 0,
            "recovered": 0,
            "promoted": 0,
            "timed_out": 0,
            "cancelled": 0,
        }
        async with async_session_maker() as session:
            try:
                summary["recovered"] = len(await recover_stale_tasks(session))
                summary["promoted"] = len(await promote_retry_scheduled_tasks(session))
                summary["timed_out"] = len(await timeout_expired_tasks(session))
                summary["cancelled"] = len(await finalise_cancelled_tasks(session))
                summary["published"] = await publish_pending_tasks(session, self._queue)
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                self.last_error = str(exc)
                logger.error("reconciler_pass_failed", error=str(exc), exc_info=True)
                await session.rollback()
                return summary
        self.runs += 1
        return summary

    async def _loop(self) -> None:
        logger.info("reconciler_started", interval_seconds=self._interval)
        while not self._stop.is_set():
            try:
                summary = await self.run_once()
                if any(summary.values()):
                    logger.info("reconciler_pass", **summary)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                self.last_error = str(exc)
                logger.error("reconciler_iteration_failed", error=str(exc), exc_info=True)
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=self._interval)
        logger.info("reconciler_stopped", runs=self.runs)

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop(), name="droidtrace-reconciler")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._task = None


async def reconciler_session() -> AsyncSession:
    """A fresh database session for a reconciler pass."""
    return async_session_maker()
