"""The dispatch queue (Phase 03).

Redis is the *dispatch* channel: it hands an engine-run id to whichever worker
is free. It deliberately holds **no authoritative state** — the durable state
of every job lives in PostgreSQL, which is what allows the queue to be
rebuilt, drained or lost without losing a job.

The key structures follow ADR-004:

``queue:jobs:{priority}``
    A list of engine-run ids. ``LPUSH``/``RPOP`` gives FIFO within a priority
    band, and separate bands give priority without starving low-priority work.

The queue is an interface, not a hard dependency: the API is written against
:class:`JobQueue`, so a test can substitute an in-memory implementation and a
deployment can substitute a different transport later.
"""

from __future__ import annotations

import asyncio
from typing import Any, Protocol, runtime_checkable

import redis.asyncio as redis
from redis.exceptions import RedisError

from droidtrace.core.logging import get_logger

logger = get_logger(__name__)

#: Priority bands, lowest number first. A worker polls the bands in order, so
#: a high-priority job is picked up before a low-priority one without
#: requiring a single global queue.
PRIORITY_BANDS: tuple[int, ...] = (1, 5, 10)


def queue_key(priority: int) -> str:
    """The Redis list key for a priority band."""
    return f"queue:jobs:{priority}"


@runtime_checkable
class JobQueue(Protocol):
    """The interface the analysis service uses to dispatch work."""

    async def publish(self, engine_run_id: str, priority: int) -> None:
        """Hand an engine run to the queue."""
        ...

    async def pop(self, priority: int) -> str | None:
        """Take the next engine run id from a priority band, if any."""
        ...

    async def depth(self, priority: int) -> int:
        """How many engine runs are waiting in a priority band."""
        ...

    async def ping(self) -> bool:
        """Whether the queue is reachable."""
        ...


class InMemoryJobQueue:
    """An in-process queue used by tests and by single-process deployments.

    It implements the same contract as :class:`RedisJobQueue` without needing
    a Redis server, which keeps the unit tests hermetic.
    """

    def __init__(self) -> None:
        self._bands: dict[int, list[str]] = {}
        self.published: list[tuple[str, int]] = []
        self.available = True
        self.fail_next_publish = False

    async def publish(self, engine_run_id: str, priority: int) -> None:
        if self.fail_next_publish:
            self.fail_next_publish = False
            raise RuntimeError("queue publish failed (injected)")
        if not self.available:
            raise RuntimeError("queue unavailable (injected)")
        self._bands.setdefault(priority, []).append(engine_run_id)
        self.published.append((engine_run_id, priority))

    async def pop(self, priority: int) -> str | None:
        band = self._bands.get(priority)
        if not band:
            return None
        return band.pop(0)

    async def depth(self, priority: int) -> int:
        return len(self._bands.get(priority, []))

    async def ping(self) -> bool:
        return self.available

    def total_depth(self) -> int:
        return sum(len(band) for band in self._bands.values())


async def _redis_lpush(client: Any, name: str, value: str) -> int:
    """LPUSH, typed.

    redis-py's stubs model the async return as ``int | Awaitable[int]``; the
    wrapper keeps the call sites typed (the same pattern the worker uses).
    """
    length: int = await client.lpush(name, value)
    return length


async def _redis_rpop(client: Any, name: str) -> str | None:
    """RPOP, typed."""
    value: str | None = await client.rpop(name)
    return value


async def _redis_llen(client: Any, name: str) -> int:
    """LLEN, typed."""
    length: int = await client.llen(name)
    return int(length)


class RedisJobQueue:
    """Redis-backed dispatch queue (ADR-004 structures)."""

    def __init__(self, redis_client: Any) -> None:
        self._redis = redis_client

    @classmethod
    def from_url(cls, url: str) -> RedisJobQueue:
        client = redis.from_url(url, decode_responses=True)
        return cls(client)

    async def publish(self, engine_run_id: str, priority: int) -> None:
        await _redis_lpush(self._redis, queue_key(priority), engine_run_id)

    async def pop(self, priority: int) -> str | None:
        return await _redis_rpop(self._redis, queue_key(priority))

    async def depth(self, priority: int) -> int:
        return await _redis_llen(self._redis, queue_key(priority))

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except RedisError:
            return False

    async def close(self) -> None:
        await self._redis.aclose()


class FailingJobQueue:
    """A queue that always fails, used to exercise the degraded paths."""

    def __init__(self, error: Exception | None = None) -> None:
        self._error = error or RuntimeError("queue unavailable")

    async def publish(self, engine_run_id: str, priority: int) -> None:
        raise self._error

    async def pop(self, priority: int) -> str | None:
        raise self._error

    async def depth(self, priority: int) -> int:
        raise self._error

    async def ping(self) -> bool:
        return False


def build_queue(url: str) -> RedisJobQueue:
    """Build the production queue."""
    return RedisJobQueue.from_url(url)


__all__ = [
    "PRIORITY_BANDS",
    "FailingJobQueue",
    "InMemoryJobQueue",
    "JobQueue",
    "RedisJobQueue",
    "asyncio",
    "build_queue",
    "logger",
    "queue_key",
]
