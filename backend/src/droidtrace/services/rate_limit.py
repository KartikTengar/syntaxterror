"""The application-level rate limits (Phase 11, Slice K).

Some operations are expensive: an upload reads and hashes a whole file, an
analysis submission creates a job and its tasks, and a graph build or a
comparison walks every finding of a case. A caller who repeats them
without pause consumes the deployment's resources, so the API limits how
often each principal may ask.

What this is and is not:

* It is a **process-local** limiter. The local deployment is one process,
  and it is enough there. A hosted deployment behind several workers
  needs a shared counter, and the *reverse proxy* is the right place for
  it: a proxy sees the connection, not the principal, and it can limit
  what the deployment may be asked to do before the application is even
  reached. The limits here are the second line, and the documentation says
  so.
* It is **not** a security control. A caller who can authenticate is not
  an attacker in the model this project uses; the limits exist to keep an
  accidental loop from consuming the machine.
* It is **off-by-default for the local workstation**? No: it is on, with
  limits that are generous enough that an analyst working normally never
  meets them, and a setting that turns it off for a benchmarking run.

A refused request gets the ordinary error envelope with a stable code and
a ``Retry-After`` header, so a client knows when it may try again.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from typing import Annotated

from fastapi import Depends, status

from droidtrace.api.errors import ApiFailure, ErrorCode
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.services.authorization import CurrentPrincipal

logger = get_logger(__name__)


@dataclass(frozen=True)
class RateLimit:
    """How many times something may happen in a window."""

    #: How many events are allowed in the window.
    limit: int
    #: The length of the window, in seconds.
    window_seconds: int

    def retry_after(self, events: int) -> int:
        """How long the caller should wait, given the events it has used."""
        return max(1, self.window_seconds // max(1, self.limit))


class SlidingWindowLimiter:
    """A process-local sliding-window counter.

    It is deliberately simple: a deque of timestamps per key, pruned on
    every check. The limits are small and the key space is small, so a
    plain dictionary is enough and no dependency is warranted.
    """

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(self, key: str, limit: RateLimit) -> tuple[bool, int]:
        """Whether the event is allowed, and how long to wait if it is not.

        The second element is the number of seconds until the oldest event
        leaves the window, which is when a slot frees up.
        """
        now = time.monotonic()
        cutoff = now - limit.window_seconds
        with self._lock:
            events = self._events.setdefault(key, deque())
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit.limit:
                wait = max(1, int(events[0] + limit.window_seconds - now) + 1)
                return False, wait
            events.append(now)
            return True, 0

    def reset(self) -> None:
        """Forget every key. Used by the tests."""
        with self._lock:
            self._events.clear()


#: The process-wide limiter.
LIMITER = SlidingWindowLimiter()


def _limit_for(scope: str) -> RateLimit | None:
    """The limit that applies to one scope, from the configuration."""
    settings = get_settings()
    if not settings.RATE_LIMITS_ENABLED:
        return None
    if scope == "upload":
        return RateLimit(settings.RATE_LIMIT_UPLOADS, 60)
    if scope == "analysis":
        return RateLimit(settings.RATE_LIMIT_ANALYSIS_SUBMISSIONS, 60)
    if scope == "expensive":
        return RateLimit(settings.RATE_LIMIT_EXPENSIVE_OPERATIONS, 60)
    return None


def enforce_rate_limit(scope: str) -> Callable[[CurrentPrincipal], None]:
    """A dependency that refuses the request when the limit is exceeded.

    The key is the *principal*, not the address: a shared workstation
    behind one address is one principal, and limiting the address would
    punish the other users of that machine.
    """

    def dependency(principal: CurrentPrincipal) -> None:
        limit = _limit_for(scope)
        if limit is None:
            return
        allowed, wait = LIMITER.check(f"{scope}:{principal.user_id}", limit)
        if not allowed:
            logger.warning(
                "rate_limit_exceeded",
                scope=scope,
                actor=principal.user_id,
                retry_after=wait,
            )
            raise ApiFailure(
                code=ErrorCode.RATE_LIMITED,
                message=(
                    f"Too many {scope} requests. The limit is {limit.limit} per "
                    f"{limit.window_seconds} seconds; try again in {wait} seconds."
                ),
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                retryable=True,
                headers={"Retry-After": str(wait)},
            )

    return dependency


#: The dependency for an upload.
UploadRateLimit = Annotated[None, Depends(enforce_rate_limit("upload"))]
#: The dependency for an analysis submission.
AnalysisRateLimit = Annotated[None, Depends(enforce_rate_limit("analysis"))]
#: The dependency for an expensive read or build.
ExpensiveRateLimit = Annotated[None, Depends(enforce_rate_limit("expensive"))]


__all__ = [
    "AnalysisRateLimit",
    "ExpensiveRateLimit",
    "LIMITER",
    "RateLimit",
    "SlidingWindowLimiter",
    "UploadRateLimit",
    "enforce_rate_limit",
]
