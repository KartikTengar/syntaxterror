"""The request attribution carried into the audit trail (Phase 11).

An audit row that says *what* happened but not *from where* is half an
audit row. The two attributes the trail has for this — the address the
request came from and the client that sent it — are filled from the
current request, and the service layer that writes the rows does not have
to know anything about HTTP.

The attribution is a **context variable**: the request middleware sets it
and the audit-writing helpers read it. A request that is not a request (a
worker, a script, a migration) simply has none, and the column stays
empty rather than being filled with a guess.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass

#: The attribution of the request in flight.
_ATTRIBUTION: ContextVar[RequestAttribution | None] = ContextVar(
    "droidtrace_request_attribution", default=None
)


@dataclass(frozen=True)
class RequestAttribution:
    """Where a request came from."""

    ip_address: str | None
    user_agent: str | None


def set_attribution(attribution: RequestAttribution | None) -> None:
    """Set the attribution of the request in flight."""
    _ATTRIBUTION.set(attribution)


def current_attribution() -> RequestAttribution | None:
    """The attribution of the request in flight, when there is one."""
    return _ATTRIBUTION.get()


def attribution_columns() -> dict[str, str | None]:
    """The two audit columns, filled from the current request."""
    attribution = current_attribution()
    if attribution is None:
        return {"ip_address": None, "user_agent": None}
    return {
        "ip_address": attribution.ip_address,
        "user_agent": attribution.user_agent,
    }


__all__ = [
    "RequestAttribution",
    "attribution_columns",
    "current_attribution",
    "set_attribution",
]
