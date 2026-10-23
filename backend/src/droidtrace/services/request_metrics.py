"""Per-process HTTP request instrumentation for the operations metrics surface.

The families rendered here are **real measurements** of what the API served,
with deliberately bounded labels:

* ``route`` is the FastAPI *route template* (for example
  ``/api/v1/cases/{case_id}``) — never the concrete path, never a case id, a
  filename or a sample string. Unmatched requests (404 from no route at all)
  are a single bounded ``unmatched`` label.
* ``method`` is the HTTP method.
* ``status_class`` is the 100-class of the response (``2xx`` … ``5xx``).

The scraper's own endpoint (``/internal/metrics``) is excluded, so a scrape
does not generate rows about the scrape itself.

The API runs as a single process per deployment (see the Compose/Dockerfile
uvicorn command), so in-process counters are exact for that deployment. A
deployment that scales the API horizontally must switch to Prometheus
multi-process aggregation before treating these counters as totals.
"""

from __future__ import annotations

import time

#: Bucket edges for the request duration histogram, in seconds.
_DURATION_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

#: Route templates that must never be recorded: the scraper would write rows
#: about the scrape itself (a feedback loop with no operator value).
_EXCLUDED_ROUTES: frozenset[str] = frozenset({"/internal/metrics"})

#: The label used for requests that matched no route at all.
_UNMATCHED_ROUTE = "unmatched"

#: A route template longer than this cannot come from this application's
#: route table; slicing keeps a label bounded regardless of the source.
_MAX_ROUTE_LABEL = 255


class _Series:
    """Counters and duration buckets for one (route, method) series."""

    __slots__ = ("total", "buckets", "duration_sum", "per_status_class")

    def __init__(self) -> None:
        self.total: int = 0
        self.buckets: dict[float, int] = {bucket: 0 for bucket in _DURATION_BUCKETS}
        self.duration_sum: float = 0.0
        self.per_status_class: dict[str, int] = {}


_measured: bool = False
_series: dict[tuple[str, str], _Series] = {}
_clock = time.perf_counter


def start_request() -> float:
    """Start timing a request; returns the clock value to pass to :func:`record`."""
    return _clock()


def route_template(route: object | None) -> str:
    """The bounded label for a resolved (or unresolved) route."""
    if route is None:
        return _UNMATCHED_ROUTE
    path = str(route) if isinstance(route, str) else str(getattr(route, "path", ""))
    return path[:_MAX_ROUTE_LABEL]


def record(
    route: object | None,
    method: str,
    status_code: int | None,
    started: float,
) -> None:
    """Record one served request. No-op while instrumentation is off.

    A request whose handler raised so hard that no response was produced is
    counted under ``5xx``: from an operator's point of view the API answered
    with a server problem.
    """
    if not _measured:
        return
    label = route_template(route)
    if label in _EXCLUDED_ROUTES:
        return
    status_class = f"{(status_code or 500) // 100}xx"
    duration = _clock() - started
    series = _series.setdefault((label, method.upper()[:16]), _Series())
    series.total += 1
    series.duration_sum += duration
    series.per_status_class[status_class] = series.per_status_class.get(status_class, 0) + 1
    for bucket in _DURATION_BUCKETS:
        if duration <= bucket:
            series.buckets[bucket] += 1


def set_enabled(enabled: bool) -> None:
    """Turn instrumentation on or off (the metrics are off when metrics are off).

    Counters are reset only on a state *transition*: an on→on call keeps the
    running counters, because re-clearing on every request would make the
    counters measure one request instead of the deployment.
    """
    global _measured
    if enabled == _measured:
        return
    _measured = enabled
    if enabled:
        _series.clear()


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def render_request_metrics() -> list[str]:
    """Render the request families in Prometheus text format (version 0.0.4)."""
    lines: list[str] = []
    if not _measured:
        return lines

    lines.append("# HELP droidtrace_api_requests_total HTTP requests served.")
    lines.append("# TYPE droidtrace_api_requests_total counter")
    for (route, method), series in sorted(_series.items()):
        rendered = ",".join(
            f'{label}="{_escape_label(value)}"'
            for label, value in (
                ("route", route),
                ("method", method),
            )
        )
        for status_class in sorted(series.per_status_class):
            lines.append(
                f'droidtrace_api_requests_total{{{rendered},status_class="{status_class}"}}'
                f" {series.per_status_class[status_class]}"
            )

    lines.append(
        "# HELP droidtrace_api_request_duration_seconds "
        "How long serving a request took, in seconds."
    )
    lines.append("# TYPE droidtrace_api_request_duration_seconds histogram")
    for (route, method), series in sorted(_series.items()):
        labels = ",".join(
            f'{label}="{_escape_label(value)}"'
            for label, value in (
                ("route", route),
                ("method", method),
            )
        )
        cumulative = 0
        for bucket in _DURATION_BUCKETS:
            cumulative = series.buckets[bucket]
            lines.append(
                f'droidtrace_api_request_duration_seconds_bucket{{{labels},le="{bucket}"}}'
                f" {cumulative}"
            )
        lines.append(
            f'droidtrace_api_request_duration_seconds_bucket{{{labels},le="+Inf"}}'
            f" {series.total}"
        )
        lines.append(
            f"droidtrace_api_request_duration_seconds_sum{{{labels}}} "
            f"{round(series.duration_sum, 6)}"
        )
        lines.append(f"droidtrace_api_request_duration_seconds_count{{{labels}}} {series.total}")
    return lines


__all__ = ["record", "render_request_metrics", "route_template", "set_enabled", "start_request"]
