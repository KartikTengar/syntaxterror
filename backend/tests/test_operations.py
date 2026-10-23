"""Tests for the Phase 16 metrics and operator diagnostics surfaces."""

from __future__ import annotations

import pytest
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient


async def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.mark.asyncio
async def test_local_metrics_are_bounded_and_do_not_leak_paths(monkeypatch):
    """Local metrics are reachable and contain no filesystem or case labels."""
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("METRICS_ENABLED", "true")
    monkeypatch.setenv("METRICS_TOKEN", "")
    async with await _client() as client:
        response = await client.get("/internal/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "droidtrace_build_info" in response.text
    assert "droidtrace_dependency_up" in response.text
    assert "droidtrace_queue_depth" in response.text
    assert "droidtrace_alert" in response.text
    assert "LOCAL_ARTIFACT_PATH" not in response.text
    assert "droidtrace-test-artifacts" not in response.text
    # Route labels are templates by design (e.g. ``{case_id}``), so the
    # substring "case_id" is expected and is not a leak. The guarantee that
    # concrete ids never reach a label is covered by
    # test_http_metrics_measure_real_requests_with_bounded_labels; here we
    # assert that no real filesystem path or exception text leaks.
    assert "/run/" not in response.text
    assert "/tmp/" not in response.text
    assert "Traceback" not in response.text


@pytest.mark.asyncio
async def test_hosted_metrics_require_the_configured_token(monkeypatch):
    """A hosted metrics scrape without the bearer token is refused."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("METRICS_ENABLED", "true")
    monkeypatch.setenv("METRICS_TOKEN", "metrics-secret-for-test")
    async with await _client() as client:
        missing = await client.get("/internal/metrics")
        assert missing.status_code == 401
        assert missing.headers["www-authenticate"] == "Bearer"

        wrong = await client.get("/internal/metrics", headers={"X-Metrics-Token": "wrong"})
        assert wrong.status_code == 401

        accepted = await client.get(
            "/internal/metrics", headers={"X-Metrics-Token": "metrics-secret-for-test"}
        )
        assert accepted.status_code == 200
        assert "metrics-secret-for-test" not in accepted.text


@pytest.mark.asyncio
async def test_operator_status_is_admin_only(monkeypatch):
    """The diagnostics surface is not available to an ordinary analyst."""
    monkeypatch.setenv("API_KEYS", "owner:owner-key,admin:admin-key")
    monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,admin=admin")
    async with await _client() as client:
        refused = await client.get("/api/v1/operations/status", headers={"X-API-Key": "owner-key"})
        assert refused.status_code == 403

        response = await client.get("/api/v1/operations/status", headers={"X-API-Key": "admin-key"})
        assert response.status_code == 200
        body = response.json()
        assert body["dependencies"]["database"] == "healthy"
        assert body["storage"]["backend"] == "local"
        assert "LOCAL_ARTIFACT_PATH" not in response.text
        assert "admin-key" not in response.text


@pytest.mark.asyncio
async def test_storage_reconciliation_is_admin_only(monkeypatch):
    monkeypatch.setenv("API_KEYS", "owner:owner-key,admin:admin-key")
    monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,admin=admin")
    async with await _client() as client:
        refused = await client.get(
            "/api/v1/operations/storage/reconcile", headers={"X-API-Key": "owner-key"}
        )
        assert refused.status_code == 403

        response = await client.get(
            "/api/v1/operations/storage/reconcile", headers={"X-API-Key": "admin-key"}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["supported"] is True
        assert body["backend"] == "local"
        assert body["healthy"] is True
        assert "LOCAL_ARTIFACT_PATH" not in response.text
        assert "droidtrace-test-artifacts" not in response.text


@pytest.mark.asyncio
async def test_operations_database_probe_is_time_bounded(monkeypatch):
    """The metrics/status DB probe cannot hang on driver retries."""
    import asyncio
    import time

    from droidtrace.api.v1 import operations

    class _HangingSession:
        async def execute(self, *args, **kwargs):
            await asyncio.sleep(30)

    monkeypatch.setattr(operations, "_DATABASE_CHECK_TIMEOUT_SECONDS", 0.1)
    started = time.monotonic()
    async with asyncio.timeout(2):
        result = await operations._database_up(_HangingSession())
    elapsed = time.monotonic() - started
    assert result is False
    assert elapsed < 1.5


def test_disk_low_alert_uses_absolute_and_percentage_thresholds():
    """Low disk is visible from real capacity numbers under either threshold.

    This covers the alert decision, not an injected host disk-full event. The
    Phase 16 report records that boundary explicitly.
    """
    from types import SimpleNamespace

    from droidtrace.api.v1.operations import _alerts

    queue = {
        "depth": 0,
        "workers": [],
        "database_up": True,
        "artifact_store_up": True,
        "oldest_waiting_seconds": None,
    }

    def settings(*, minimum_bytes: int, minimum_percent: float) -> SimpleNamespace:
        return SimpleNamespace(
            DISK_FREE_MIN_BYTES=minimum_bytes,
            DISK_FREE_MIN_PERCENT=minimum_percent,
            ALERT_QUEUE_DEPTH=100,
            ALERT_OLDEST_JOB_SECONDS=3600,
            ALERT_WORKER_STALE_COUNT=1,
        )

    # Absolute threshold: 1 GiB free is below 10 GiB.
    absolute = settings(minimum_bytes=10 * 1024**3, minimum_percent=0.0)
    assert _alerts(absolute, queue, {"free_bytes": 1024**3, "total_bytes": 100 * 1024**3})[
        "disk_low"
    ]
    assert not _alerts(absolute, queue, {"free_bytes": 20 * 1024**3, "total_bytes": 100 * 1024**3})[
        "disk_low"
    ]

    # Percentage threshold: 1% free is below 10%.
    percent = settings(minimum_bytes=0, minimum_percent=10.0)
    assert _alerts(percent, queue, {"free_bytes": 1, "total_bytes": 100})["disk_low"]
    assert not _alerts(percent, queue, {"free_bytes": 50, "total_bytes": 100})["disk_low"]

    # With no capacity reading the alert is not invented.
    assert not _alerts(percent, queue, None)["disk_low"]


@pytest.mark.asyncio
async def test_metrics_can_be_disabled(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("METRICS_ENABLED", "false")
    async with await _client() as client:
        response = await client.get("/internal/metrics")
    assert response.status_code == 404


async def _scrape_metrics(client: AsyncClient) -> str:
    response = await client.get("/internal/metrics")
    assert response.status_code == 200
    return response.text


@pytest.mark.asyncio
async def test_http_metrics_measure_real_requests_with_bounded_labels(monkeypatch):
    """The API reports what it served: route templates and status classes.

    The recorded label is the route *template* — a request made against a
    concrete case id must not put that id into the metrics, and the
    scraper's own requests must never be recorded.
    """
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("METRICS_ENABLED", "true")
    monkeypatch.setenv("METRICS_TOKEN", "")
    async with await _client() as client:
        first = await client.get("/api/v1/health")
        assert first.status_code in (200, 503)
        # A real route template with a path parameter. In the local profile
        # the request is not authenticated, so the lookup answers 401 or,
        # when anonymous reads are allowed, an honest 404; in either case
        # the concrete id must not land in the metric labels.
        missing = await client.get("/api/v1/cases/2ea7a5d1-1111-4c00-9d22-999999999999")
        assert missing.status_code in (401, 404)
        # A request against no route at all lands on the bounded
        # ``unmatched`` label rather than echoing the concrete path.
        unmatched = await client.get("/api/v1/cases/2ea7a5d1-unknown-fragment/public-id-77")
        assert unmatched.status_code == 404

        scraped = await _scrape_metrics(client)

    assert "droidtrace_api_requests_total" in scraped
    assert "# TYPE droidtrace_api_requests_total counter" in scraped
    assert 'method="GET"' in scraped
    assert "droidtrace_api_request_duration_seconds_count" in scraped
    assert 'le="+Inf"' in scraped
    # The concrete, non-existent UUID fragment was never echoed back into
    # the label set; the route templates are the app's own.
    assert "2ea7a5d1" not in scraped
    assert "public-id-77" not in scraped
    # The unmatched request is recorded under its bounded label.
    assert 'route="unmatched"' in scraped
    # The scrape surface records nothing about itself.
    assert 'route="/internal/metrics"' not in scraped
    counters = [
        line for line in scraped.splitlines() if line.startswith("droidtrace_api_requests_total{")
    ]
    assert counters

    # Counters grow monotonically across requests.
    async with await _client() as client:
        await client.get("/api/v1/health")
        await client.get("/api/v1/health")
        second = await _scrape_metrics(client)
    health_rows_first = [
        row for row in counters if 'route="/api/v1/health"' in row and 'status_class="2xx"'
    ]
    health_rows_second = [row for row in second.splitlines() if 'route="/api/v1/health"' in row]
    first_total = health_rows_first[0].rsplit(" ", 1)[1]
    second_rows = [row for row in health_rows_second if 'status_class="2xx"' in row]
    second_total = second_rows[0].rsplit(" ", 1)[1]
    assert int(second_total) >= int(first_total)


@pytest.mark.asyncio
async def test_requests_are_not_measured_when_metrics_are_disabled(monkeypatch):
    """With metrics off there is no recording of anything."""
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("METRICS_ENABLED", "false")
    async with await _client() as client:
        await client.get("/api/v1/health")
    # Nobody should have been recorded in the disabled state.
    from droidtrace.services import request_metrics

    assert request_metrics.render_request_metrics() == []
