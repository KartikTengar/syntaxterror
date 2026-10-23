import pytest
from droidtrace.api.v1 import health as health_module
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient


@pytest.mark.asyncio
async def test_root_endpoint():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "DroidTrace API"
        assert data["status"] == "running"


@pytest.mark.asyncio
async def test_liveness():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/live")
        assert response.status_code == 200
        assert response.json() == {"status": "alive"}


@pytest.mark.asyncio
async def test_readiness_with_db():
    """Readiness reports ready when the database answers."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")
        assert response.status_code == 200
        assert response.json() == {"status": "ready"}


@pytest.mark.asyncio
async def test_readiness_unavailable_db():
    """Readiness reports 503 when a database query fails."""
    from droidtrace.db.session import get_db

    class _FailingSession:
        async def execute(self, *args, **kwargs):
            raise RuntimeError("database unavailable")

    async def _failing_db():
        yield _FailingSession()

    app.dependency_overrides[get_db] = _failing_db
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/health/ready")
            assert response.status_code == 503
    finally:
        app.dependency_overrides.pop(get_db, None)


@pytest.mark.asyncio
async def test_readiness_db_probe_is_time_bounded(monkeypatch):
    """A hanging DB connect yields 503 quickly instead of stalling the probe.

    A stopped database can make Docker DNS/driver retries block for tens of
    seconds. Readiness must stay bounded; without this, Kubernetes/Compose
    health checks and Prometheus scrapes see a hung endpoint rather than an
    honest unready state.
    """
    import asyncio
    import time

    from droidtrace.db.session import get_db

    class _HangingSession:
        async def execute(self, *args, **kwargs):
            await asyncio.sleep(30)

    async def _hanging_db():
        yield _HangingSession()

    monkeypatch.setattr(health_module, "_DATABASE_CHECK_TIMEOUT_SECONDS", 0.1)
    app.dependency_overrides[get_db] = _hanging_db
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            started = time.monotonic()
            async with asyncio.timeout(2):
                response = await client.get("/health/ready")
            elapsed = time.monotonic() - started
        assert response.status_code == 503
        assert response.json()["detail"] == "Not ready: database unavailable"
        assert elapsed < 1.5
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_health_module_exposes_probes():
    assert hasattr(health_module, "readiness")
    assert hasattr(health_module, "liveness")


@pytest.mark.asyncio
async def test_health_reports_artifact_store_state():
    """The diagnostic payload names the configured storage dependency."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["services"]["database"] == "healthy"
    assert body["services"]["artifact_store"] == "healthy"
    assert "database unavailable" not in response.text
    assert "LOCAL_ARTIFACT_PATH" not in response.text


@pytest.mark.asyncio
async def test_readiness_reports_unavailable_artifact_store(monkeypatch):
    """Readiness fails closed when the store cannot accept evidence reads."""
    transport = ASGITransport(app=app)
    monkeypatch.setattr(health_module, "_artifact_store_ok", lambda: False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")
    assert response.status_code == 503
    assert "artifact store" in response.json()["detail"]
