"""Tests for the deployment-safe configuration and the rate limits.

Two things are here:

* **The startup refusals.** A deployment that would serve case data
  without authentication, or with a wildcard origin and credentials, must
  refuse to start rather than serve traffic and hope. A local workstation
  must keep working exactly as before.
* **The rate limits.** An expensive operation may be repeated, but not
  without pause; a refused request gets a stable code and a ``Retry-After``
  so the client knows when it may try again.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import AsyncIterator

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.session import close_db
from droidtrace.main import app
from droidtrace.services.rate_limit import LIMITER, SlidingWindowLimiter
from httpx import ASGITransport, AsyncClient

OWNER_KEY = "owner-test-key"
OWNER = {"X-API-Key": OWNER_KEY}


@pytest.fixture(autouse=True)
async def cleanup() -> AsyncIterator[None]:
    reset_artifact_store()
    LIMITER.reset()
    yield
    await close_db()
    reset_artifact_store()
    LIMITER.reset()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _apk() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
    return buffer.getvalue()


# ── The startup refusals ───────────────────────────────────────────────────


class TestDeploymentSafety:
    def test_a_local_development_deployment_starts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The local workstation must keep working exactly as before."""
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "development")
        monkeypatch.setenv("API_KEYS", "")
        assert_deployment_safe()

    def test_a_hosted_deployment_without_credentials_refuses_to_start(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEYS", "")
        with pytest.raises(RuntimeError, match="refusing to start"):
            assert_deployment_safe()

    def test_a_hosted_deployment_with_credentials_starts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEYS", "admin:secret")
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("SECRET_KEY", "a" * 64)
        monkeypatch.setenv("POSTGRES_PASSWORD", "postgres-test-password")
        monkeypatch.setenv("REDIS_PASSWORD", "redis-test-password")
        monkeypatch.setenv("WORKER_API_TOKEN", "worker-test-token")
        monkeypatch.setenv("METRICS_TOKEN", "metrics-test-token")
        monkeypatch.setenv("CORS_ORIGINS", '["https://droidtrace.example"]')
        assert_deployment_safe()

    def test_a_wildcard_origin_on_a_hosted_deployment_refuses_to_start(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEYS", "admin:secret")
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("CORS_ORIGINS", '["*"]')
        with pytest.raises(RuntimeError, match="CORS_ORIGINS"):
            assert_deployment_safe()

    def test_a_hosted_deployment_with_destructive_operations_and_no_keys_refuses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from droidtrace.services.authorization import assert_deployment_safe

        monkeypatch.setenv("ENVIRONMENT", "staging")
        monkeypatch.setenv("API_KEYS", "")
        monkeypatch.setenv("DESTRUCTIVE_OPERATIONS_ENABLED", "true")
        with pytest.raises(RuntimeError):
            assert_deployment_safe()


# ── The rate limits ────────────────────────────────────────────────────────


class TestSlidingWindowLimiter:
    def test_the_limit_is_enforced(self) -> None:
        limiter = SlidingWindowLimiter()
        from droidtrace.services.rate_limit import RateLimit

        limit = RateLimit(limit=3, window_seconds=60)
        assert limiter.check("k", limit)[0] is True
        assert limiter.check("k", limit)[0] is True
        assert limiter.check("k", limit)[0] is True
        allowed, wait = limiter.check("k", limit)
        assert allowed is False
        assert wait >= 1

    def test_the_keys_are_independent(self) -> None:
        limiter = SlidingWindowLimiter()
        from droidtrace.services.rate_limit import RateLimit

        limit = RateLimit(limit=1, window_seconds=60)
        assert limiter.check("a", limit)[0] is True
        assert limiter.check("b", limit)[0] is True
        assert limiter.check("a", limit)[0] is False

    def test_the_window_slides(self) -> None:
        """An event leaves the window, and the slot frees up."""
        import time

        limiter = SlidingWindowLimiter()
        from droidtrace.services.rate_limit import RateLimit

        limit = RateLimit(limit=1, window_seconds=1)
        assert limiter.check("k", limit)[0] is True
        assert limiter.check("k", limit)[0] is False
        time.sleep(1.1)
        assert limiter.check("k", limit)[0] is True


class TestRateLimitedRoutes:
    async def test_the_upload_limit_refuses_with_a_stable_code(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY}")
        monkeypatch.setenv("RATE_LIMIT_UPLOADS", "2")
        case = await client.post("/api/v1/cases", json={"name": "a case"}, headers=OWNER)
        case_id = case.json()["id"]

        for _ in range(2):
            response = await client.post(
                f"/api/v1/artifacts/upload?case_id={case_id}",
                files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
                headers=OWNER,
            )
            assert response.status_code == 201

        refused = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
            headers=OWNER,
        )
        assert refused.status_code == 429
        body = refused.json()
        assert body["retryable"] is True
        assert "Retry-After" in refused.headers
        assert "Too many" in body["message"]

    async def test_the_limit_can_be_turned_off(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY}")
        monkeypatch.setenv("RATE_LIMITS_ENABLED", "false")
        case = await client.post("/api/v1/cases", json={"name": "a case"}, headers=OWNER)
        case_id = case.json()["id"]
        for _ in range(4):
            response = await client.post(
                f"/api/v1/artifacts/upload?case_id={case_id}",
                files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
                headers=OWNER,
            )
            assert response.status_code == 201

    async def test_the_limit_is_per_principal(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One principal's burst does not consume another's allowance."""
        monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY},other:other-test-key")
        # The second key is an analyst, not an admin: an admin may reach
        # every case, and the point here is the allowance, not the role.
        monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,other=analyst")
        monkeypatch.setenv("RATE_LIMIT_UPLOADS", "1")
        case = await client.post("/api/v1/cases", json={"name": "a case"}, headers=OWNER)
        case_id = case.json()["id"]

        first = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
            headers=OWNER,
        )
        assert first.status_code == 201
        second = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
            headers=OWNER,
        )
        assert second.status_code == 429
        # The other principal has its own allowance: it is refused on the
        # ownership, not on the limit, which is what proves that the
        # owner's burst did not consume it.
        other = await client.post(
            f"/api/v1/artifacts/upload?case_id={case_id}",
            files={"file": ("a.apk", io.BytesIO(_apk()), "application/zip")},
            headers={"X-API-Key": "other-test-key"},
        )
        assert other.status_code == 404
