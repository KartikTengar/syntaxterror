"""Tests for the Phase 12 session endpoint.

The endpoint exists so that a client can report the caller's identity
without inventing one. These tests pin down what it may and may not
disclose:

* it reports the caller's own identity, never anybody else's;
* it reports the roles the deployment granted, and invents none;
* it does not grant anything, and a client that ignores it loses nothing;
* it works for the implicit local principal, and says so honestly.
"""

import pytest
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient

ANALYST_KEY = "session-analyst-key"
VIEWER_KEY = "session-viewer-key"
ADMIN_KEY = "session-admin-key"
NAMELESS_KEY = "session-nameless-key"


@pytest.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        f"analyst:{ANALYST_KEY},viewer:{VIEWER_KEY},admin:{ADMIN_KEY},{NAMELESS_KEY}",
    )
    monkeypatch.setenv(
        "API_KEY_ROLES",
        "analyst=analyst,viewer=viewer,admin=admin",
    )


async def test_publishes_the_upload_limit_of_the_deployment(
    client: AsyncClient, configured_keys: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The interface shows the deployment's real limit, not a guess."""
    monkeypatch.setenv("MAX_UPLOAD_SIZE", "1234567")
    response = await client.get("/api/v1/session", headers={"X-API-Key": ANALYST_KEY})
    assert response.status_code == 200
    assert response.json()["max_upload_bytes"] == 1234567


async def test_reports_the_callers_own_identity(client: AsyncClient, configured_keys: None) -> None:
    response = await client.get("/api/v1/session", headers={"X-API-Key": ANALYST_KEY})
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == "analyst"
    assert body["roles"] == ["analyst"]
    assert body["auth_method"] == "api-key"
    assert body["authenticated"] is True


async def test_reports_only_the_roles_the_deployment_granted(
    client: AsyncClient, configured_keys: None
) -> None:
    response = await client.get("/api/v1/session", headers={"X-API-Key": VIEWER_KEY})
    assert response.status_code == 200
    body = response.json()
    assert body["roles"] == ["viewer"]
    # A viewer may read. It may not create, change or remove anything, and
    # the endpoint says so rather than leaving the client to guess.
    assert "read" in body["permitted_actions"]
    assert "write" not in body["permitted_actions"]
    assert "delete" not in body["permitted_actions"]


async def test_a_key_that_is_not_named_gets_the_default_role(
    client: AsyncClient, configured_keys: None
) -> None:
    """The default is analyst — never administrator (the F33 rule)."""
    response = await client.get("/api/v1/session", headers={"X-API-Key": NAMELESS_KEY})
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == "api-key"
    assert body["roles"] == ["analyst"]
    assert "delete" not in body["permitted_actions"]


async def test_an_administrator_is_reported_as_an_administrator(
    client: AsyncClient, configured_keys: None
) -> None:
    response = await client.get("/api/v1/session", headers={"X-API-Key": ADMIN_KEY})
    body = response.json()
    assert body["roles"] == ["admin"]
    assert "delete" in body["permitted_actions"]


async def test_the_local_principal_is_reported_honestly(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local deployment has an implicit principal and says so."""
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("API_KEYS", "")
    response = await client.get("/api/v1/session")
    assert response.status_code == 200
    body = response.json()
    assert body["auth_method"] == "local-implicit"
    assert body["authenticated"] is False
    assert body["deployment"] == "local"
    # The implicit principal is an analyst. It is not an administrator, and
    # the endpoint does not pretend otherwise.
    assert body["roles"] == ["analyst"]


async def test_a_hosted_deployment_refuses_an_anonymous_caller(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("API_KEYS", f"analyst:{ANALYST_KEY}")
    monkeypatch.setenv("API_KEY_ROLES", "analyst=analyst")
    response = await client.get("/api/v1/session")
    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"


async def test_a_refused_credential_is_not_reported_as_a_session(
    client: AsyncClient, configured_keys: None
) -> None:
    response = await client.get("/api/v1/session", headers={"X-API-Key": "not-a-real-key"})
    assert response.status_code == 401
    assert response.json()["code"] == "invalid_credential"


async def test_the_endpoint_discloses_nothing_about_other_principals(
    client: AsyncClient, configured_keys: None
) -> None:
    """The body names the caller and the caller's roles only."""
    response = await client.get("/api/v1/session", headers={"X-API-Key": ANALYST_KEY})
    body = response.json()
    assert set(body) == {
        "user_id",
        "roles",
        "auth_method",
        "authenticated",
        "permitted_actions",
        "deployment",
        "max_upload_bytes",
        "analysis_engines",
        "analysis_engine_catalogue",
    }
    serialised = response.text
    assert ADMIN_KEY not in serialised
    assert VIEWER_KEY not in serialised
    assert "admin" not in body["roles"]


async def test_publishes_the_engine_catalogue_of_the_deployment(
    client: AsyncClient, configured_keys: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The interface offers the engines the deployment can really run.

    The allow-list is wider than the catalogue: an engine that is
    declared but not implemented answers with ``unsupported_capability``,
    and the interface has to be able to say so.
    """
    monkeypatch.setenv("ANALYSIS_ENGINES", "androguard,quark,certificates")
    monkeypatch.setenv("ANALYSIS_ENGINE_CATALOGUE", "androguard=3.3.5,quark=26.10.1")
    response = await client.get("/api/v1/session", headers={"X-API-Key": ANALYST_KEY})
    body = response.json()
    assert body["analysis_engines"] == ["androguard", "quark", "certificates"]
    assert body["analysis_engine_catalogue"] == {
        "androguard": "3.3.5",
        "quark": "26.10.1",
    }
    # A catalogue entry may narrow the allow-list, never widen it.
    monkeypatch.setenv("ANALYSIS_ENGINE_CATALOGUE", "androguard=3.3.5,unknown=1.0")
    response = await client.get("/api/v1/session", headers={"X-API-Key": ANALYST_KEY})
    assert response.json()["analysis_engine_catalogue"] == {"androguard": "3.3.5"}
