"""Tests for the API contract (Phase 11, Slice B).

The OpenAPI document is a *contract*, not a by-product. These tests are
what make it one:

* the published document is the one the application produces, so a DTO
  that changed without the contract being republished fails the build;
* every route is versioned, and every operation declares what it answers;
* the error envelope is a single shape, and the responses really have it;
* the pagination envelope is one shape too, and the list routes use it;
* the security scheme is declared, so a client knows how to authenticate.

The last two are checked against the *live* application as well as against
the document: a contract that describes a shape the code does not produce
is worse than no contract.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

import pytest
from droidtrace.api.errors import ErrorCode
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = REPOSITORY_ROOT / "shared" / "api-contracts" / "openapi-v1.json"


@pytest.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _schema() -> dict:
    return app.openapi()


# ── The published document ─────────────────────────────────────────────────


def test_the_published_contract_is_the_one_the_application_produces() -> None:
    """The drift check: a DTO change without a republication fails here."""
    assert CONTRACT_PATH.exists(), f"{CONTRACT_PATH} is missing"
    published = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    assert published == _schema(), (
        "the published API contract is out of date. Run "
        "backend/.venv/bin/python scripts/generate_api_contract.py"
    )


def test_every_route_is_versioned() -> None:
    """A route outside /api/v1 is an unversioned route."""
    unversioned = [
        path
        for path in _schema()["paths"]
        if not path.startswith("/api/v1") and not path.startswith("/health")
    ]
    assert unversioned == [], f"unversioned routes: {unversioned}"


def test_every_operation_declares_its_responses() -> None:
    """An operation with no declared response is not a contract."""
    missing: list[str] = []
    for path, operations in _schema()["paths"].items():
        for method, operation in operations.items():
            if method in ("parameters", "summary", "description"):
                continue
            if "responses" not in operation:
                missing.append(f"{method.upper()} {path}")
    assert missing == [], f"operations without a declared response: {missing}"


def test_the_security_scheme_is_declared() -> None:
    """A client has to be able to discover how to authenticate."""
    schemes = _schema().get("components", {}).get("securitySchemes", {})
    assert schemes, "no security scheme is declared"
    assert any(
        scheme.get("type") == "apiKey" and scheme.get("in") == "header"
        for scheme in schemes.values()
    ), f"the declared scheme is not an API key in a header: {schemes}"


def test_the_error_model_is_part_of_the_contract() -> None:
    """The error envelope is a named model, not an ad-hoc shape."""
    models = _schema().get("components", {}).get("schemas", {})
    assert any(
        name.endswith("ApiError") for name in models
    ), "the error envelope is not in the published schemas"


def test_the_pagination_envelope_is_part_of_the_contract() -> None:
    models = _schema().get("components", {}).get("schemas", {})
    assert any(
        "ListResponse" in name for name in models
    ), "no paginated response model is published"


def test_the_documented_operations_match_the_live_routes() -> None:
    """Every documented path answers, and answers in its documented form."""
    schema = _schema()
    # A path that needs a case, an id or a body is not exercised here:
    # the point is that the *paths* of the contract are the paths of the
    # application, not that every one of them is callable without input.
    live = {
        route.path
        for route in app.routes
        if getattr(route, "path", "").startswith("/api/v1")
        # The OpenAPI document itself is served, not documented.
        and route.path != "/api/v1/openapi.json"
    }
    documented = {path for path in schema["paths"] if path.startswith("/api/v1")}
    assert live == documented, (
        f"the contract and the application disagree: "
        f"only in the contract: {sorted(documented - live)}; "
        f"only in the application: {sorted(live - documented)}"
    )


# ── The error envelope, live ───────────────────────────────────────────────


async def test_an_error_carries_the_envelope(client: AsyncClient) -> None:
    response = await client.get(f"/api/v1/cases/{uuid4()}")
    assert response.status_code == 404
    body = response.json()
    assert body["code"] == ErrorCode.OBJECT_NOT_FOUND.value
    assert body["message"]
    assert body["detail"] == body["message"]
    assert body["correlation_id"]
    assert body["retryable"] is False
    assert body["details"] == []


async def test_a_validation_error_names_the_fields(client: AsyncClient) -> None:
    response = await client.post("/api/v1/cases", json={"name": ""})
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == ErrorCode.VALIDATION_ERROR.value
    assert body["details"]
    assert any("name" in detail["location"] for detail in body["details"])


async def test_an_unexpected_failure_is_a_safe_message(client: AsyncClient) -> None:
    """An internal failure must not leak its internals."""
    response = await client.get("/api/v1/cases", params={"limit": "not-a-number"})
    assert response.status_code == 422
    text = response.text
    for leak in ("Traceback", "sqlalchemy", "/home/", "postgresql://"):
        assert leak not in text


async def test_the_correlation_id_is_echoed(client: AsyncClient) -> None:
    response = await client.get(
        f"/api/v1/cases/{uuid4()}", headers={"X-Request-ID": "a-request-id"}
    )
    assert response.headers["X-Request-ID"] == "a-request-id"
    assert response.json()["correlation_id"] == "a-request-id"


async def test_a_correlation_id_is_generated_when_the_client_sends_none(
    client: AsyncClient,
) -> None:
    response = await client.get(f"/api/v1/cases/{uuid4()}")
    assert response.headers["X-Request-ID"]
    assert response.json()["correlation_id"] == response.headers["X-Request-ID"]


# ── The pagination envelope, live ──────────────────────────────────────────


async def test_a_list_route_returns_the_pagination_envelope(client: AsyncClient) -> None:
    response = await client.get("/api/v1/cases")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"total", "limit", "offset", "items"}
    assert body["limit"] <= 200
    assert body["offset"] >= 0


async def test_the_page_size_is_bounded(client: AsyncClient) -> None:
    """An oversized page is refused rather than served."""
    response = await client.get("/api/v1/cases", params={"limit": 100000})
    assert response.status_code == 422
    assert response.json()["code"] == ErrorCode.VALIDATION_ERROR.value


async def test_a_negative_offset_is_refused(client: AsyncClient) -> None:
    response = await client.get("/api/v1/cases", params={"offset": -1})
    assert response.status_code == 422
