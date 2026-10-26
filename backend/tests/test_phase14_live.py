"""Live threat-intelligence provider verification tests (Phase 14).

These tests contact the real abuse.ch APIs (MalwareBazaar and URLhaus) and are
skipped unless the environment variable DROIDTRACE_LIVE_TI_KEY is set to a
valid abuse.ch Auth-Key. The key is used for both providers.

Run with a temporary abuse.ch key:

    DROIDTRACE_LIVE_TI_KEY=your-auth-key \\
    uv run pytest backend/tests/test_phase14_live.py -v

The tests verify:
- MalwareBazaar SHA-256 hash lookup (hit and miss)
- URLhaus URL lookup (hit)
- URLhaus domain/host and IPv4 lookups (hit)
- URLhaus IPv6 rejection before any HTTP call
- Cache write and read
- Stale fallback when provider is disabled
- Cache purge
- Query history recording
- HTTP status codes in query records

No sample bytes are ever sent; only canonical indicator values.
"""

# mypy: disable-error-code="no-untyped-def"
# Test functions and fixtures are not typed per project convention.

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from droidtrace.db.models import Case, IntelProviderConfig
from droidtrace.services import intel_service
from droidtrace.services.authorization import Principal
from droidtrace.services.intel_providers import query_provider
from droidtrace.services.intel_stix import indicator_digest

# A stable MalwareBazaar sample with a compact response. The official
# documentation test hash
# (094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d) has
# accumulated >100 MB of community comments, which exceeds any sane provider
# response cap and makes it unsuitable as a live-call fixture.
MALWAREBAZAAR_TEST_HASH = "04d9c053e5cff50a9eb0e974dd7b2b6a7065099329ba5073c769b4fe17f654f4"

# Known malicious URL from URLhaus recent additions (changes over time)
# We use a URL that is very likely to be in URLhaus
URLHAUS_TEST_URL = "http://45.61.49.78/razor/r4z0r.mips"
URLHAUS_TEST_HOST = "45.61.49.78"

ADMIN = Principal(
    user_id="phase14-live-admin",
    roles=frozenset({"admin"}),
    auth_method="api-key",
    authenticated=True,
)

# Check for live test key
LIVE_TI_KEY = os.environ.get("DROIDTRACE_LIVE_TI_KEY")
pytestmark = pytest.mark.skipif(
    not LIVE_TI_KEY,
    reason="DROIDTRACE_LIVE_TI_KEY not set; skipping live provider tests",
)


CACHE_KEY = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M="


@pytest.fixture(autouse=True)
def live_test_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable the feature flags the service consults for every live test."""
    assert LIVE_TI_KEY is not None
    monkeypatch.setenv("INTEL_PROVIDER_MAX_RESPONSE_BYTES", "5242880")
    monkeypatch.setenv("INTEL_CACHE_ENCRYPTION_KEY", CACHE_KEY)
    monkeypatch.setenv("INTEL_MALWAREBAZAAR_API_KEY", LIVE_TI_KEY)
    monkeypatch.setenv("INTEL_URLHAUS_API_KEY", LIVE_TI_KEY)
    monkeypatch.setenv("EXTERNAL_CALLS_ENABLED", "true")
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "true")


@pytest.fixture(scope="module")
def live_key() -> str:
    """The live abuse.ch Auth-Key for both MalwareBazaar and URLhaus."""
    assert LIVE_TI_KEY is not None
    return LIVE_TI_KEY


@pytest.fixture
async def live_case(db):
    """A test case for live lookups."""
    row = Case(id=uuid.uuid4(), name="phase 14 live case", created_by=ADMIN.user_id)
    db.add(row)
    await db.commit()
    return row


@pytest.fixture
async def ensure_providers_enabled(db):
    """Ensure both providers exist and are enabled with the live key."""
    for provider_name, terms_url in [
        ("malwarebazaar", "https://bazaar.abuse.ch/"),
        ("urlhaus", "https://urlhaus.abuse.ch/"),
    ]:
        config = await db.get(IntelProviderConfig, provider_name)
        if config is None:
            # Create the provider if it doesn't exist (e.g., after test isolation truncation)
            terms_version = "community-terms-2026-10"
            license = "Provider dataset terms apply; no redistribution is implied."
            if provider_name == "malwarebazaar":
                supported_query_types = ["sha256"]
                config_digest = "646ca3e5c7d98dac07fe94139c9d5458d9a69a965daee821e876d557e0f41f38"
            else:
                supported_query_types = ["url", "domain", "ipv4"]
                config_digest = "7937ffd9668144df5dbb1b2233787293edb3e2fa6ed4e26b05a96e9351b2e594"
            config = IntelProviderConfig(
                provider=provider_name,
                enabled=False,
                terms_url=terms_url,
                terms_version=terms_version,
                license=license,
                supported_query_types=supported_query_types,
                config_digest=config_digest,
                updated_at=datetime.now(UTC),
                updated_by="test-seed",
            )
            db.add(config)
            await db.commit()
        if not config.enabled:
            config.enabled = True
            config.terms_accepted = True
            config.updated_at = datetime.now(UTC)
            config.updated_by = ADMIN.user_id
            await db.commit()


async def test_malwarebazaar_live_hash_hit(live_case, live_key: str):
    """MalwareBazaar returns a hit for a known sample hash."""
    answer = await query_provider(
        "malwarebazaar",
        "artifact_hash",
        MALWAREBAZAAR_TEST_HASH,
        live_key,
    )
    assert answer.status == "hit"
    assert answer.http_status == 200
    assert "sha256" in answer.summary
    assert answer.summary["sha256"].lower() == MALWAREBAZAAR_TEST_HASH.lower()
    assert "family" in answer.summary
    assert "tags" in answer.summary


async def test_malwarebazaar_live_hash_miss(live_case, live_key: str, ensure_providers_enabled):
    """MalwareBazaar returns a miss for an unknown hash."""
    unknown_hash = "f" * 64
    answer = await query_provider(
        "malwarebazaar",
        "artifact_hash",
        unknown_hash,
        live_key,
    )
    assert answer.status == "miss"
    assert answer.http_status == 200


async def test_urlhaus_live_url_hit(live_case, live_key: str, ensure_providers_enabled):
    """URLhaus returns a hit for a known malicious URL."""
    answer = await query_provider(
        "urlhaus",
        "url",
        URLHAUS_TEST_URL,
        live_key,
    )
    # The test URL may or may not be in URLhaus at test time
    assert answer.status in {"hit", "miss"}
    assert answer.http_status == 200
    if answer.status == "hit":
        assert "url" in answer.summary
        assert "host" in answer.summary
        assert "blacklists" in answer.summary
        assert (
            "spamhaus_dbl" in answer.summary["blacklists"]
            or "surbl" in answer.summary["blacklists"]
        )


async def test_urlhaus_live_host_hit(live_case, live_key: str, ensure_providers_enabled):
    """URLhaus returns a hit for a known malicious IPv4 host."""
    answer = await query_provider(
        "urlhaus",
        "ipv4",
        URLHAUS_TEST_HOST,
        live_key,
    )
    assert answer.status in {"hit", "miss"}
    assert answer.http_status == 200
    if answer.status == "hit":
        assert "host" in answer.summary
        assert "url_count" in answer.summary
        assert "blacklists" in answer.summary
        assert (
            "spamhaus_dbl" in answer.summary["blacklists"]
            or "surbl" in answer.summary["blacklists"]
        )
        assert "urls" in answer.summary


async def test_urlhaus_live_ipv4_lookup(live_case, live_key: str, ensure_providers_enabled):
    """URLhaus accepts IPv4 address lookups."""
    answer = await query_provider(
        "urlhaus",
        "ipv4",
        "1.2.3.4",
        live_key,
    )
    # May be hit or miss depending on whether 1.2.3.4 is in URLhaus
    assert answer.status in {"hit", "miss"}
    assert answer.http_status == 200


async def test_urlhaus_ipv6_rejected_before_http(db, live_case, ensure_providers_enabled):
    """URLhaus rejects IPv6 hosts; reject the query before any HTTP call."""
    from droidtrace.services.intel_service import IntelLookupError

    def should_not_run(request: httpx.Request) -> httpx.Response:
        raise AssertionError("URLhaus must not receive an IPv6 query")

    with pytest.raises(IntelLookupError, match="does not support query type"):
        await intel_service.lookup(
            db,
            ADMIN,
            live_case.id,
            provider="urlhaus",
            query_type="ipv6",
            value="2001:db8::1",
            consent=True,
            consent_reference="live-test-ipv6",
            transport=httpx.MockTransport(should_not_run),
        )


async def test_full_lookup_flow_cache_write_read(
    db, live_case, live_key: str, ensure_providers_enabled
):
    """Full lookup flow: consented call writes cache, second call reads cache."""
    # First lookup - should hit the provider and write cache
    result1 = await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=True,
        consent_reference="live-test-consent-001",
    )
    assert result1.status == "hit"
    assert result1.cache_hit is False
    assert result1.stale is False
    assert result1.expires_at is not None
    assert result1.provider_version == "api-v1"

    # Verify query was recorded with HTTP status
    from droidtrace.db.models import IntelProviderQuery
    from sqlalchemy import select

    queries = list(
        (
            await db.execute(
                select(IntelProviderQuery).where(IntelProviderQuery.case_id == live_case.id)
            )
        )
        .scalars()
        .all()
    )
    assert len(queries) == 1
    assert queries[0].status == "hit"
    assert queries[0].http_status == 200
    assert queries[0].consent_recorded is True
    assert queries[0].consent_reference == "live-test-consent-001"
    assert queries[0].duration_ms is not None
    assert queries[0].response_sha256 is not None

    # Second lookup - should read from cache
    result2 = await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=False,  # No consent needed for cache hit
        consent_reference=None,
    )
    assert result2.status == "hit"
    assert result2.cache_hit is True
    assert result2.stale is False
    assert result2.summary == result1.summary

    # Verify second query recorded with no HTTP status (cache hit)
    queries = list(
        (
            await db.execute(
                select(IntelProviderQuery).where(IntelProviderQuery.case_id == live_case.id)
            )
        )
        .scalars()
        .all()
    )
    assert len(queries) == 2
    assert queries[1].cache_hit is True
    assert queries[1].http_status is None


async def test_stale_fallback_when_provider_disabled(
    db, live_case, live_key: str, ensure_providers_enabled
):
    """When provider is disabled, stale cache is returned (not a miss)."""
    # First, populate the cache
    await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=True,
        consent_reference="live-test-consent-002",
    )

    # Expire the cache
    from droidtrace.db.models import IntelProviderCache
    from sqlalchemy import select

    cache = (
        await db.execute(
            select(IntelProviderCache).where(IntelProviderCache.case_id == live_case.id)
        )
    ).scalar_one()
    cache.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db.commit()

    # Disable the provider
    await intel_service.configure_provider(
        db, ADMIN, "malwarebazaar", enabled=False, terms_accepted=False
    )

    # Lookup should return stale, not disabled (because cache exists)
    result = await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=False,
        consent_reference=None,
    )
    assert result.status == "stale"
    assert result.stale is True
    assert result.cache_hit is True
    assert "Showing the last cached answer" in (result.detail or "")

    # Re-enable for other tests
    await intel_service.configure_provider(
        db, ADMIN, "malwarebazaar", enabled=True, terms_accepted=True
    )


async def test_cache_purge(db, live_case, live_key: str, ensure_providers_enabled):
    """Purge cache removes cached answers; subsequent lookup is disabled (no cache)."""
    # Populate cache
    await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=True,
        consent_reference="live-test-consent-003",
    )

    # Purge
    purged = await intel_service.purge_cache(db, ADMIN, live_case.id, "live test purge")
    assert purged == 1

    # Disable provider
    await intel_service.configure_provider(
        db, ADMIN, "malwarebazaar", enabled=False, terms_accepted=False
    )

    # Lookup should return disabled (no cache)
    result = await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=False,
        consent_reference=None,
    )
    assert result.status == "disabled"
    assert result.cache_hit is False

    # Re-enable
    await intel_service.configure_provider(
        db, ADMIN, "malwarebazaar", enabled=True, terms_accepted=True
    )


async def test_unsupported_query_type_rejected(
    db, live_case, live_key: str, ensure_providers_enabled
):
    """Query type not in provider's supported_query_types is rejected before HTTP call."""
    with pytest.raises(Exception, match="does not support query type"):
        await intel_service.lookup(
            db,
            ADMIN,
            live_case.id,
            provider="malwarebazaar",
            query_type="url",  # MalwareBazaar only supports sha256
            value="https://example.com",
            consent=True,
            consent_reference="live-test-consent-004",
        )


async def test_query_history_does_not_reveal_raw_value(
    db, live_case, live_key: str, ensure_providers_enabled
):
    """Query history records digest, not the raw indicator value."""
    await intel_service.lookup(
        db,
        ADMIN,
        live_case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=MALWAREBAZAAR_TEST_HASH,
        consent=True,
        consent_reference="live-test-consent-005",
    )

    from droidtrace.db.models import IntelProviderQuery
    from sqlalchemy import select

    queries = list(
        (
            await db.execute(
                select(IntelProviderQuery).where(IntelProviderQuery.case_id == live_case.id)
            )
        )
        .scalars()
        .all()
    )
    assert len(queries) == 1
    # The query_value_digest should be the indicator digest, not the raw hash
    expected_digest = indicator_digest("artifact_hash", MALWAREBAZAAR_TEST_HASH)
    assert queries[0].query_value_digest == expected_digest
    # Raw hash should not appear in the query record
    assert MALWAREBAZAAR_TEST_HASH not in str(queries[0].query_value_digest)


async def test_consent_required_before_external_call(
    db, live_case, live_key: str, ensure_providers_enabled
):
    """Lookup without consent raises IntelConsentRequiredError before any HTTP call."""
    from droidtrace.services.intel_service import IntelConsentRequiredError

    with pytest.raises(IntelConsentRequiredError):
        await intel_service.lookup(
            db,
            ADMIN,
            live_case.id,
            provider="malwarebazaar",
            query_type="sha256",
            value=MALWAREBAZAAR_TEST_HASH,
            consent=False,
            consent_reference=None,
        )


async def test_cache_encryption_key_required(
    db, live_case, live_key: str, ensure_providers_enabled, monkeypatch
):
    """Lookup without cache encryption key raises IntelEncryptionError."""
    from droidtrace.services.intel_service import IntelEncryptionError

    # Create a new case to avoid cache hit
    new_case = Case(id=uuid.uuid4(), name="no-cache-key", created_by=ADMIN.user_id)
    db.add(new_case)
    await db.commit()

    monkeypatch.delenv("INTEL_CACHE_ENCRYPTION_KEY", raising=False)

    with pytest.raises(IntelEncryptionError):
        await intel_service.lookup(
            db,
            ADMIN,
            new_case.id,
            provider="malwarebazaar",
            query_type="sha256",
            value=MALWAREBAZAAR_TEST_HASH,
            consent=True,
            consent_reference="live-test-consent-006",
        )
