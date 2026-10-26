"""Threat-intelligence, YARA-pack and lifecycle tests (Phase 14).

The tests use the real database and the local artifact store. Provider HTTP
is the only boundary that is faked, and the fake asserts the fixed endpoint,
the credential header and the request body, so a changed URL or a caller
supplied endpoint fails the test instead of silently passing.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.db.models import (
    Artifact,
    AuditAction,
    AuditEvent,
    Case,
    DataTombstone,
    GraphNode,
    GraphSnapshot,
    IntelProviderCache,
    IntelProviderConfig,
    IntelProviderQuery,
)
from droidtrace.services import backup_service, intel_service, intel_yara_service, retention_service
from droidtrace.services.authorization import Principal
from droidtrace.services.errors import (
    OperationNotPermittedError,
    ResourceNotFoundError,
    ServiceError,
)
from droidtrace.services.intel_crypto import IntelEncryptionError, seal, unseal
from droidtrace.services.intel_providers import (
    MALWAREBAZAAR_URL,
    URLHAUS_HOST_LOOKUP,
    URLHAUS_URL_LOOKUP,
    ProviderError,
    query_provider,
)
from droidtrace.services.intel_service import IntelConsentRequiredError, IntelLookupError
from droidtrace.services.intel_stix import (
    StixPatternError,
    canonical_value,
    indicator_digest,
    parse_bundle,
    parse_pattern,
)
from droidtrace_evidence.indicators import indicator_digest as shared_indicator_digest
from droidtrace_evidence.indicators import normalize_url
from sqlalchemy import select

ADMIN = Principal(
    user_id="phase14-admin",
    roles=frozenset({"admin"}),
    auth_method="api-key",
    authenticated=True,
)
ANALYST = Principal(
    user_id="phase14-analyst",
    roles=frozenset({"analyst"}),
    auth_method="api-key",
    authenticated=True,
)
CACHE_KEY = base64.b64encode(b"c" * 32).decode("ascii")
SHA256 = "a" * 64


@pytest.fixture(autouse=True)
def phase14_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INTEL_CACHE_ENCRYPTION_KEY", CACHE_KEY)
    monkeypatch.setenv("INTEL_MALWAREBAZAAR_API_KEY", "mb-key")
    monkeypatch.setenv("INTEL_URLHAUS_API_KEY", "uh-key")
    monkeypatch.setenv("EXTERNAL_CALLS_ENABLED", "true")
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("DESTRUCTIVE_OPERATIONS_ENABLED", "true")


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="phase 14 case", created_by=ADMIN.user_id)
    db.add(row)
    await db.commit()
    return row


def _bundle(*objects: object) -> bytes:
    return json.dumps(
        {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000001",
            "objects": list(objects),
        }
    ).encode()


def _indicator(
    stix_id: str,
    pattern: str,
    *,
    name: str = "indicator",
    labels: list[str] | None = None,
    confidence: int = 80,
    revoked: bool = False,
) -> dict[str, object]:
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{stix_id}",
        "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-01T00:00:00Z",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z",
        "name": name,
        "labels": labels or ["malicious-activity"],
        "confidence": confidence,
        "revoked": revoked,
        "external_references": [{"source_name": "fixture", "url": "https://example.test/advisory"}],
    }


STIX_BUNDLE = _bundle(
    _indicator(
        "00000000-0000-4000-8000-000000000101",
        "[url:value = 'https://evil.example/malware']",
        name="known payload host",
    ),
    _indicator(
        "00000000-0000-4000-8000-000000000102",
        "[domain-name:value = 'evil.example']",
    ),
    _indicator(
        "00000000-0000-4000-8000-000000000103",
        f"[file:hashes.'SHA-256' = '{SHA256}']",
    ),
    {"type": "malware", "id": "malware--not-imported"},
    _indicator(
        "00000000-0000-4000-8000-000000000104",
        "[url:value = 'https://evil.example/a' OR url:value = 'https://evil.example/b']",
    ),
)


async def _import_snapshot(db, *, raw: bytes = STIX_BUNDLE, activate: bool = True):
    return await intel_service.import_snapshot(
        db,
        ADMIN,
        name="phase 14 fixture",
        source="fixture",
        source_version="1.0",
        license="test-only",
        redistribution_notes="synthetic fixture; not redistributed",
        raw=raw,
        activate=activate,
    )


# --- STIX subset ------------------------------------------------------------


def test_the_subset_parser_imports_only_supported_indicators() -> None:
    parsed = parse_bundle(STIX_BUNDLE, max_bytes=1_048_576, max_objects=100)
    assert parsed.object_count == 5
    assert parsed.indicator_count == 3
    assert parsed.skipped_count == 2
    assert any("malware" in warning for warning in parsed.warnings)
    assert any("equality subset" in warning for warning in parsed.warnings)
    assert {item.indicator_type for item in parsed.indicators} == {
        "artifact_hash",
        "domain",
        "url",
    }


def test_the_stix_digest_is_the_graph_normalizers_digest() -> None:
    url, _ = canonical_value("url", "HTTPS://Evil.Example:443/malware#fragment")
    assert url == "https://evil.example/malware"
    assert indicator_digest("url", url) == shared_indicator_digest("url", url)
    assert indicator_digest("artifact_hash", SHA256) == shared_indicator_digest(
        "artifact_hash", SHA256
    )


@pytest.mark.parametrize(
    "pattern",
    [
        "[url:value != 'https://evil.example']",
        "[url:value = 'ftp://evil.example']",
        "[file:hashes.SHA-256 = 'not-a-digest']",
        "[ipv4-addr:value = '999.1.1.1']",
        "[windows-registry-key:key = 'x']",
        "[domain-name:value = 'x' OR domain-name:value = 'y']",
        "[url:value = 'https://evil.example:notaport/x']",
        "[url:value = 'https://evil.example:99999/x']",
    ],
)
def test_patterns_outside_the_subset_are_refused(pattern: str) -> None:
    with pytest.raises(StixPatternError):
        parse_pattern(pattern)


def test_url_and_domain_canonicalization_match_the_graph_normalizer() -> None:
    urls = (
        "HTTPS://Evil.Example:443/malware#fragment",
        "https://[2001:db8::1]:443/a",
        "https://evil.example./x",
    )
    for value in urls:
        expected = normalize_url(value)
        assert expected.valid
        canonical, subtype = canonical_value("url", value)
        assert subtype is None
        assert canonical == expected.canonical
        assert indicator_digest("url", canonical) == shared_indicator_digest("url", canonical)

    assert canonical_value("domain", "EVIL.Example.")[0] == "evil.example"


def test_a_bad_bundle_is_refused_not_approximated() -> None:
    with pytest.raises(Exception, match="not a STIX bundle"):
        parse_bundle(b'{"type":"not-bundle","objects":[]}', max_bytes=100, max_objects=10)


def test_a_malformed_url_skips_only_its_own_indicator() -> None:
    raw = _bundle(
        _indicator(
            "00000000-0000-4000-8000-000000000301",
            "[url:value = 'https://evil.example:notaport/x']",
        ),
        _indicator(
            "00000000-0000-4000-8000-000000000302",
            "[domain-name:value = 'good.example']",
        ),
    )
    parsed = parse_bundle(raw, max_bytes=1_048_576, max_objects=100)
    assert parsed.indicator_count == 1
    assert parsed.skipped_count == 1
    assert parsed.indicators[0].value == "good.example"
    assert any("invalid port" in warning for warning in parsed.warnings)


# --- encryption -------------------------------------------------------------


def test_cache_encryption_round_trips_and_detects_alteration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = seal({"summary": {"family": "fixture"}})
    assert b"fixture" not in token
    assert unseal(token)["summary"]["family"] == "fixture"

    altered = token[:-2] + (b"A" if token[-2:] != b"AA" else b"BB")
    with pytest.raises(IntelEncryptionError):
        unseal(altered)

    monkeypatch.setenv("INTEL_CACHE_ENCRYPTION_KEY", "")
    with pytest.raises(IntelEncryptionError):
        seal({"summary": {}})


def test_cache_tokens_are_bound_to_their_cache_row() -> None:
    token = seal({"summary": {"family": "scoped"}}, context="case-a/malwarebazaar/sha256/digest")
    assert (
        unseal(token, context="case-a/malwarebazaar/sha256/digest")["summary"]["family"] == "scoped"
    )
    with pytest.raises(IntelEncryptionError, match="authentication"):
        unseal(token, context="case-b/malwarebazaar/sha256/digest")

    version, _nonce, ciphertext = token.decode("ascii").split(".", 2)
    malformed = (
        version + "." + base64.b64encode(b"short").decode("ascii") + "." + ciphertext
    ).encode("ascii")
    with pytest.raises(IntelEncryptionError, match="malformed"):
        unseal(malformed, context="case-a/malwarebazaar/sha256/digest")

    # A pre-context token remains readable until it expires; the next write
    # uses the context-bound format.
    legacy_nonce = b"l" * 12
    legacy_ciphertext = AESGCM(base64.b64decode(CACHE_KEY)).encrypt(
        legacy_nonce,
        b'{"summary":{"family":"legacy"}}',
        b"droidtrace-intel-cache-v1",
    )
    legacy = (
        "v1."
        + base64.b64encode(legacy_nonce).decode("ascii")
        + "."
        + base64.b64encode(legacy_ciphertext).decode("ascii")
    ).encode("ascii")
    assert unseal(legacy, context="ignored")["summary"]["family"] == "legacy"


# --- snapshots --------------------------------------------------------------


async def test_snapshot_import_is_idempotent_and_admin_only(db) -> None:
    with pytest.raises(OperationNotPermittedError):
        await intel_service.import_snapshot(
            db,
            ANALYST,
            name="n",
            source="s",
            source_version="1",
            license="l",
            redistribution_notes="r",
            raw=STIX_BUNDLE,
        )

    first = await _import_snapshot(db, activate=False)
    assert first.created is True
    assert first.snapshot.indicator_count == 3
    assert first.snapshot.skipped_count == 2
    assert first.snapshot.signature_status == "not_provided"

    second = await _import_snapshot(db, activate=False)
    assert second.created is False
    assert second.snapshot.id == first.snapshot.id

    with pytest.raises(ServiceError, match="SHA-256"):
        await intel_service.import_snapshot(
            db,
            ADMIN,
            name="n",
            source="s",
            source_version="1",
            license="l",
            redistribution_notes="r",
            raw=STIX_BUNDLE,
            expected_sha256="b" * 64,
        )


async def test_snapshot_import_skips_a_malformed_url_without_partial_state(db) -> None:
    raw = _bundle(
        _indicator(
            "00000000-0000-4000-8000-000000000311",
            "[url:value = 'https://evil.example:notaport/x']",
        ),
        _indicator(
            "00000000-0000-4000-8000-000000000312",
            "[domain-name:value = 'good.example']",
        ),
    )
    result = await _import_snapshot(db, raw=raw)
    assert result.snapshot.indicator_count == 1
    assert result.snapshot.skipped_count == 1
    total, indicators = await intel_service.snapshot_indicators(db, result.snapshot.snapshot_id)
    assert total == 1
    assert indicators[0].value == "good.example"


async def test_only_one_snapshot_is_active_and_indicators_are_listed(db) -> None:
    first = await _import_snapshot(db, activate=True)
    second_bundle = _bundle(
        _indicator(
            "00000000-0000-4000-8000-000000000201",
            "[domain-name:value = 'second.example']",
        )
    )
    second = await _import_snapshot(db, raw=second_bundle, activate=False)

    active = await intel_service.active_snapshot(db)
    assert active is not None and active.id == first.snapshot.id

    activated = await intel_service.activate_snapshot(db, ADMIN, second.snapshot.snapshot_id)
    assert activated.active is True
    await db.refresh(first.snapshot)
    assert first.snapshot.active is False

    total, indicators = await intel_service.snapshot_indicators(db, second.snapshot.snapshot_id)
    assert total == 1
    assert indicators[0].value == "second.example"

    with pytest.raises(ResourceNotFoundError):
        await intel_service.snapshot_indicators(db, "snap_missing")


async def test_case_matching_uses_the_latest_graph_and_active_snapshot(db, case) -> None:
    snapshot = await _import_snapshot(db, activate=True)
    url = "https://evil.example/malware"
    graph = GraphSnapshot(
        case_id=case.id,
        graph_schema_version="1.0",
        indicator_normalizer_version="1.0.0",
        input_digest="1" * 64,
        policy_digest="2" * 64,
        node_count=1,
        edge_count=0,
        warnings=[],
        created_by=ADMIN.user_id,
    )
    db.add(graph)
    await db.flush()
    db.add(
        GraphNode(
            snapshot_id=graph.id,
            case_id=case.id,
            node_type="indicator",
            indicator_type="url",
            indicator_digest=indicator_digest("url", url),
            label=url,
            attributes={"value": url},
            evidence=[],
            node_key="3" * 64,
        )
    )
    await db.commit()

    result = await intel_service.match_case(db, ADMIN, case.id)
    assert result["status"] == "hit"
    assert result["snapshot"]["snapshot_id"] == snapshot.snapshot.snapshot_id
    assert result["matches"][0]["indicator_value"] == url

    snapshot.snapshot.valid_until = datetime.now(UTC) - timedelta(days=1)
    await db.commit()
    stale = await intel_service.match_case(db, ADMIN, case.id)
    assert stale["status"] == "stale"
    assert "expired" in stale["detail"]
    assert stale["matches"][0]["indicator_value"] == url

    snapshot.snapshot.active = False
    await db.commit()
    no_active = await intel_service.match_case(db, ADMIN, case.id)
    assert no_active["status"] == "not_queried"


async def test_matching_without_a_case_graph_is_not_queried(db, case) -> None:
    snapshot = await _import_snapshot(db, activate=True)
    assert snapshot.snapshot.active is True

    result = await intel_service.match_case(db, ADMIN, case.id)
    assert result["status"] == "not_queried"
    assert result["snapshot"]["snapshot_id"] == snapshot.snapshot.snapshot_id
    assert result["matches"] == []
    assert "not a negative result" in result["detail"]


async def test_case_matching_finds_an_artifact_sha256_against_hash_indicators(db, case) -> None:
    bundle = _bundle(
        _indicator(
            "00000000-0000-4000-8000-000000000321",
            f"[file:hashes.'SHA-256' = '{SHA256}']",
            name="known sample",
        )
    )
    snapshot = await _import_snapshot(db, raw=bundle, activate=True)
    artifact = Artifact(
        case_id=case.id,
        object_id=f"artifact-{uuid.uuid4().hex}",
        sha256=SHA256,
        size_bytes=1,
        original_filename="sample.apk",
        acquired_by=ADMIN.user_id,
    )
    db.add(artifact)
    await db.flush()
    graph = GraphSnapshot(
        case_id=case.id,
        graph_schema_version="1.0",
        indicator_normalizer_version="1.0.0",
        input_digest="6" * 64,
        policy_digest="7" * 64,
        node_count=1,
        edge_count=0,
        warnings=[],
        created_by=ADMIN.user_id,
    )
    db.add(graph)
    await db.flush()
    db.add(
        GraphNode(
            snapshot_id=graph.id,
            case_id=case.id,
            node_type="artifact",
            artifact_id=artifact.id,
            label="artifact sample",
            attributes={"sha256": SHA256.upper()},
            evidence=[],
            node_key="8" * 64,
        )
    )
    await db.commit()

    result = await intel_service.match_case(db, ADMIN, case.id)
    assert result["status"] == "hit"
    assert result["snapshot"]["snapshot_id"] == snapshot.snapshot.snapshot_id
    assert len(result["matches"]) == 1
    match = result["matches"][0]
    assert match["indicator_type"] == "artifact_hash"
    assert match["indicator_value"] == SHA256
    assert match["indicator_name"] == "known sample"
    assert match["artifact_id"] == str(artifact.id)


async def test_duplicate_indicator_values_keep_deterministic_provenance(db, case) -> None:
    value = "duplicate.example"
    bundle = _bundle(
        _indicator(
            "00000000-0000-4000-8000-000000000331",
            f"[domain-name:value = '{value}']",
            name="first record",
        ),
        _indicator(
            "00000000-0000-4000-8000-000000000332",
            f"[domain-name:value = '{value}']",
            name="second record",
        ),
    )
    await _import_snapshot(db, raw=bundle, activate=True)
    graph = GraphSnapshot(
        case_id=case.id,
        graph_schema_version="1.0",
        indicator_normalizer_version="1.0.0",
        input_digest="9" * 64,
        policy_digest="a" * 64,
        node_count=1,
        edge_count=0,
        warnings=[],
        created_by=ADMIN.user_id,
    )
    db.add(graph)
    await db.flush()
    db.add(
        GraphNode(
            snapshot_id=graph.id,
            case_id=case.id,
            node_type="indicator",
            indicator_type="domain",
            indicator_digest=indicator_digest("domain", value),
            label=value,
            attributes={"value": value},
            evidence=[],
            node_key="b" * 64,
        )
    )
    await db.commit()

    result = await intel_service.match_case(db, ADMIN, case.id)
    assert result["status"] == "hit"
    assert [match["stix_id"] for match in result["matches"]] == [
        "indicator--00000000-0000-4000-8000-000000000331",
        "indicator--00000000-0000-4000-8000-000000000332",
    ]
    assert [match["indicator_name"] for match in result["matches"]] == [
        "first record",
        "second record",
    ]


# --- providers and lookups --------------------------------------------------


def _malwarebazaar_transport(sha256: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == MALWAREBAZAAR_URL
        assert request.headers["Auth-Key"] == "mb-key"
        body = parse_qs(request.content.decode())
        assert body == {"query": ["get_info"], "hash": [sha256]}
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": sha256.upper(),
                        "md5_hash": "b" * 32,
                        "signature": "FixtureFamily",
                        "tags": ["apk", "fixture"],
                        "file_name": "sample.apk",
                    }
                ],
            },
        )

    return httpx.MockTransport(handler)


async def test_provider_adapters_use_fixed_endpoints_and_bound_the_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answer = await query_provider(
        "malwarebazaar",
        "artifact_hash",
        SHA256,
        "mb-key",
        transport=_malwarebazaar_transport(SHA256),
    )
    assert answer.status == "hit"
    assert answer.http_status == 200
    assert answer.summary["family"] == "FixtureFamily"
    assert answer.summary["tags"] == ["apk", "fixture"]

    def urlhaus_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == URLHAUS_HOST_LOOKUP
        assert parse_qs(request.content.decode()) == {"host": ["evil.example"]}
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "host": "evil.example",
                "url_count": 2,
                "blacklists": {"spamhaus_dbl": "listed", "surbl": "listed"},
            },
        )

    urlhaus = await query_provider(
        "urlhaus",
        "domain",
        "evil.example",
        "uh-key",
        transport=httpx.MockTransport(urlhaus_handler),
    )
    assert urlhaus.status == "hit"
    assert urlhaus.summary["blacklists"] == {"spamhaus_dbl": "listed", "surbl": "listed"}

    def url_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == URLHAUS_URL_LOOKUP
        return httpx.Response(200, json={"query_status": "not_found"})

    miss = await query_provider(
        "urlhaus",
        "url",
        "https://evil.example/x",
        "uh-key",
        transport=httpx.MockTransport(url_handler),
    )
    assert miss.status == "miss"

    # Test URL lookup with live-like response shape (flat, not nested under url_info)
    def url_hit_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == URLHAUS_URL_LOOKUP
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "id": "12345",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/12345/",
                "url": "https://evil.example/malware",
                "url_status": "online",
                "host": "evil.example",
                "date_added": "2024-01-01 12:00:00 UTC",
                "last_online": "2024-01-02 12:00:00 UTC",
                "threat": "malware_download",
                "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
                "reporter": "test_reporter",
                "larted": "true",
                "takedown_time_seconds": None,
                "tags": ["emotet", "test"],
                "payloads": [
                    {
                        "firstseen": "2024-01-01",
                        "filename": "sample.exe",
                        "file_type": "exe",
                        "response_size": "12345",
                        "response_md5": "a" * 32,
                        "response_sha256": "b" * 64,
                        "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/b.../",
                        "signature": "TestFamily",
                        "virustotal": None,
                        "imphash": None,
                        "ssdeep": None,
                        "tlsh": None,
                        "magika": "pebin",
                    }
                ],
            },
        )

    url_hit = await query_provider(
        "urlhaus",
        "url",
        "https://evil.example/malware",
        "uh-key",
        transport=httpx.MockTransport(url_hit_handler),
    )
    assert url_hit.status == "hit"
    assert url_hit.summary["url"] == "https://evil.example/malware"
    assert url_hit.summary["host"] == "evil.example"
    assert url_hit.summary["blacklists"] == {
        "spamhaus_dbl": "abused_legit_malware",
        "surbl": "listed",
    }
    assert len(url_hit.summary["payloads"]) == 1
    assert url_hit.summary["payloads"][0]["sha256"] == "b" * 64
    assert url_hit.summary["payloads"][0]["file_type"] == "exe"

    with pytest.raises(ProviderError, match="rate-limited") as rate_limited:
        await query_provider(
            "urlhaus",
            "url",
            "https://evil.example/x",
            "uh-key",
            transport=httpx.MockTransport(lambda request: httpx.Response(429)),
        )
    assert rate_limited.value.status == "rate_limited"
    assert rate_limited.value.http_status == 429

    with pytest.raises(ProviderError, match="different hash"):
        await query_provider(
            "malwarebazaar",
            "artifact_hash",
            SHA256,
            "mb-key",
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200,
                    json={"query_status": "ok", "data": [{"sha256_hash": "f" * 64}]},
                )
            ),
        )

    with pytest.raises(ProviderError, match="different hash"):
        await query_provider(
            "malwarebazaar",
            "artifact_hash",
            SHA256,
            "mb-key",
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200,
                    json={"query_status": "ok", "data": [{"signature": "no hash"}]},
                )
            ),
        )

    # Test URLhaus IPv4 host lookup, then IPv6 refusal before HTTP.
    def ipv4_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == URLHAUS_HOST_LOOKUP
        assert parse_qs(request.content.decode()) == {"host": ["1.2.3.4"]}
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "host": "1.2.3.4",
                "firstseen": "2024-01-01 12:00:00 UTC",
                "url_count": "5",
                "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
                "urlhaus_reference": "https://urlhaus.abuse.ch/host/1.2.3.4/",
                "urls": [
                    {
                        "id": "1",
                        "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                        "url": "http://1.2.3.4/malware.exe",
                        "url_status": "online",
                        "date_added": "2024-01-01 12:00:00 UTC",
                        "threat": "malware_download",
                        "reporter": "test",
                        "larted": "false",
                        "takedown_time_seconds": None,
                        "tags": ["test"],
                    }
                ],
            },
        )

    ipv4_result = await query_provider(
        "urlhaus",
        "ipv4",
        "1.2.3.4",
        "uh-key",
        transport=httpx.MockTransport(ipv4_handler),
    )
    assert ipv4_result.status == "hit"
    assert ipv4_result.summary["host"] == "1.2.3.4"
    assert ipv4_result.summary["url_count"] == 5
    assert ipv4_result.summary["blacklists"] == {
        "spamhaus_dbl": "not listed",
        "surbl": "not listed",
    }
    assert len(ipv4_result.summary["urls"]) == 1

    # URLhaus rejects IPv6 hosts. The adapter must refuse the query locally
    # instead of sending it and mapping the provider's format rejection to a
    # "miss". A miss means the provider searched and found nothing.
    with pytest.raises(ProviderError, match="URLhaus supports"):
        await query_provider(
            "urlhaus",
            "ipv6",
            "2001:db8::1",
            "uh-key",
            transport=httpx.MockTransport(
                lambda request: pytest.fail("IPv6 must not be sent to URLhaus")
            ),
        )

    # A provider-side format rejection is not a negative result.
    def invalid_host_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"query_status": "invalid_host"})

    with pytest.raises(ProviderError, match="unrecognized query_status"):
        await query_provider(
            "urlhaus",
            "domain",
            "not-a-host.example",
            "uh-key",
            transport=httpx.MockTransport(invalid_host_handler),
        )

    monkeypatch.setenv("INTEL_PROVIDER_MAX_RESPONSE_BYTES", "32")
    with pytest.raises(ProviderError, match="exceeds"):
        await query_provider(
            "urlhaus",
            "url",
            "https://evil.example/x",
            "uh-key",
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200,
                    content=b"x" * 64,
                    # A lying Content-Length must not defeat the byte count.
                    headers={"content-length": "1"},
                )
            ),
        )


async def _ensure_provider(db, provider: str) -> IntelProviderConfig:
    config = await db.get(IntelProviderConfig, provider)
    if config is None:
        terms_url = (
            "https://bazaar.abuse.ch/faq/"
            if provider == "malwarebazaar"
            else "https://urlhaus.abuse.ch/api/"
        )
        query_types = ["sha256"] if provider == "malwarebazaar" else ["url", "domain", "ipv4"]
        config = IntelProviderConfig(
            provider=provider,
            enabled=False,
            terms_url=terms_url,
            terms_version="fixture-1",
            license="fixture terms",
            supported_query_types=query_types,
            config_digest="0" * 64,
            updated_at=datetime.now(UTC),
            updated_by="fixture",
        )
        db.add(config)
        await db.commit()
    return config


async def _enable_provider(db) -> None:
    await _ensure_provider(db, "malwarebazaar")
    await intel_service.configure_provider(
        db,
        ADMIN,
        "malwarebazaar",
        enabled=True,
        terms_accepted=True,
    )


async def test_urlhaus_ipv6_is_rejected_before_the_provider_is_called(db, case) -> None:
    """URLhaus does not accept IPv6 host lookups; reject before HTTP."""
    config = await _ensure_provider(db, "urlhaus")
    assert "ipv6" not in config.supported_query_types

    def should_not_run(request: httpx.Request) -> httpx.Response:
        raise AssertionError("an unsupported query type must not reach the provider")

    with pytest.raises(IntelLookupError, match="does not support query type"):
        await intel_service.lookup(
            db,
            ADMIN,
            case.id,
            provider="urlhaus",
            query_type="ipv6",
            value="2001:db8::1",
            consent=True,
            consent_reference="consent-ticket-ipv6",
            transport=httpx.MockTransport(should_not_run),
        )


async def test_lookup_is_consented_case_scoped_and_encrypted(db, case) -> None:
    await _enable_provider(db)

    blocked = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=True,
        consent_reference="consent-ticket-001",
        transport=_malwarebazaar_transport(SHA256),
    )
    assert blocked.status == "hit"
    assert blocked.cache_hit is False

    cache = (
        await db.execute(select(IntelProviderCache).where(IntelProviderCache.case_id == case.id))
    ).scalar_one()
    assert SHA256.encode() not in cache.ciphertext
    assert b"FixtureFamily" not in cache.ciphertext
    with pytest.raises(IntelEncryptionError):
        unseal(cache.ciphertext)

    def should_not_run(request: httpx.Request) -> httpx.Response:
        raise AssertionError("a fresh cache must not call the provider")

    cached = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=False,
        consent_reference=None,
        transport=httpx.MockTransport(should_not_run),
    )
    assert cached.status == "hit"
    assert cached.cache_hit is True
    assert cached.summary["family"] == "FixtureFamily"

    rows = list(
        (
            await db.execute(
                select(IntelProviderQuery)
                .where(IntelProviderQuery.case_id == case.id)
                .order_by(IntelProviderQuery.searched_at)
            )
        )
        .scalars()
        .all()
    )
    assert len(rows) == 2
    assert all(row.query_value_digest == indicator_digest("artifact_hash", SHA256) for row in rows)
    assert rows[0].http_status == 200
    assert rows[1].http_status is None
    audits = list(
        (
            await db.execute(
                select(AuditEvent).where(
                    AuditEvent.case_id == case.id,
                    AuditEvent.action == AuditAction.INTEL_LOOKUP,
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audits) == 2
    assert {event.actor for event in audits} == {ADMIN.user_id}
    # The cache is case-scoped; another case does not inherit it.
    other = Case(id=uuid.uuid4(), name="other", created_by=ADMIN.user_id)
    db.add(other)
    await db.commit()
    with pytest.raises(IntelConsentRequiredError):
        await intel_service.lookup(
            db,
            ADMIN,
            other.id,
            provider="malwarebazaar",
            query_type="sha256",
            value=SHA256,
            consent=False,
            consent_reference=None,
        )


async def test_a_disabled_provider_returns_stale_cache_never_a_miss(db, case) -> None:
    await _enable_provider(db)
    await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=True,
        consent_reference="consent-ticket-001",
        transport=_malwarebazaar_transport(SHA256),
    )
    cache = (
        await db.execute(select(IntelProviderCache).where(IntelProviderCache.case_id == case.id))
    ).scalar_one()
    cache.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db.commit()
    await intel_service.configure_provider(
        db, ADMIN, "malwarebazaar", enabled=False, terms_accepted=False
    )

    stale = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=False,
        consent_reference=None,
    )
    assert stale.status == "stale"
    assert stale.stale is True
    assert stale.cache_hit is True
    assert stale.summary["family"] == "FixtureFamily"

    purged = await intel_service.purge_cache(db, ADMIN, case.id, "phase 14 test purge")
    assert purged == 1
    disabled = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=False,
        consent_reference=None,
    )
    assert disabled.status == "disabled"
    assert disabled.cache_hit is False


async def test_a_rate_limited_lookup_is_not_a_miss_and_records_http_status(db, case) -> None:
    await _enable_provider(db)
    result = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=True,
        consent_reference="consent-ticket-rate-limit",
        transport=httpx.MockTransport(lambda request: httpx.Response(429)),
    )
    assert result.status == "rate_limited"
    assert result.cache_hit is False
    assert result.stale is False

    row = (
        await db.execute(select(IntelProviderQuery).where(IntelProviderQuery.case_id == case.id))
    ).scalar_one()
    assert row.status == "rate_limited"
    assert row.http_status == 429
    assert row.consent_recorded is True


async def test_consent_and_an_encryption_key_are_required_before_a_request(
    db, case, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _enable_provider(db)
    with pytest.raises(ServiceError, match="consent"):
        await intel_service.lookup(
            db,
            ADMIN,
            case.id,
            provider="malwarebazaar",
            query_type="sha256",
            value=SHA256,
            consent=False,
            consent_reference=None,
        )

    def should_not_run(request: httpx.Request) -> httpx.Response:
        raise AssertionError("a request must not leave the process without a cache key")

    monkeypatch.delenv("INTEL_CACHE_ENCRYPTION_KEY", raising=False)
    with pytest.raises(IntelEncryptionError):
        await intel_service.lookup(
            db,
            ADMIN,
            case.id,
            provider="malwarebazaar",
            query_type="sha256",
            value=SHA256,
            consent=True,
            consent_reference="consent-ticket-001",
            transport=httpx.MockTransport(should_not_run),
        )


async def test_a_disabled_provider_is_never_contacted(db, case) -> None:
    await _ensure_provider(db, "malwarebazaar")

    def should_not_run(request: httpx.Request) -> httpx.Response:
        raise AssertionError("a disabled provider must not be contacted")

    result = await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=True,
        consent_reference="consent-ticket-001",
        transport=httpx.MockTransport(should_not_run),
    )
    assert result.status == "disabled"
    assert result.cache_hit is False
    assert result.stale is False


async def test_export_and_history_do_not_reveal_the_raw_value(db, case) -> None:
    await _enable_provider(db)
    await intel_service.lookup(
        db,
        ADMIN,
        case.id,
        provider="malwarebazaar",
        query_type="sha256",
        value=SHA256,
        consent=True,
        consent_reference="consent-ticket-001",
        transport=_malwarebazaar_transport(SHA256),
    )
    total, history = await intel_service.lookup_history(db, ADMIN, case.id)
    assert total == 1
    assert SHA256 not in json.dumps(
        [
            {
                "digest": item.query_value_digest,
                "source": item.source_record,
                "error": item.error_detail,
            }
            for item in history
        ]
    )

    exported = await intel_service.build_export(db, ADMIN, case.id)
    encoded = json.dumps(exported, default=str)
    assert SHA256 not in encoded
    assert "ciphertext" not in encoded
    assert exported["provider_queries"][0]["query_value_digest"] == indicator_digest(
        "artifact_hash", SHA256
    )


# --- YARA packs -------------------------------------------------------------


async def test_yara_packs_are_versioned_idempotent_and_single_active(db) -> None:
    with pytest.raises(OperationNotPermittedError):
        await intel_yara_service.create_pack(
            db,
            ANALYST,
            name="n",
            version="1",
            source="s",
            license="l",
            rules_text="rule a { condition: true }",
        )

    first = await intel_yara_service.create_pack(
        db,
        ADMIN,
        name="pack one",
        version="2026.01",
        source="fixture",
        license="test-only",
        rules_text="rule one : test { condition: true }",
    )
    assert first.created is True
    same = await intel_yara_service.create_pack(
        db,
        ADMIN,
        name="pack one renamed",
        version="2026.02",
        source="fixture",
        license="test-only",
        rules_text="rule one : test { condition: true }",
    )
    assert same.created is False
    assert same.pack.id == first.pack.id

    second = await intel_yara_service.create_pack(
        db,
        ADMIN,
        name="pack two",
        version="2026.02",
        source="fixture",
        license="test-only",
        rules_text="rule two : test { condition: true }",
    )
    activated = await intel_yara_service.activate_pack(db, ADMIN, second.pack.pack_id)
    assert activated.status == "active"
    await db.refresh(first.pack)
    assert first.pack.status == "inactive"

    active = await intel_yara_service.active_pack(db)
    assert active is not None and active.id == second.pack.id
    detail = await intel_yara_service.get_pack(db, second.pack.pack_id)
    assert detail.rules_text == "rule two : test { condition: true }"

    with pytest.raises(ResourceNotFoundError):
        await intel_yara_service.get_pack(db, "yara_missing")

    total, packs = await intel_yara_service.list_packs(db)
    assert total == 2
    assert len(packs) == 2


@pytest.mark.parametrize(
    "rules",
    [
        "",
        "   ",
        "rule a { condition: true }\x00",
        "not valid yara source",
        "rule a { condition: true } \ud800",
    ],
)
async def test_invalid_yara_source_is_refused(rules: str) -> None:
    with pytest.raises(ServiceError):
        intel_yara_service.validate_rules(rules)


# --- retention and tombstones ----------------------------------------------


async def test_retention_preview_is_admin_only_and_never_deletes(db, case) -> None:
    case.deleted_at = datetime.now(UTC) - timedelta(days=10)
    case.retention_policy = "1d"
    await db.commit()

    with pytest.raises(OperationNotPermittedError):
        await retention_service.preview_retention(db, ANALYST)

    preview = await retention_service.preview_retention(db, ADMIN)
    assert [candidate.case_id for candidate in preview.candidates] == [case.id]
    assert await db.get(Case, case.id) is not None


async def test_retention_deletes_and_a_restore_cannot_resurrect(db, case, tmp_path: Path) -> None:
    case.deleted_at = datetime.now(UTC) - timedelta(days=10)
    case.retention_policy = "1d"
    await db.commit()

    backup = await backup_service.create_backup(db, case.id, tmp_path, get_artifact_store())
    result = await retention_service.run_retention(
        db, ADMIN, get_artifact_store(), now=datetime.now(UTC)
    )
    assert result.deleted_case_ids == (case.id,)
    assert await db.get(Case, case.id) is None

    tombstone = (
        await db.execute(
            select(DataTombstone).where(
                DataTombstone.object_type == "case",
                DataTombstone.object_id == str(case.id),
            )
        )
    ).scalar_one()
    assert tombstone.reason.startswith("retention policy")

    with pytest.raises(backup_service.TombstonedRestoreError):
        await backup_service.restore_backup(db, tmp_path, backup.backup_id, get_artifact_store())


# --- HTTP boundary ----------------------------------------------------------

ADMIN_HEADERS = {"X-API-Key": "phase14-admin-key"}
ANALYST_HEADERS = {"X-API-Key": "phase14-analyst-key"}


@pytest.fixture(autouse=True)
def phase14_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "API_KEYS", "phase14-admin:phase14-admin-key,phase14-analyst:phase14-analyst-key"
    )
    monkeypatch.setenv("API_KEY_ROLES", "phase14-admin=admin,phase14-analyst=analyst")
    monkeypatch.setenv("WORKER_API_TOKEN", "phase14-worker-token")


async def test_the_snapshot_api_imports_lists_and_activates(client) -> None:
    response = await client.post(
        "/api/v1/intel/snapshots/import",
        headers=ADMIN_HEADERS,
        files={"file": ("bundle.json", STIX_BUNDLE, "application/json")},
        data={
            "name": "api fixture",
            "source": "fixture",
            "source_version": "1.0",
            "license": "test-only",
            "redistribution_notes": "synthetic fixture",
            "activate": "true",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    snapshot_id = body["snapshot"]["snapshot_id"]
    assert body["created"] is True
    assert body["snapshot"]["active"] is True

    active = await client.get("/api/v1/intel/snapshots/active", headers=ADMIN_HEADERS)
    assert active.status_code == 200
    assert active.json()["snapshot_id"] == snapshot_id

    listing = await client.get("/api/v1/intel/snapshots", headers=ADMIN_HEADERS)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    indicators = await client.get(
        f"/api/v1/intel/snapshots/{snapshot_id}/indicators",
        headers=ADMIN_HEADERS,
    )
    assert indicators.status_code == 200
    assert indicators.json()["total"] == 3

    denied = await client.post(
        "/api/v1/intel/snapshots/import",
        headers=ANALYST_HEADERS,
        files={"file": ("bundle.json", STIX_BUNDLE, "application/json")},
        data={
            "name": "api fixture",
            "source": "fixture",
            "source_version": "1.0",
            "license": "test-only",
            "redistribution_notes": "synthetic fixture",
            "activate": "true",
        },
    )
    assert denied.status_code == 403


async def test_the_yara_pack_api_and_internal_worker_delivery(client) -> None:
    created = await client.post(
        "/api/v1/intel/yara/packs",
        headers=ADMIN_HEADERS,
        json={
            "name": "api pack",
            "version": "1.0",
            "source": "fixture",
            "license": "test-only",
            "rules_text": "rule api_rule { condition: true }\n",
        },
    )
    assert created.status_code == 201, created.text
    pack_id = created.json()["pack"]["pack_id"]
    assert created.json()["created"] is True

    activated = await client.post(
        f"/api/v1/intel/yara/packs/{pack_id}/activate", headers=ADMIN_HEADERS
    )
    assert activated.status_code == 200
    assert activated.json()["status"] == "active"

    delivered = await client.get(
        "/api/v1/internal/worker/intel/yara-pack",
        headers={"X-Worker-Token": "phase14-worker-token"},
    )
    assert delivered.status_code == 200
    assert delivered.json()["pack_id"] == pack_id
    assert delivered.json()["rules_text"] == "rule api_rule { condition: true }\n"

    missing_token = await client.get("/api/v1/internal/worker/intel/yara-pack")
    assert missing_token.status_code == 401

    detail = await client.get(f"/api/v1/intel/yara/packs/{pack_id}", headers=ADMIN_HEADERS)
    assert detail.status_code == 200
    assert detail.json()["rules_text"].startswith("rule api_rule")

    packs = await client.get("/api/v1/intel/yara/packs", headers=ADMIN_HEADERS)
    assert packs.status_code == 200
    assert packs.json()["total"] == 1


async def test_retention_preview_and_run_are_admin_only(client, db, case) -> None:
    case.deleted_at = datetime.now(UTC) - timedelta(days=10)
    case.retention_policy = "1d"
    await db.commit()

    denied = await client.get("/api/v1/retention/preview", headers=ANALYST_HEADERS)
    assert denied.status_code == 403

    preview = await client.get("/api/v1/retention/preview", headers=ADMIN_HEADERS)
    assert preview.status_code == 200
    assert preview.json()["candidates"][0]["case_id"] == str(case.id)

    run = await client.post("/api/v1/retention/run", headers=ADMIN_HEADERS)
    assert run.status_code == 200, run.text
    assert run.json()["deleted_case_ids"] == [str(case.id)]


async def test_the_lookup_api_requires_consent(client, db, case) -> None:
    await _enable_provider(db)
    response = await client.post(
        f"/api/v1/cases/{case.id}/intel/lookup",
        headers=ADMIN_HEADERS,
        json={
            "provider": "malwarebazaar",
            "query_type": "sha256",
            "value": SHA256,
            "consent": False,
        },
    )
    assert response.status_code == 403


async def test_provider_availability_includes_the_cache_key(
    client, db, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _enable_provider(db)
    available = await client.get("/api/v1/intel/providers", headers=ADMIN_HEADERS)
    assert available.status_code == 200
    assert available.json()["items"][0]["available"] is True

    monkeypatch.delenv("INTEL_CACHE_ENCRYPTION_KEY", raising=False)
    unavailable = await client.get("/api/v1/intel/providers", headers=ADMIN_HEADERS)
    assert unavailable.status_code == 200
    assert unavailable.json()["items"][0]["available"] is False
    assert unavailable.json()["items"][0]["credential_configured"] is True
