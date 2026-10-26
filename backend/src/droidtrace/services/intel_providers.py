"""Fixed-endpoint threat-intelligence provider adapters (Phase 14).

Only two providers are supported, and only in the specific query shapes a
hash or indicator lookup needs. There is no URL supplied by the caller, no
redirect following, no file upload and no provider plug-in system: the
address is a constant in this module, which makes SSRF a code review rather
than an input-validation problem.

The adapters return a small, fixed summary. The full third-party response is
never retained: it can contain fields DroidTrace has no use for, and a
"cache" that stores everything is a data-retention problem wearing a cache's
clothes.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger

logger = get_logger(__name__)

MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_URL_LOOKUP = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_LOOKUP = "https://urlhaus-api.abuse.ch/v1/host/"

SUPPORTED_PROVIDERS = frozenset({"malwarebazaar", "urlhaus"})

#: Provider response-status vocabulary. A provider's unknown status is an
#: error, not a miss: we only call something "not known" when the provider
#: actually said so.
HIT = "hit"
MISS = "miss"
ERROR = "error"
RATE_LIMITED = "rate_limited"

_MALWAREBAZAAR_MISS = frozenset({"no_results", "hash_not_found"})
_URLHAUS_MISS = frozenset({"no_results", "not_found"})


class ProviderError(Exception):
    """A provider call could not produce a usable answer."""

    def __init__(
        self,
        detail: str,
        status: str = ERROR,
        *,
        http_status: int | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status = status
        self.http_status = http_status


@dataclass(frozen=True)
class ProviderAnswer:
    provider: str
    provider_version: str
    status: str
    summary: dict[str, Any] = field(default_factory=dict)
    source_record: dict[str, Any] = field(default_factory=dict)
    http_status: int | None = None

    @property
    def response_digest(self) -> str:
        material = json.dumps(
            {"summary": self.summary, "source_record": self.source_record},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _bounded_json(content: bytes, *, http_status: int | None = None) -> dict[str, Any]:
    try:
        document = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProviderError(
            "the provider response is not valid JSON", http_status=http_status
        ) from exc
    if not isinstance(document, dict):
        raise ProviderError("the provider response is not a JSON object", http_status=http_status)
    return document


async def _bounded_content(response: httpx.Response, max_bytes: int) -> bytes:
    """Read a streamed response without ever retaining an unbounded body."""
    declared = response.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > max_bytes:
                raise ProviderError(
                    "the provider response exceeds the configured limit",
                    http_status=response.status_code,
                )
        except ValueError:
            # A malformed Content-Length is not trustworthy; the byte count
            # below is the authority.
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise ProviderError(
                "the provider response exceeds the configured limit",
                http_status=response.status_code,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _clip(value: Any, limit: int = 512) -> str | None:
    if value is None:
        return None
    return str(value)[:limit]


def _string_list(value: Any, limit: int = 20, width: int = 256) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item)[:width] for item in value[:limit] if item is not None]


async def _post(
    url: str,
    data: dict[str, str],
    api_key: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[dict[str, Any], int]:
    settings = get_settings()
    timeout = httpx.Timeout(settings.INTEL_PROVIDER_TIMEOUT_SECONDS)
    headers = {"Auth-Key": api_key, "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        ) as client:
            async with client.stream("POST", url, data=data, headers=headers) as response:
                if response.status_code == 429:
                    raise ProviderError(
                        "the provider rate-limited this request",
                        RATE_LIMITED,
                        http_status=response.status_code,
                    )
                if response.status_code in {401, 403}:
                    raise ProviderError(
                        "the provider rejected the configured credential",
                        http_status=response.status_code,
                    )
                if response.status_code >= 400:
                    raise ProviderError(
                        f"the provider returned HTTP {response.status_code}",
                        http_status=response.status_code,
                    )
                content = await _bounded_content(
                    response, settings.INTEL_PROVIDER_MAX_RESPONSE_BYTES
                )
                http_status = response.status_code
    except httpx.TimeoutException as exc:
        raise ProviderError("the provider did not answer before the timeout", "error") from exc
    except httpx.HTTPError as exc:
        raise ProviderError("the provider could not be reached") from exc

    return _bounded_json(content, http_status=http_status), http_status


def _malwarebazaar_summary(
    document: dict[str, Any], sha256: str, http_status: int | None
) -> ProviderAnswer:
    query_status = str(document.get("query_status", "")).lower()
    if query_status in _MALWAREBAZAAR_MISS:
        return ProviderAnswer(
            provider="malwarebazaar",
            provider_version="api-v1",
            status=MISS,
            source_record={"query_status": query_status},
            http_status=http_status,
        )
    if query_status != "ok":
        raise ProviderError(
            f"MalwareBazaar returned an unrecognized query_status: {query_status[:64]!r}",
            http_status=http_status,
        )
    data = document.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise ProviderError(
            "MalwareBazaar returned success without a record", http_status=http_status
        )
    record = data[0]
    returned_hash = str(record.get("sha256_hash", "")).lower()
    if returned_hash != sha256:
        raise ProviderError(
            "MalwareBazaar returned a record for a different hash",
            http_status=http_status,
        )
    summary = {
        "sha256": returned_hash,
        "md5": _clip(record.get("md5_hash"), 64),
        "sha1": _clip(record.get("sha1_hash"), 64),
        "family": _clip(record.get("signature")),
        "file_name": _clip(record.get("file_name")),
        "file_type": _clip(record.get("file_type_mime")),
        "first_seen": _clip(record.get("first_seen"), 64),
        "last_seen": _clip(record.get("last_seen"), 64),
        "reporter": _clip(record.get("reporter")),
        "delivery_method": _clip(record.get("delivery_method")),
        "origin_country": _clip(record.get("origin_country"), 8),
        "tags": _string_list(record.get("tags")),
    }
    return ProviderAnswer(
        provider="malwarebazaar",
        provider_version="api-v1",
        status=HIT,
        summary=summary,
        source_record={"query_status": query_status},
        http_status=http_status,
    )


def _urlhaus_blacklists(value: Any) -> dict[str, str]:
    """Project the blacklist fields URLhaus actually returns.

    The current API uses ``spamhaus_dbl``; older responses and the original
    fake transport used ``spamhaus``. Keep the legacy key readable without
    pretending it is the current field name.
    """
    if not isinstance(value, dict):
        return {}
    projected: dict[str, str] = {}
    for key in ("spamhaus_dbl", "surbl", "spamhaus"):
        item = value.get(key)
        if item is not None:
            projected[key] = _clip(item, 64) or ""
    return projected


def _urlhaus_url_record(document: dict[str, Any]) -> dict[str, Any]:
    """Return the URL record from the current flat or legacy nested shape.

    The live URL endpoint returns the URL fields at the top level. The
    earlier implementation assumed they lived under ``url_info``, which the
    fake transport was written to match. Accept both so a live response is
    parsed instead of being rejected as schema drift.
    """
    info = document.get("url_info")
    if not isinstance(info, dict):
        return document
    merged = dict(info)
    for key in (
        "id",
        "urlhaus_reference",
        "url",
        "url_status",
        "host",
        "date_added",
        "last_online",
        "threat",
        "blacklists",
        "reporter",
        "larted",
        "takedown_time_seconds",
        "tags",
        "payloads",
    ):
        if key in document:
            merged[key] = document[key]
    return merged


def _urlhaus_summary(
    document: dict[str, Any], query_type: str, http_status: int | None
) -> ProviderAnswer:
    query_status = str(document.get("query_status", "")).lower()
    if query_status in _URLHAUS_MISS:
        return ProviderAnswer(
            provider="urlhaus",
            provider_version="api-v1",
            status=MISS,
            source_record={"query_status": query_status},
            http_status=http_status,
        )
    if query_status != "ok":
        raise ProviderError(
            f"URLhaus returned an unrecognized query_status: {query_status[:64]!r}",
            http_status=http_status,
        )

    summary: dict[str, Any]
    if query_type == "url":
        info = _urlhaus_url_record(document)
        if not isinstance(info.get("url"), str) or not info["url"]:
            raise ProviderError("URLhaus returned success without a URL", http_status=http_status)
        payloads = info.get("payloads")
        payload_hashes = []
        if isinstance(payloads, list):
            for payload in payloads[:10]:
                if isinstance(payload, dict):
                    payload_hashes.append(
                        {
                            "sha256": _clip(payload.get("response_sha256"), 64),
                            "file_type": _clip(payload.get("file_type"), 64),
                        }
                    )
        summary = {
            "url": _clip(info.get("url"), 2048),
            "url_status": _clip(info.get("url_status"), 32),
            "host": _clip(info.get("host"), 512),
            "date_added": _clip(info.get("date_added"), 64),
            "threat": _clip(info.get("threat")),
            "tags": _string_list(info.get("tags")),
            "reporter": _clip(info.get("reporter")),
            "blacklists": _urlhaus_blacklists(info.get("blacklists")),
            "payloads": payload_hashes,
            "urlhaus_reference": _clip(info.get("urlhaus_reference"), 512),
        }
    else:
        host = document.get("host")
        if not isinstance(host, str) or not host:
            raise ProviderError("URLhaus returned success without a host", http_status=http_status)
        urls = []
        raw_urls = document.get("urls")
        if isinstance(raw_urls, list):
            for item in raw_urls[:10]:
                if isinstance(item, dict):
                    urls.append(
                        {
                            "url": _clip(item.get("url"), 2048),
                            "url_status": _clip(item.get("url_status"), 32),
                            "date_added": _clip(item.get("date_added"), 64),
                            "threat": _clip(item.get("threat")),
                            "tags": _string_list(item.get("tags")),
                            "urlhaus_reference": _clip(item.get("urlhaus_reference"), 512),
                        }
                    )
        url_count = document.get("url_count")
        if isinstance(url_count, str) and url_count.isdigit():
            url_count = int(url_count)
        summary = {
            "host": _clip(host, 512),
            "url_count": url_count,
            "firstseen": _clip(document.get("firstseen"), 64),
            "blacklists": _urlhaus_blacklists(document.get("blacklists")),
            "urlhaus_reference": _clip(document.get("urlhaus_reference"), 512),
            "urls": urls,
        }
    return ProviderAnswer(
        provider="urlhaus",
        provider_version="api-v1",
        status=HIT,
        summary=summary,
        source_record={"query_status": query_status},
        http_status=http_status,
    )


async def query_provider(
    provider: str,
    query_type: str,
    canonical_value: str,
    api_key: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ProviderAnswer:
    """Query one supported provider with one canonical indicator value.

    ``transport`` exists for deterministic tests. Production code leaves it
    unset, so the fixed endpoint and TLS verification apply.
    """
    if provider not in SUPPORTED_PROVIDERS:
        raise ProviderError(f"provider {provider!r} is not supported")
    if not api_key:
        raise ProviderError(f"provider {provider!r} has no configured credential")

    if provider == "malwarebazaar":
        if query_type != "artifact_hash":
            raise ProviderError("MalwareBazaar supports SHA-256 hash lookups only")
        if len(canonical_value) != 64:
            raise ProviderError("MalwareBazaar requires a SHA-256 digest")
        document, http_status = await _post(
            MALWAREBAZAAR_URL,
            {"query": "get_info", "hash": canonical_value},
            api_key,
            transport=transport,
        )
        return _malwarebazaar_summary(document, canonical_value, http_status)

    if query_type == "url":
        document, http_status = await _post(
            URLHAUS_URL_LOOKUP, {"url": canonical_value}, api_key, transport=transport
        )
    elif query_type in {"domain", "ipv4"}:
        # URLhaus /v1/host/ accepts a hostname, domain, or IPv4 address.
        # It rejects IPv6 literals with ``invalid_host``; the service refuses
        # that query type from the provider metadata instead of mapping the
        # provider's format rejection to a fabricated "miss".
        document, http_status = await _post(
            URLHAUS_HOST_LOOKUP, {"host": canonical_value}, api_key, transport=transport
        )
    else:
        raise ProviderError("URLhaus supports URL, domain, and ipv4 lookups only")
    return _urlhaus_summary(document, query_type, http_status)


__all__ = [
    "HIT",
    "MALWAREBAZAAR_URL",
    "MISS",
    "RATE_LIMITED",
    "SUPPORTED_PROVIDERS",
    "URLHAUS_HOST_LOOKUP",
    "URLHAUS_URL_LOOKUP",
    "ProviderAnswer",
    "ProviderError",
    "query_provider",
]
