"""Provider construction and the cached health probe (ADR-023).

The factory is the only place that turns configuration into a client. A
provider is built per operation (and closed afterwards) so that a changed
setting never leaves a stale client behind.

Health is a *probe*, not a page-load: it requires the same external-call
authorization as generation for a non-local endpoint, it sends no case data,
and its result is cached briefly. ``GET /ai/status`` never calls this module's
network path; it resolves configuration and returns capability only.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any

from droidtrace.core.config import Settings, get_settings
from droidtrace.services.ai.openai_compat import GenericOpenAICompatibleProvider
from droidtrace.services.ai.provider import (
    AIDisabledError,
    AIProviderConfig,
    require_provider_authorization,
    resolve_ai_config,
)

#: A healthy result is reused long enough that a page action does not become a
#: provider bill; a failure is retried sooner so a recovered provider is seen.
HEALTH_CACHE_TTL_SECONDS = 30.0
HEALTH_ERROR_CACHE_TTL_SECONDS = 5.0

_health_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_health_lock = asyncio.Lock()


def build_provider(config: AIProviderConfig) -> GenericOpenAICompatibleProvider:
    return GenericOpenAICompatibleProvider(config, max_prompt_chars=config.max_prompt_chars)


def resolve_config(
    settings: Settings | None = None, *, profile: str | None = None
) -> AIProviderConfig:
    return resolve_ai_config(settings or get_settings(), profile=profile)


def invalidate_health_cache() -> None:
    """Drop the cached health snapshot (tests, configuration change)."""
    _health_cache.clear()


def _cache_ttl(payload: dict[str, Any], settings: Settings) -> float:
    if payload.get("status") == "available":
        return max(0.0, settings.AI_HEALTH_CACHE_SECONDS)
    return max(0.0, settings.AI_HEALTH_ERROR_CACHE_SECONDS)


async def probe_provider_health(
    *,
    settings: Settings | None = None,
    profile: str | None = None,
    consent: bool = False,
    consent_reference: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Probe the configured provider, with policy and a short-lived cache.

    A cached hit is still an authorized operation: authorization is checked
    *before* the cache is consulted, so a request without consent cannot read
    a health result that an authorized request produced.
    """
    settings = settings or get_settings()
    if not settings.AI_BRIEF_ENABLED:
        # A probe is a real network request. With the feature off there is
        # nothing to probe, and a page must not be able to start one.
        raise AIDisabledError(
            "AI generation is disabled in this deployment (AI_BRIEF_ENABLED=false)."
        )
    config = resolve_config(settings, profile=profile)
    require_provider_authorization(
        config,
        settings,
        consent=consent,
        consent_reference=consent_reference,
    )

    now = time.monotonic()
    async with _health_lock:
        cached = _health_cache.get(config.identity)
        if cached is not None and not force:
            checked_at, payload = cached
            if now - checked_at <= _cache_ttl(payload, settings):
                return {**payload, "cached": True}

        provider = build_provider(config)
        try:
            payload = await provider.probe_health(float(settings.AI_HEALTH_PROBE_TIMEOUT_SECONDS))
        finally:
            await provider.aclose()
        payload["checked_at"] = datetime.now(UTC).isoformat()
        payload["cached"] = False
        _health_cache[config.identity] = (time.monotonic(), payload)
        return payload


__all__ = [
    "HEALTH_CACHE_TTL_SECONDS",
    "HEALTH_ERROR_CACHE_TTL_SECONDS",
    "build_provider",
    "resolve_config",
    "invalidate_health_cache",
    "probe_provider_health",
]
