"""The provider-neutral AI contract (ADR-023).

Every supported provider speaks the OpenAI chat-completions dialect, so the
implementation is one client with per-provider configuration rather than five
copies of the same request. This module holds the parts that are independent
of the transport:

* the stable, client-safe error vocabulary;
* redaction of credentials from every message that may reach a client or a
  log;
* base-URL validation (metadata endpoints, plaintext remote endpoints and
  non-local "local" providers are refused);
* resolution of the environment configuration into one explicit provider.

Nothing here reads a case, writes a table or contacts a provider.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse

from droidtrace.core.config import Settings, _read_secret_file, get_settings
from droidtrace.services.errors import ServiceError


class AIErrorCode(str, Enum):
    """The stable AI failure vocabulary.

    These are finer-grained than the API's own error codes and are returned
    beside them as ``provider_code``. A code never changes meaning.
    """

    AI_TIMEOUT = "AI_TIMEOUT"
    AI_UNAVAILABLE = "AI_UNAVAILABLE"
    AI_AUTH_ERROR = "AI_AUTH_ERROR"
    AI_RATE_LIMITED = "AI_RATE_LIMITED"
    AI_MODEL_UNAVAILABLE = "AI_MODEL_UNAVAILABLE"
    AI_INVALID_RESPONSE = "AI_INVALID_RESPONSE"
    AI_CONTEXT_TOO_LARGE = "AI_CONTEXT_TOO_LARGE"
    AI_INTERNAL_ERROR = "AI_INTERNAL_ERROR"


AI_ERROR_MESSAGES: dict[AIErrorCode, str] = {
    AIErrorCode.AI_TIMEOUT: (
        "The model provider did not answer before the configured deadline. "
        "The request was not completed and no result was stored."
    ),
    AIErrorCode.AI_UNAVAILABLE: (
        "The model provider could not be reached. No result was produced. "
        "Check the endpoint and network policy, then retry."
    ),
    AIErrorCode.AI_AUTH_ERROR: (
        "The model provider refused the configured credential. No result was "
        "produced; the credential is not shown here."
    ),
    AIErrorCode.AI_RATE_LIMITED: (
        "The model provider rate-limited this deployment. No result was "
        "produced; retry after the provider's interval."
    ),
    AIErrorCode.AI_MODEL_UNAVAILABLE: (
        "The configured model is not available at the provider endpoint. No " "result was produced."
    ),
    AIErrorCode.AI_INVALID_RESPONSE: (
        "The model provider returned a response that is not the structured "
        "object this feature requires. No result was stored."
    ),
    AIErrorCode.AI_CONTEXT_TOO_LARGE: (
        "The bounded context exceeds the provider's or this deployment's "
        "limit. No request was sent; reduce the context bounds."
    ),
    AIErrorCode.AI_INTERNAL_ERROR: (
        "The AI request failed inside this deployment. No result was stored; "
        "the operator detail is in the log."
    ),
}


#: Status and retry semantics for each code. A failure is never retried as a
#: different kind of failure: a bad credential is not malformed JSON.
_ERROR_STATUS: dict[AIErrorCode, tuple[int, bool]] = {
    AIErrorCode.AI_TIMEOUT: (502, True),
    AIErrorCode.AI_UNAVAILABLE: (503, True),
    AIErrorCode.AI_AUTH_ERROR: (503, False),
    AIErrorCode.AI_RATE_LIMITED: (429, True),
    AIErrorCode.AI_MODEL_UNAVAILABLE: (503, False),
    AIErrorCode.AI_INVALID_RESPONSE: (502, False),
    AIErrorCode.AI_CONTEXT_TOO_LARGE: (413, False),
    AIErrorCode.AI_INTERNAL_ERROR: (502, False),
}


#: Redaction rules, ordered from the widest credential context to a bare
#: token. The replacement is a fixed marker: a rule that kept the matched
#: token and appended "[REDACTED]" would still leak the credential.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization)\s*[:=]\s*"
            r"(?:(?:bearer|basic|digest|negotiate)\s+)?[^\s,;]+"
        ),
        r"\1 [REDACTED]",
    ),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (
        re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|secret)\s*[=:]\s*[^\s,;]+"),
        r"\1 [REDACTED]",
    ),
)


def sanitize_ai_message(message: str | None, limit: int = 300) -> str:
    """Bound and redact a provider message before it is logged or returned.

    A provider error may quote the request headers or the configured key.
    Neither a client nor a log line is an acceptable place for that, so the
    redaction happens here, at the one boundary every provider message passes.
    Every rule replaces the credential itself; none appends a marker beside a
    token it did not remove.
    """
    text = str(message or "").strip()
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = text.replace("\x00", "")
    text = "".join(ch for ch in text if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


class AIDisabledError(ServiceError):
    """AI generation is disabled or not configured for this deployment."""

    status_code = 409


class AIConsentRequiredError(ServiceError):
    """A non-local provider was requested without explicit consent."""

    status_code = 400


class AIConfigurationError(ServiceError):
    """The configured provider cannot be used safely or completely."""

    status_code = 409


class AIProviderError(ServiceError):
    """A provider call failed. The message is safe to show a client."""

    status_code = 502

    def __init__(
        self,
        detail: str,
        *,
        code: AIErrorCode | None = None,
        status_code: int | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(sanitize_ai_message(detail, limit=500))
        self.code = code
        self.provider_code = code.value if code is not None else None
        if status_code is not None:
            self.status_code = status_code
        elif code is not None:
            self.status_code = _ERROR_STATUS[code][0]
        self.retryable = (
            retryable if retryable is not None else _ERROR_STATUS[code][1] if code else False
        )

    @classmethod
    def from_code(cls, code: AIErrorCode, detail: str | None = None) -> AIProviderError:
        return cls(detail or AI_ERROR_MESSAGES[code], code=code)


#: Canonical providers. ``openai`` and its variants are legacy aliases for
#: the generic OpenAI-compatible endpoint.
PROVIDERS = ("ollama", "openai_compatible", "openrouter", "nvidia", "groq")
_ALIASES = {
    "openai": "openai_compatible",
    "openai-compatible": "openai_compatible",
    "openai_compatible": "openai_compatible",
    "external": "openai_compatible",
}
_VENDOR_PRESETS = {
    "openrouter": "https://openrouter.ai/api/v1",
    "nvidia": "https://integrate.api.nvidia.com/v1",
    "groq": "https://api.groq.com/openai/v1",
}
#: A private-network exception is allowed only for endpoints that are
#: explicitly local/self-hosted. A public vendor endpoint on a private
#: address is a misconfiguration, not a feature.
_LOCAL_CAPABLE = {"ollama", "openai_compatible"}

_BLOCKED_HOSTS = {
    "169.254.169.254",
    "metadata",
    "metadata.google.internal",
    "metadata.azure.com",
    "instance-data",
    "instance-data.ec2.internal",
}


def normalise_provider_name(name: str | None) -> str:
    text = (name or "").strip().lower()
    return _ALIASES.get(text, text)


def is_local_host(host: str | None) -> bool:
    """A host that does not leave the machine or the private deployment."""
    if not host:
        return False
    host = host.lower().strip("[]")
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # A single-label name is a Docker service on the internal network;
        # a dotted name is external unless it is loopback.
        return "." not in host and ":" not in host
    return address.is_loopback or address.is_private


def validate_base_url(provider: str, base_url: str) -> str:
    """Validate a provider endpoint before any request is made.

    The checks are deliberately about *where the request can go*, not about
    whether the address looks tidy:

    * only ``http`` and ``https`` are accepted;
    * credentials in the URL, a query or a fragment are refused;
    * cloud metadata endpoints and link-local addresses are refused;
    * plaintext ``http`` is accepted only for a local/private endpoint;
    * a public vendor provider may not be pointed at a private address.
    """
    text = (base_url or "").strip()
    if not text:
        raise AIConfigurationError("No base URL is configured for the selected AI provider.")
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"}:
        raise AIConfigurationError("The AI provider base URL must use http or https.")
    if parsed.username or parsed.password:
        raise AIConfigurationError("The AI provider base URL must not contain credentials.")
    if parsed.query or parsed.fragment:
        raise AIConfigurationError("The AI provider base URL must not contain a query or fragment.")
    host = (parsed.hostname or "").lower().strip("[]")
    if not host:
        raise AIConfigurationError("The AI provider base URL has no host.")
    if host in _BLOCKED_HOSTS or host.endswith(".metadata.google.internal"):
        raise AIConfigurationError("The AI provider base URL points at a metadata service.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (
        address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise AIConfigurationError("The AI provider base URL is not a routable endpoint.")

    local = is_local_host(host)
    if parsed.scheme == "http" and not local:
        raise AIConfigurationError(
            "A non-local AI provider must use https; plaintext http is allowed only "
            "for a local or private endpoint."
        )
    if provider not in _LOCAL_CAPABLE and local:
        raise AIConfigurationError(
            "The selected vendor provider must use a public https endpoint. "
            "Use openai_compatible for a self-hosted endpoint."
        )
    if provider == "ollama" and not local:
        raise AIConfigurationError(
            "The local Ollama provider is configured with a non-local address. "
            "External transfer requires the external provider and explicit consent."
        )
    return text.rstrip("/")


@dataclass(frozen=True)
class AIProviderConfig:
    """One resolved provider. It never carries a URL with a credential."""

    provider: str
    model: str
    base_url: str
    api_key: str = field(repr=False)
    timeout: float = 60.0
    max_retries: int = 1
    external: bool = False
    profile: str = "fast"
    reasoning_effort: str = ""
    thinking_mode: str = ""
    max_prompt_chars: int = 240_000

    @property
    def host(self) -> str:
        return urlparse(self.base_url).hostname or ""

    @property
    def identity(self) -> str:
        """A cache key that contains no credential."""
        return f"{self.provider}|{self.model}|{self.base_url}|{self.profile}"

    def public_summary(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "model": self.model,
            "host": self.host,
            "local_only": not self.external,
            "external": self.external,
            "profile": self.profile,
        }


def _secret(value: str, path: str | None, fallback: str = "") -> str:
    return _read_secret_file(path, value or fallback).strip()


def _profile_settings(settings: Settings, profile: str) -> tuple[str, str, int]:
    if profile == "full":
        return (
            settings.AI_QUALITY_PROVIDER,
            settings.AI_QUALITY_MODEL,
            settings.AI_QUALITY_TIMEOUT_SECONDS,
        )
    return (settings.AI_FAST_PROVIDER, settings.AI_FAST_MODEL, settings.AI_FAST_TIMEOUT_SECONDS)


def resolve_ai_config(
    settings: Settings | None = None, *, profile: str | None = None
) -> AIProviderConfig:
    """Resolve the environment into one provider, or explain why it cannot.

    Resolution never falls back from one provider to another. A missing model
    or key on the selected provider is an explicit configuration error.
    """
    settings = settings or get_settings()
    mode = (profile or settings.AI_MODE or "fast").strip().lower()
    if mode not in {"fast", "full"}:
        raise AIConfigurationError("AI_MODE must be 'fast' or 'full'.")
    profile_provider, profile_model, profile_timeout = _profile_settings(settings, mode)
    raw_provider = (profile_provider or settings.AI_PROVIDER or "").strip()
    provider = normalise_provider_name(raw_provider)
    if provider in {"", "disabled"}:
        raise AIDisabledError("No AI provider is configured (AI_PROVIDER is empty or disabled).")
    if provider not in PROVIDERS:
        raise AIConfigurationError(f"Unknown AI provider: {provider}.")

    # ``openai`` / ``openai-compatible`` / ``external`` were the Phase 13
    # spelling of "an external OpenAI-compatible endpoint". They remain
    # external even when the configured address happens to be local: a
    # deployment that used the legacy spelling asked for the external path.
    legacy = provider == "openai_compatible" and raw_provider.lower() in {
        "openai",
        "openai-compatible",
        "external",
    }

    if provider == "ollama":
        base_url = (
            settings.OLLAMA_BASE_URL or settings.AI_PROVIDER_BASE_URL or "http://127.0.0.1:11434"
        )
        # Ollama exposes the OpenAI-compatible surface under /v1. The native
        # /api endpoint is not used: one implementation, one dialect.
        parsed = urlparse(base_url)
        path = (parsed.path or "").rstrip("/")
        if not path:
            base_url = base_url.rstrip("/") + "/v1"
        model = profile_model or settings.OLLAMA_MODEL or settings.AI_PROVIDER_MODEL
        api_key = _secret(
            settings.OLLAMA_API_KEY or settings.AI_PROVIDER_API_KEY,
            settings.OLLAMA_API_KEY_FILE or settings.AI_PROVIDER_API_KEY_FILE,
            "ollama",
        )
    elif provider == "openai_compatible":
        base_url = settings.OPENAI_COMPATIBLE_BASE_URL or (
            settings.AI_PROVIDER_BASE_URL if legacy else ""
        )
        model = (
            profile_model
            or settings.OPENAI_COMPATIBLE_MODEL
            or (settings.AI_PROVIDER_MODEL if legacy else "")
        )
        api_key = _secret(
            settings.OPENAI_COMPATIBLE_API_KEY or (settings.AI_PROVIDER_API_KEY if legacy else ""),
            settings.OPENAI_COMPATIBLE_API_KEY_FILE
            or (settings.AI_PROVIDER_API_KEY_FILE if legacy else None),
        )
        if not base_url:
            raise AIConfigurationError(
                "OPENAI_COMPATIBLE_BASE_URL is not configured for the selected provider."
            )
        if not model:
            raise AIConfigurationError(
                "OPENAI_COMPATIBLE_MODEL is not configured for the selected provider."
            )
    else:
        base_url = (
            getattr(settings, f"{provider.upper()}_BASE_URL", "") or _VENDOR_PRESETS[provider]
        )
        model = profile_model or getattr(settings, f"{provider.upper()}_MODEL", "")
        api_key = _secret(
            getattr(settings, f"{provider.upper()}_API_KEY", ""),
            getattr(settings, f"{provider.upper()}_API_KEY_FILE", None),
        )
        if not model:
            raise AIConfigurationError(
                f"{provider.upper()}_MODEL is not configured for the selected provider."
            )
        if not api_key:
            raise AIConfigurationError(
                f"{provider.upper()}_API_KEY is not configured for the selected provider."
            )

    base_url = validate_base_url(provider, base_url)
    host = urlparse(base_url).hostname or ""
    external = legacy or not is_local_host(host)

    reasoning_effort = ""
    if settings.AI_REASONING_EFFORT.strip():
        effort = settings.AI_REASONING_EFFORT.strip().lower()
        if effort not in {"low", "medium", "high"}:
            raise AIConfigurationError("AI_REASONING_EFFORT must be low, medium or high.")
        # Only sent where the operator explicitly selected an endpoint that
        # understands the field; never to a local Ollama.
        if provider in {"openai_compatible", "nvidia"}:
            reasoning_effort = effort

    thinking_mode = ""
    if provider == "nvidia":
        thinking_mode = settings.NVIDIA_THINKING_MODE.strip().lower()
        if thinking_mode not in {"", "enabled", "disabled"}:
            raise AIConfigurationError(
                "NVIDIA_THINKING_MODE must be 'enabled', 'disabled' or empty."
            )

    return AIProviderConfig(
        provider=provider,
        model=model.strip(),
        base_url=base_url,
        api_key=api_key,
        timeout=float(profile_timeout or settings.AI_TIMEOUT_SECONDS),
        max_retries=max(0, min(settings.AI_MAX_RETRIES, 5)),
        external=external,
        profile=mode,
        reasoning_effort=reasoning_effort,
        thinking_mode=thinking_mode,
    )


def require_provider_authorization(
    config: AIProviderConfig,
    settings: Settings | None = None,
    *,
    consent: bool = False,
    consent_reference: str | None = None,
) -> None:
    """Enforce the external-call policy for *every* provider operation.

    A local endpoint needs no external-call switch or consent. Every non-local
    endpoint needs ``EXTERNAL_CALLS_ENABLED``, the AI provider switch, and a
    per-operation consent with a reference. A frontend checkbox cannot bypass
    this: the caller sends the flags, and this function is what accepts them.
    """
    settings = settings or get_settings()
    if not config.external:
        return
    if not settings.EXTERNAL_CALLS_ENABLED or not settings.AI_EXTERNAL_PROVIDER_ENABLED:
        raise AIDisabledError(
            "External AI transfer is not enabled in this deployment. "
            "It requires EXTERNAL_CALLS_ENABLED and AI_EXTERNAL_PROVIDER_ENABLED."
        )
    if not consent:
        raise AIConsentRequiredError(
            "This provider is not local. The operation requires explicit consent."
        )
    if not (consent_reference or "").strip():
        raise AIConsentRequiredError(
            "A non-local provider operation requires a consent reference for the audit trail."
        )


def provider_capability_issue(
    settings: Settings | None = None, *, profile: str | None = None
) -> tuple[AIProviderConfig | None, str | None]:
    """Resolve the provider for a status response, without raising.

    The status path must never contact a provider and must never pretend a
    broken configuration is usable, so the same resolver is used and its
    refusal is returned as the reason.
    """
    settings = settings or get_settings()
    if not settings.AI_BRIEF_ENABLED:
        return None, "AI generation is disabled in this deployment (AI_BRIEF_ENABLED=false)."
    try:
        return resolve_ai_config(settings, profile=profile), None
    except ServiceError as exc:
        return None, exc.detail


__all__ = [
    "AIErrorCode",
    "AI_ERROR_MESSAGES",
    "sanitize_ai_message",
    "AIDisabledError",
    "AIConsentRequiredError",
    "AIConfigurationError",
    "AIProviderError",
    "PROVIDERS",
    "AIProviderConfig",
    "normalise_provider_name",
    "is_local_host",
    "validate_base_url",
    "resolve_ai_config",
    "require_provider_authorization",
    "provider_capability_issue",
]
