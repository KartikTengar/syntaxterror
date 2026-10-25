"""The provider-neutral AI service package (ADR-023)."""

from droidtrace.services.ai.provider import (
    AIConfigurationError,
    AIConsentRequiredError,
    AIDisabledError,
    AIErrorCode,
    AIProviderConfig,
    AIProviderError,
    is_local_host,
    normalise_provider_name,
    require_provider_authorization,
    resolve_ai_config,
    sanitize_ai_message,
    validate_base_url,
)

__all__ = [
    "AIErrorCode",
    "AIProviderConfig",
    "AIConfigurationError",
    "AIConsentRequiredError",
    "AIDisabledError",
    "AIProviderError",
    "is_local_host",
    "normalise_provider_name",
    "require_provider_authorization",
    "resolve_ai_config",
    "sanitize_ai_message",
    "validate_base_url",
]
