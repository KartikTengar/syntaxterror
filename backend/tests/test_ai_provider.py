"""Provider-level tests for the one OpenAI-compatible client (ADR-023).

These tests exercise the probe's *states*, not a model. The distinction they
pin down is the one a live endpoint first exposed: a server that answers with
401 has been reached, and reporting it as "could not connect" would tell an
operator to look at the network when the problem is a credential.

Nothing here opens a socket. The provider is handed a client that answers
from memory, so the assertions are about what the code concludes from each
class of failure.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import httpx
import openai
from droidtrace.services.ai.openai_compat import (
    GenericOpenAICompatibleProvider,
    classify_provider_error,
)
from droidtrace.services.ai.provider import (
    AIErrorCode,
    AIProviderConfig,
    AIProviderError,
    sanitize_ai_message,
)

CONFIG = AIProviderConfig(
    provider="ollama",
    model="llama3.1:8b",
    base_url="http://127.0.0.1:11434/v1",
    api_key="ollama",
    timeout=5.0,
)


def _request() -> httpx.Request:
    return httpx.Request("POST", "http://127.0.0.1:11434/v1/chat/completions")


def _response(status: int) -> httpx.Response:
    return httpx.Response(status, request=_request())


def _stub_client(
    *,
    create_error: BaseException | None = None,
    create_text: str = "OK",
    models_error: BaseException | None = None,
    models: list[str] | None = None,
):
    """A client whose answers are decided by the test. No network."""

    async def create(**_kwargs):
        if create_error is not None:
            raise create_error
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=create_text))]
        )

    async def list_models(**_kwargs):
        if models_error is not None:
            raise models_error
        return SimpleNamespace(
            data=[SimpleNamespace(id=identifier) for identifier in (models or [])]
        )

    return SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create)),
        models=SimpleNamespace(list=list_models),
    )


def _probe(client) -> dict:
    provider = GenericOpenAICompatibleProvider(CONFIG, client=client)
    return asyncio.run(provider.probe_health(timeout=5.0))


# ── NVIDIA model-specific request settings ──────────────────────────


def _nvidia_config(
    model: str,
    *,
    thinking_mode: str = "disabled",
    provider: str = "nvidia",
) -> AIProviderConfig:
    return AIProviderConfig(
        provider=provider,
        model=model,
        base_url="https://integrate.api.nvidia.com/v1",
        api_key="test-nvidia-key",
        timeout=30.0,
        thinking_mode=thinking_mode,
        reasoning_effort="medium",
        external=True,
    )


def test_nemotron_disables_thinking_even_when_the_repair_call_omits_extensions():
    provider = GenericOpenAICompatibleProvider(
        _nvidia_config("nvidia/nemotron-3.5-super-30b-a3b"),
        client=_stub_client(),
    )

    expected = {
        "chat_template_kwargs": {"enable_thinking": False},
    }
    assert provider._extra_body() == expected
    # Nemotron does not receive reasoning_effort. Repair still carries the
    # explicit disable-thinking setting, preventing another long reasoning run.
    assert provider._extra_body(allow_extensions=False) == expected
    request = provider._request_kwargs(
        "system",
        "user",
        response_format=True,
        max_tokens=4096,
        allow_extensions=False,
    )
    assert request["extra_body"] == expected
    assert request["max_tokens"] == 4096


def test_generic_openai_compatible_nvidia_endpoint_gets_nemotron_settings():
    # Settings-style presets in SecureMailScope use the generic provider label
    # while still targeting NVIDIA NIM.
    provider = GenericOpenAICompatibleProvider(
        _nvidia_config(
            "nvidia/nemotron-3.5-super-30b-a3b",
            provider="openai_compatible",
        ),
        client=_stub_client(),
    )

    assert provider._extra_body() == {
        "chat_template_kwargs": {"enable_thinking": False}
    }


def test_generic_nvidia_muse_glimmer_uses_low_reasoning_effort():
    provider = GenericOpenAICompatibleProvider(
        _nvidia_config("nvidia/muse-glimmer-30b-a3b", provider="openai_compatible"),
        client=_stub_client(),
    )

    assert provider._extra_body() == {"reasoning_effort": "low"}


def test_minimax_uses_thinking_mode_not_nemotron_enable_thinking():
    provider = GenericOpenAICompatibleProvider(
        _nvidia_config("minimaxai/minimax-m3", thinking_mode="enabled"),
        client=_stub_client(),
    )

    assert provider._extra_body() == {
        "chat_template_kwargs": {"thinking_mode": "enabled"}
    }
    assert provider._extra_body(allow_extensions=False) == {
        "chat_template_kwargs": {"thinking_mode": "disabled"}
    }


def test_nvidia_generation_caps_json_output_and_disables_nemotron_thinking():
    captured: list[dict[str, Any]] = []

    async def create(**kwargs):
        captured.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"statements":[]}'))]
        )

    client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    provider = GenericOpenAICompatibleProvider(
        _nvidia_config("nvidia/nemotron-3.5-super-30b-a3b"),
        client=client,
    )

    result = asyncio.run(provider.generate("system", "user", timeout=5.0))
    assert result == '{"statements":[]}'
    assert captured[0]["max_tokens"] == 1024
    assert captured[0]["extra_body"] == {
        "chat_template_kwargs": {"enable_thinking": False}
    }


# ── Connectivity is about answers, not success ───────────────────────


def test_a_credential_refusal_is_still_an_answer():
    error = openai.AuthenticationError("invalid api key", response=_response(401), body=None)
    result = _probe(_stub_client(create_error=error))

    assert result["connectivity_ok"] is True
    assert result["generation_ok"] is False
    assert result["status"] == "auth_error"
    assert result["error_code"] == "AI_AUTH_ERROR"
    assert result["latency_ms"] is not None


def test_a_server_failure_is_an_answer_too():
    error = openai.APIStatusError("upstream exploded", response=_response(500), body=None)
    result = _probe(_stub_client(create_error=error))

    assert result["connectivity_ok"] is True
    assert result["generation_ok"] is False
    assert result["error_code"] == "AI_UNAVAILABLE"


def test_an_unreachable_endpoint_is_not_an_answer():
    error = openai.APIConnectionError(request=_request())
    result = _probe(_stub_client(create_error=error))

    assert result["connectivity_ok"] is False
    assert result["generation_ok"] is False
    assert result["status"] == "unavailable"
    assert result["error_code"] == "AI_UNAVAILABLE"


def test_a_timeout_is_neither_an_answer_nor_a_generation():
    result = _probe(_stub_client(create_error=openai.APITimeoutError(request=_request())))

    assert result["connectivity_ok"] is False
    assert result["generation_ok"] is False
    assert result["error_code"] == "AI_TIMEOUT"


# ── The four states stay separate ────────────────────────────────────


def test_a_successful_probe_reports_all_four_states():
    result = _probe(_stub_client(models=["llama3.1:8b"]))

    assert result["connectivity_ok"] is True
    assert result["generation_ok"] is True
    assert result["model_available"] is True
    assert result["models_listing_supported"] is True
    assert result["status"] == "available"
    assert result["error_code"] is None


def test_a_missing_model_listing_does_not_undo_a_successful_generation():
    result = _probe(
        _stub_client(
            models_error=openai.APIStatusError("no such route", response=_response(404), body=None)
        )
    )

    assert result["generation_ok"] is True
    assert result["models_listing_supported"] is False
    # Generation is the stronger evidence, and the model did answer.
    assert result["model_available"] is True
    assert result["status"] == "available"


def test_a_reachable_endpoint_that_produced_nothing_is_not_healthy():
    result = _probe(_stub_client(create_text="   "))

    assert result["connectivity_ok"] is True
    assert result["generation_ok"] is False
    assert result["status"] == "invalid_response"
    assert result["error_code"] == "AI_INVALID_RESPONSE"
    assert result["message"] == "The provider answered but produced no text."


# ── Classification never blurs two failures ──────────────────────────


# ── Credentials never survive a provider message ─────────────────────


def test_sanitize_redacts_every_credential_form_without_keeping_the_token():
    secrets = {
        "sk-abcdefgh12345678": "sk-abcdefgh12345678",
        "nvapi-abcdefgh12345678": "nvapi-abcdefgh12345678",
        "gsk_abcdefgh12345678": "gsk_abcdefgh12345678",
        "Bearer abcdefgh12345678": "abcdefgh12345678",
        "Authorization: Bearer sk-abcdefgh12345678": "sk-abcdefgh12345678",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==": "dXNlcjpwYXNzd29yZA==",
        "Proxy-Authorization: Basic dXNlcjpwYXNz": "dXNlcjpwYXNz",
        "api_key=nvapi-abcdefgh12345678": "nvapi-abcdefgh12345678",
        "X-Api-Key: sk-abcdefgh12345678": "sk-abcdefgh12345678",
        "secret=hunter2hunter2": "hunter2hunter2",
    }
    for raw, secret in secrets.items():
        cleaned = sanitize_ai_message(raw)
        assert secret not in cleaned, (raw, cleaned)
        assert "[REDACTED]" in cleaned, (raw, cleaned)


def test_a_provider_error_exposes_a_redacted_detail():
    error = AIProviderError(
        "upstream refused Authorization: Basic dXNlcjpwYXNzd29yZA==",
        code=AIErrorCode.AI_AUTH_ERROR,
    )
    assert "dXNlcjpwYXNzd29yZA==" not in error.detail
    assert "[REDACTED]" in error.detail


def test_sanitize_bounds_and_removes_control_characters():
    cleaned = sanitize_ai_message("a\x00b" + "x" * 100, limit=20)
    assert "\x00" not in cleaned
    assert len(cleaned) == 20
    assert cleaned.endswith("…")


def test_classification_keeps_auth_rate_limit_and_timeout_distinct():
    assert (
        classify_provider_error(
            openai.AuthenticationError("no", response=_response(401), body=None)
        )
        is AIErrorCode.AI_AUTH_ERROR
    )
    assert (
        classify_provider_error(
            openai.RateLimitError("slow down", response=_response(429), body=None)
        )
        is AIErrorCode.AI_RATE_LIMITED
    )
    assert (
        classify_provider_error(openai.APITimeoutError(request=_request()))
        is AIErrorCode.AI_TIMEOUT
    )
    assert (
        classify_provider_error(openai.APIConnectionError(request=_request()))
        is AIErrorCode.AI_UNAVAILABLE
    )
    assert (
        classify_provider_error(
            openai.NotFoundError("no model", response=_response(404), body=None)
        )
        is AIErrorCode.AI_MODEL_UNAVAILABLE
    )
