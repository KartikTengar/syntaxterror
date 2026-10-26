"""One OpenAI-compatible provider for every configured endpoint (ADR-023).

Ollama, OpenRouter, NVIDIA NIM, Groq and a generic OpenAI-compatible endpoint
all speak the same chat-completions dialect. This module is the single client
for that dialect; the factory decides *which* endpoint and model it is given.

The rules that matter are enforced here rather than trusted to a model:

* the endpoint was validated before a client was built;
* the prompt is bounded before a request is sent;
* a JSON-mode response is parsed in the order ``content`` then
  ``reasoning_content`` (Nemotron-style thinking models), then fenced text;
* an empty assistant message under ``response_format`` is retried once
  *without* it — the provider is allowed to not support JSON mode;
* a failed schema is repaired by exactly one deterministic call that carries
  no thinking/reasoning extension and a bounded output budget;
* every exception becomes one stable :class:`AIErrorCode`, and its message is
  sanitized before it leaves this module.

Streaming and background jobs are deliberately absent from this pass.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import openai
from openai import AsyncOpenAI

from droidtrace.services.ai.provider import (
    AIErrorCode,
    AIProviderConfig,
    AIProviderError,
    sanitize_ai_message,
)

#: A repair is a compact correction, not a second analysis. The reference
#: implementation learned this the expensive way with Nemotron: re-enabling
#: thinking during a repair turns a one-line fix into another long reasoning
#: generation.
REPAIR_MAX_TOKENS = 4096
HEALTH_PROMPT = "Reply with exactly: OK"
HEALTH_MAX_TOKENS = 16


def extract_json_text(message: Any) -> str:
    """Return the best JSON-bearing text in a chat message.

    Order matters: a normal answer lives in ``content``; a thinking model may
    put the useful object in ``reasoning_content`` instead. Fenced markdown is
    accepted because some endpoints ignore ``response_format``.
    """
    candidates: list[str] = []
    content = getattr(message, "content", None)
    if isinstance(content, str) and content.strip():
        candidates.append(content)
    reasoning = getattr(message, "reasoning_content", None)
    if reasoning is None:
        extra = getattr(message, "model_extra", None)
        if isinstance(extra, dict):
            reasoning = extra.get("reasoning_content") or extra.get("reasoning")
    if isinstance(reasoning, str) and reasoning.strip():
        candidates.append(reasoning)

    for candidate in candidates:
        text = _strip_fences(candidate)
        if _is_json_object(text):
            return text
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            inner = text[start : end + 1]
            if _is_json_object(inner):
                return inner
    return candidates[0] if candidates else ""


def _strip_fences(text: str) -> str:
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    stripped = stripped.strip("`").strip()
    if stripped.lower().startswith("json"):
        stripped = stripped[4:].strip()
    return stripped


def _is_json_object(text: str) -> bool:
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return False
    return isinstance(value, dict)


def _message_text(response: Any) -> str:
    try:
        choice = response.choices[0]
    except (AttributeError, IndexError, TypeError):
        raise AIProviderError.from_code(
            AIErrorCode.AI_INVALID_RESPONSE,
            "The model provider returned a response with no choices.",
        ) from None
    message = getattr(choice, "message", None)
    text = extract_json_text(message)
    if text.strip():
        return text
    return ""


def classify_provider_error(exc: BaseException) -> AIErrorCode:
    """Map an SDK/transport failure onto the stable vocabulary.

    Classification is intentionally narrow: an authentication failure is
    never retried as malformed JSON, and a rate limit is never reported as an
    invalid response.
    """
    if isinstance(exc, openai.APITimeoutError | httpx.TimeoutException):
        return AIErrorCode.AI_TIMEOUT
    if isinstance(exc, openai.AuthenticationError | openai.PermissionDeniedError):
        return AIErrorCode.AI_AUTH_ERROR
    if isinstance(exc, openai.RateLimitError):
        return AIErrorCode.AI_RATE_LIMITED
    if isinstance(exc, openai.NotFoundError):
        return AIErrorCode.AI_MODEL_UNAVAILABLE
    if isinstance(exc, openai.APIStatusError):
        message = sanitize_ai_message(str(getattr(exc, "message", "") or exc), limit=500).lower()
        if (
            "context length" in message
            or "too many tokens" in message
            or "maximum context" in message
        ):
            return AIErrorCode.AI_CONTEXT_TOO_LARGE
        if exc.status_code in {401, 403}:
            return AIErrorCode.AI_AUTH_ERROR
        if exc.status_code == 404:
            return AIErrorCode.AI_MODEL_UNAVAILABLE
        if exc.status_code == 429:
            return AIErrorCode.AI_RATE_LIMITED
        if exc.status_code >= 500:
            return AIErrorCode.AI_UNAVAILABLE
        return AIErrorCode.AI_INVALID_RESPONSE
    if isinstance(exc, openai.APIConnectionError | httpx.HTTPError):
        return AIErrorCode.AI_UNAVAILABLE
    if isinstance(exc, ValueError | TypeError | json.JSONDecodeError):
        return AIErrorCode.AI_INVALID_RESPONSE
    return AIErrorCode.AI_INTERNAL_ERROR


class GenericOpenAICompatibleProvider:
    """The one provider implementation, configured per endpoint."""

    def __init__(
        self,
        config: AIProviderConfig,
        *,
        client: AsyncOpenAI | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_prompt_chars: int = 240_000,
    ) -> None:
        self.config = config
        self.max_prompt_chars = max_prompt_chars
        if client is not None:
            self.client = client
            self._http_client = http_client
        else:
            # Redirects are refused: a validated public endpoint must not be
            # able to bounce the request to an unvalidated host.
            self._http_client = http_client or httpx.AsyncClient(
                timeout=config.timeout, follow_redirects=False
            )
            self.client = AsyncOpenAI(
                base_url=config.base_url,
                api_key=config.api_key or "not-required",
                timeout=config.timeout,
                max_retries=config.max_retries,
                http_client=self._http_client,
            )
        self._closed = False

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self.client.close()
        finally:
            if self._http_client is not None:
                try:
                    await self._http_client.aclose()
                except RuntimeError:
                    # The SDK already closed the shared client.
                    pass

    # ── introspection ────────────────────────────────────────────────

    @property
    def info(self) -> dict[str, object]:
        return self.config.public_summary()

    @property
    def name(self) -> str:
        return self.config.provider

    @property
    def model(self) -> str:
        return self.config.model

    # ── request construction ─────────────────────────────────────────

    def _extra_body(self, *, allow_extensions: bool = True) -> dict[str, Any] | None:
        """Build model-aware NVIDIA NIM fields.

        SecureMailScope's working NVIDIA adapter uses a different thinking
        field for MiniMax and Nemotron. Keep those protocol fields even for a
        repair call, but always disable thinking during repair so a short JSON
        correction cannot turn into another long reasoning run.
        """
        extra: dict[str, Any] = {}
        # SecureMailScope permits NVIDIA presets to be saved as a generic
        # OpenAI-compatible endpoint. Detect the official NIM host as well as
        # the legacy provider label, otherwise those presets miss the model-
        # specific fields and Nemotron can spend the whole answer on reasoning.
        is_nvidia = (
            self.config.provider == "nvidia"
            or self.config.host.lower() == "integrate.api.nvidia.com"
        )
        model = self.config.model.lower()
        is_minimax = is_nvidia and "minimax" in model
        is_nemotron = is_nvidia and "nemotron" in model
        is_muse_glimmer = is_nvidia and "muse-glimmer" in model

        if is_muse_glimmer:
            # SecureMailScope found this model can exhaust max_tokens in its
            # reasoning trace; keep JSON synthesis on the low reasoning path.
            if allow_extensions:
                extra["reasoning_effort"] = "low"
            return extra or None
        if is_minimax:
            configured_mode = (self.config.thinking_mode or "disabled").strip().lower()
            extra["chat_template_kwargs"] = {
                "thinking_mode": configured_mode if allow_extensions else "disabled"
            }
        elif is_nemotron:
            thinking_enabled = (
                allow_extensions
                and (self.config.thinking_mode or "disabled").strip().lower() == "enabled"
            )
            extra["chat_template_kwargs"] = {"enable_thinking": thinking_enabled}
            if thinking_enabled:
                extra["reasoning_budget"] = 4096
        elif allow_extensions and is_nvidia:
            # Match SecureMailScope's conservative default for ordinary NIM
            # models, without sending reasoning_effort to Nemotron or MiniMax.
            extra["reasoning_effort"] = self.config.reasoning_effort or "medium"
        elif allow_extensions and self.config.reasoning_effort:
            extra["reasoning_effort"] = self.config.reasoning_effort

        return extra or None

    def _check_prompt(self, system_prompt: str, user_prompt: str) -> None:
        size = len(system_prompt) + len(user_prompt)
        limit = min(self.max_prompt_chars, 240_000)
        if size > limit:
            raise AIProviderError.from_code(
                AIErrorCode.AI_CONTEXT_TOO_LARGE,
                f"The prompt is {size} characters, above the configured limit of {limit}.",
            )

    def _request_kwargs(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        response_format: bool,
        temperature: float = 0.0,
        top_p: float | None = None,
        max_tokens: int | None = None,
        allow_extensions: bool = True,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "stream": False,
        }
        if response_format:
            kwargs["response_format"] = {"type": "json_object"}
        if top_p is not None:
            kwargs["top_p"] = top_p
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens
        extra = self._extra_body(allow_extensions=allow_extensions)
        if extra:
            kwargs["extra_body"] = extra
        return kwargs

    async def _create(self, timeout: float, **kwargs: Any) -> Any:
        try:
            return await self.client.chat.completions.create(timeout=timeout, **kwargs)
        except Exception as exc:  # noqa: BLE001 - classified into a stable code
            code = classify_provider_error(exc)
            raise AIProviderError.from_code(code) from None

    async def _complete(
        self,
        system_prompt: str,
        user_prompt: str,
        timeout: float,
        *,
        response_format: bool,
        temperature: float = 0.0,
        top_p: float | None = None,
        max_tokens: int | None = None,
        allow_extensions: bool = True,
    ) -> str:
        self._check_prompt(system_prompt, user_prompt)
        kwargs = self._request_kwargs(
            system_prompt,
            user_prompt,
            response_format=response_format,
            temperature=temperature,
            top_p=top_p,
            max_tokens=max_tokens,
            allow_extensions=allow_extensions,
        )
        response = await self._create(timeout, **kwargs)
        text = _message_text(response)
        if text.strip():
            return text

        # A provider that does not implement JSON mode may answer with an
        # empty assistant message. One retry without response_format is
        # allowed; the prompt still asks for JSON, and the parser still
        # validates it. No other failure is treated this way.
        if response_format:
            retry = self._request_kwargs(
                system_prompt,
                user_prompt,
                response_format=False,
                temperature=temperature,
                top_p=top_p,
                max_tokens=max_tokens,
                allow_extensions=allow_extensions,
            )
            response = await self._create(timeout, **retry)
            text = _message_text(response)
            if text.strip():
                return text
        raise AIProviderError.from_code(
            AIErrorCode.AI_INVALID_RESPONSE,
            "The model provider returned an empty assistant message.",
        )

    async def generate(self, system_prompt: str, user_prompt: str, timeout: float) -> str:
        """Generate structured text. The caller validates the schema.

        NVIDIA assessments use a compact output budget like SecureMailScope's
        working NIM provider. This prevents an assessment request from
        generating an unbounded amount of prose before JSON validation.
        """
        return await self._complete(
            system_prompt,
            user_prompt,
            float(timeout),
            response_format=True,
            max_tokens=1024
            if self.config.provider == "nvidia"
            or self.config.host.lower() == "integrate.api.nvidia.com"
            else None,
        )

    async def generate_repair(self, system_prompt: str, user_prompt: str, timeout: float) -> str:
        """One deterministic repair call, with no thinking extension.

        Temperature 0, top_p 1, at most 4096 output tokens, and no
        ``extra_body``: a repair is not an invitation to reason.
        """
        return await self._complete(
            system_prompt,
            user_prompt,
            float(timeout),
            response_format=True,
            temperature=0.0,
            top_p=1.0,
            max_tokens=REPAIR_MAX_TOKENS,
            allow_extensions=False,
        )

    # ── health ───────────────────────────────────────────────────────

    async def probe_health(self, timeout: float) -> dict[str, Any]:
        """A bounded, case-free probe. It is never called from status.

        Connectivity, model availability and generation success are recorded
        separately. A provider that does not expose ``/models`` is not called
        unavailable when a generation probe succeeded.
        """
        started = time.monotonic()
        result: dict[str, Any] = {
            "provider": self.config.provider,
            "model": self.config.model,
            "host": self.config.host,
            "local_only": not self.config.external,
            "profile": self.config.profile,
            "connectivity_ok": False,
            "generation_ok": False,
            "model_available": False,
            "models_listing_supported": False,
            "models": [],
            "latency_ms": None,
            "status": "unavailable",
            "error_code": None,
            "message": None,
        }
        try:
            response = await self.client.chat.completions.create(
                model=self.config.model,
                messages=[{"role": "user", "content": HEALTH_PROMPT}],
                max_tokens=HEALTH_MAX_TOKENS,
                temperature=0.0,
                stream=False,
                timeout=timeout,
            )
            result["connectivity_ok"] = True
            text = ""
            try:
                text = (response.choices[0].message.content or "").strip()
            except (AttributeError, IndexError, TypeError):
                text = ""
            result["generation_ok"] = bool(text)
            result["model_available"] = bool(text)
            result["status"] = "available" if text else "invalid_response"
            if not text:
                result["error_code"] = AIErrorCode.AI_INVALID_RESPONSE.value
                result["message"] = "The provider answered but produced no text."
        except Exception as exc:  # noqa: BLE001 - classified below
            code = classify_provider_error(exc)
            # An endpoint that answered — even to refuse the credential or
            # to fail with a 5xx — is reachable. Only a transport failure
            # means nothing came back at all.
            result["connectivity_ok"] = isinstance(exc, openai.APIStatusError)
            result["error_code"] = code.value
            result["status"] = {
                AIErrorCode.AI_AUTH_ERROR: "auth_error",
                AIErrorCode.AI_RATE_LIMITED: "rate_limited",
                AIErrorCode.AI_MODEL_UNAVAILABLE: "model_unavailable",
                AIErrorCode.AI_TIMEOUT: "timeout",
                AIErrorCode.AI_UNAVAILABLE: "unavailable",
            }.get(code, "unavailable")
            result["message"] = sanitize_ai_message(
                AIProviderError.from_code(code).detail, limit=300
            )
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)

        # Best-effort capability discovery. It does not change the status: a
        # generation that worked is stronger evidence than a missing listing.
        try:
            models = await self.client.models.list(timeout=min(timeout, 5.0))
            identifiers = [getattr(item, "id", "") for item in getattr(models, "data", [])]
            result["models"] = [item for item in identifiers if item][:100]
            result["models_listing_supported"] = True
            if result["models"]:
                result["model_available"] = self.config.model in result["models"]
                if not result["model_available"] and result["generation_ok"]:
                    # Some gateways list only a subset. Generation remains
                    # the authority, and the mismatch is still reported.
                    result["status"] = "available"
        except Exception:  # noqa: BLE001 - a missing /models is a capability
            result["models_listing_supported"] = False
        return result


__all__ = [
    "GenericOpenAICompatibleProvider",
    "classify_provider_error",
    "extract_json_text",
    "HEALTH_PROMPT",
    "HEALTH_MAX_TOKENS",
    "REPAIR_MAX_TOKENS",
]
