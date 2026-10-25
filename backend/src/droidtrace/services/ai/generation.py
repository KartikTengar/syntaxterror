"""The one generate-then-validate path every AI feature uses (ADR-023).

The brief and the assessment are different products with different
validators, but the *shape* of the interaction with a model is the same, and
the shape is where the safety properties live:

1. generate once against a bounded prompt;
2. validate the response against the report it was allowed to read;
3. on a malformed shape only, repair **exactly once** with a deterministic,
   bounded correction call;
4. if the second attempt still fails, report the failure and store nothing.

A citation is never repaired: the model does not get to negotiate a finding
id. Anything that fails validation is *rejected* and kept as a refusal record,
never rewritten into something that looks supported.

This module also holds the small text utilities that every AI feature needs
for the same reason: bounded, de-controlled output, and a digest of what was
actually sent or received.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from typing import Any, Protocol, TypeVar

from droidtrace.core.logging import get_logger
from droidtrace.services.errors import ServiceError

logger = get_logger(__name__)

T = TypeVar("T")

#: A repair is a compact correction, not a second analysis. A model that is
#: allowed to think during a repair spends the answer budget re-deriving the
#: problem instead of fixing it.
REPAIR_MAX_TOKENS = 4096

#: How a citation is written inside a model's prose.
CITATION_PATTERN = re.compile(r"\[FINDING:([0-9A-Za-z_-]{8,64})\]")


def normalise_ref(value: Any) -> Any:
    """Normalise the *form* of a citation, never its identity.

    ``[FINDING:abc]`` and ``FINDING:abc`` become ``abc``. An id that is not
    in the report stays as it was written, so the validator can reject the
    claim: dropping it here would turn an unsupported claim into a supported
    one.
    """
    if not isinstance(value, str):
        return value
    text = value.strip()
    match = CITATION_PATTERN.fullmatch(text)
    if match:
        return match.group(1)
    if text.lower().startswith("finding:") and len(text) > 8:
        return text.split(":", 1)[1].strip()
    return text


class AIResponseRejectedError(ServiceError):
    """The model's response was not the structured object the contract requires.

    It is a 502: the caller's request was fine, the dependency's answer was
    not. The detail is safe to show and names what failed to validate.
    """

    status_code = 502


class SupportsGeneration(Protocol):
    """What the generate path needs from a provider."""

    async def generate(self, system_prompt: str, user_prompt: str, timeout: float) -> str:
        """Return the raw model response text."""
        ...


class SupportsRepair(SupportsGeneration, Protocol):
    """A provider that can also make the single bounded repair call."""

    async def generate_repair(self, system_prompt: str, user_prompt: str, timeout: float) -> str:
        """Return the repaired model response text."""
        ...


def sha256_text(data: str | bytes) -> str:
    """The digest of exactly what was sent or received."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def clean_text(value: Any, limit: int = 500) -> str:
    """Bound and de-control a string that came from an artifact-derived field."""
    text = str(value) if value is not None else ""
    text = text.replace("\x00", "")
    text = "".join(ch for ch in text if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


async def close_provider(provider: Any) -> None:
    """Release a provider client if it holds one. Never raises."""
    if provider is None:
        return
    close = getattr(provider, "aclose", None)
    if close is not None:
        await close()


async def generate_validated(
    provider: SupportsGeneration,
    *,
    system_prompt: str,
    user_prompt: str,
    timeout: float,
    validator: Callable[[str], T],
    repair_system_prompt: str,
    build_repair_user_prompt: Callable[[str], str],
    rejected_error: type[BaseException] = AIResponseRejectedError,
    context: Mapping[str, Any] | None = None,
) -> tuple[str, T]:
    """Generate once, validate, and repair at most one time.

    ``validator`` takes the raw response and returns the validated object, or
    raises ``rejected_error``. The raw response is returned alongside it so
    the caller can digest exactly what the model produced.

    Only a failure of ``rejected_error`` is repaired. A timeout, an auth
    failure or a rate limit is *not* a malformed document and is never
    retried as one: those propagate immediately as their own error.
    """
    raw_response = await provider.generate(system_prompt, user_prompt, timeout)
    try:
        return raw_response, validator(raw_response)
    except rejected_error as first_failure:
        repair = getattr(provider, "generate_repair", None) or provider.generate
        reason = getattr(first_failure, "detail", str(first_failure))
        logger.warning(
            "ai_response_repair_attempted",
            reason=reason,
            **dict(context or {}),
        )
        repaired = await repair(
            repair_system_prompt,
            build_repair_user_prompt(raw_response),
            timeout,
        )
        # The second failure is the one that is reported; the first is
        # already in the log. The caller audits and stores nothing.
        return repaired, validator(repaired)


__all__ = [
    "AIResponseRejectedError",
    "REPAIR_MAX_TOKENS",
    "SupportsGeneration",
    "SupportsRepair",
    "sha256_text",
    "clean_text",
    "normalise_ref",
    "CITATION_PATTERN",
    "close_provider",
    "generate_validated",
]
