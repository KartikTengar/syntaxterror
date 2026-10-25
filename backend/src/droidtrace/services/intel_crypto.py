"""Authenticated encryption for cached threat-intelligence responses.

Provider responses are cached, but the cache is not evidence and must not
become a plaintext copy of a third party's answer. Every cache row is sealed
with AES-256-GCM under a deployment key; the associated data binds the
ciphertext to the cache format so a token cannot be moved between contexts.

The key is supplied as a base64-encoded 32-byte value (directly or through a
Docker secret). A missing or malformed key is a configuration error: the
service refuses to cache rather than silently storing plaintext.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from droidtrace.core.config import get_settings
from droidtrace.services.errors import ServiceError

_FORMAT_VERSION = "v2"
_LEGACY_FORMAT_VERSION = "v1"
_ASSOCIATED_DATA = b"droidtrace-intel-cache-v2"
_LEGACY_ASSOCIATED_DATA = b"droidtrace-intel-cache-v1"
_NONCE_BYTES = 12


def _associated_data(context: str) -> bytes:
    """Bind the token to its cache row without putting secrets in the AAD."""
    return _ASSOCIATED_DATA + b"\x1f" + context.encode("utf-8")


class IntelEncryptionError(ServiceError):
    """The cache key is missing, malformed or the ciphertext was altered."""

    status_code = 503


def _decode_key(raw: str) -> bytes:
    try:
        key = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntelEncryptionError("The intelligence cache key is not valid base64.") from exc
    if len(key) != 32:
        raise IntelEncryptionError("The intelligence cache key must decode to exactly 32 bytes.")
    return key


def cache_cipher() -> AESGCM:
    """The configured cipher, or a configuration error."""
    settings = get_settings()
    raw = settings.INTEL_CACHE_ENCRYPTION_KEY
    if not raw:
        raise IntelEncryptionError(
            "External intelligence lookups require INTEL_CACHE_ENCRYPTION_KEY; "
            "responses are never cached in plaintext."
        )
    return AESGCM(_decode_key(raw))


def seal(payload: dict[str, Any], *, context: str = "") -> bytes:
    """Encrypt a JSON-serializable cache payload.

    ``context`` identifies the cache row the token belongs to. It is
    authenticated with the ciphertext, so a token moved to a different case,
    provider or query fails to decrypt instead of disclosing another answer.
    """
    cipher = cache_cipher()
    nonce = os.urandom(_NONCE_BYTES)
    plaintext = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    ciphertext = cipher.encrypt(nonce, plaintext, _associated_data(context))
    token = (
        _FORMAT_VERSION
        + "."
        + base64.b64encode(nonce).decode("ascii")
        + "."
        + base64.b64encode(ciphertext).decode("ascii")
    )
    return token.encode("ascii")


def unseal(token: bytes, *, context: str = "") -> dict[str, Any]:
    """Decrypt a cache payload, refusing an altered or relocated token."""
    cipher = cache_cipher()
    try:
        version, nonce_b64, ciphertext_b64 = token.decode("ascii").split(".", 2)
    except (UnicodeDecodeError, ValueError) as exc:
        raise IntelEncryptionError("The cached intelligence response is malformed.") from exc
    if version == _FORMAT_VERSION:
        associated_data = _associated_data(context)
    elif version == _LEGACY_FORMAT_VERSION:
        # Tokens written before context binding remain readable until their
        # TTL expires; the next write is bound to its row.
        associated_data = _LEGACY_ASSOCIATED_DATA
    else:
        raise IntelEncryptionError("The cached intelligence response has an unknown format.")
    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntelEncryptionError("The cached intelligence response is malformed.") from exc
    if len(nonce) != _NONCE_BYTES:
        raise IntelEncryptionError("The cached intelligence response is malformed.")
    try:
        plaintext = cipher.decrypt(nonce, ciphertext, associated_data)
    except (InvalidTag, ValueError) as exc:
        raise IntelEncryptionError(
            "The cached intelligence response failed authentication."
        ) from exc
    try:
        payload = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise IntelEncryptionError("The cached intelligence response is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise IntelEncryptionError("The cached intelligence response is not an object.")
    return payload


__all__ = [
    "IntelEncryptionError",
    "cache_cipher",
    "seal",
    "unseal",
]
