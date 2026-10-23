"""Detached, opt-in signatures for portable evidence packages (Phase 17).

The Phase 13 package remains the default and remains **unsigned**. This
module adds a separate sidecar signature so a holder of the package and the
sidecar can verify one narrow claim:

    the holder of the private key identified by ``key_id`` signed this exact
    package digest and manifest digest.

It does **not** establish that a package is an official DroidTrace export,
that the signer is authorized to speak for a deployment, or that the
underlying acquisition is authentic. Those claims require a trust-root and
key-lifecycle decision that this repository does not make (ADR-021).

Design boundaries
-----------------
* The signature is detached; package bytes never change.
* The signed payload binds the package SHA-256, the manifest SHA-256, the
  package export id and the package format/version. A sidecar moved to a
  different package fails.
* Canonicalization is deliberately small and explicit. The signed object is
  the UTF-8 encoding of JSON with sorted keys, compact separators and
  ``ensure_ascii=True``, with the ``signature`` member removed. This is
  **DroidTrace canonical JSON v1**, not RFC 8785 JCS and not claimed to be
  one.
* Only Ed25519 is accepted today. The ``algorithm`` field makes a future
  algorithm explicit; an unknown value fails closed.
* The verifier requires an explicit trust store. There is no embedded key,
  no TOFU, no network fetch and no key discovery.
* A revoked key fails even if the signature was made before revocation. The
  time windows are checked against ``signed_at``, and the result records the
  policy rather than hiding it.

Nothing here generates or stores a private key. ``sign_package`` accepts a
caller-supplied PEM key. Production use is blocked until key custody,
rotation, revocation distribution and trust-root publication exist.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from droidtrace.services.report_export_service import (
    MANIFEST_NAME,
    PACKAGE_FORMAT,
    PACKAGE_VERSION,
)

SIGNATURE_FORMAT = "droidtrace-detached-signature/1.0"
SIGNATURE_ALGORITHM = "ed25519"
SIGNING_CONTEXT = "droidtrace-evidence-package/1.0 detached signature"
TRUST_STORE_FORMAT = "droidtrace-trust-store/1.0"
CANONICALIZATION = (
    "DroidTrace canonical JSON v1: UTF-8, sorted keys, compact separators, "
    "ASCII-escaped, signature member removed; not RFC 8785 JCS"
)
TRUST_POLICY = (
    "Explicit offline trust store; revoked keys always fail; key validity is "
    "checked against the signer-asserted signed_at; no network fetch, TOFU, "
    "trusted timestamp or embedded key."
)
SIGNATURE_LIMITATION = (
    "A valid signature proves possession of the private key named by key_id "
    "over this package and manifest digest. It does not prove that the signer "
    "was authorized, that the package is an official export, or that the "
    "underlying acquisition is authentic. signed_at is asserted by the signer, "
    "not independently timestamped, so key-validity checks inherit that limit."
)

_MAX_SIGNATURE_BYTES = 64 * 1024
_MAX_TRUST_STORE_BYTES = 1024 * 1024
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._:@/+-]{1,128}$")

_SIGNATURE_KEYS = frozenset(
    {
        "format",
        "algorithm",
        "key_id",
        "package_digest",
        "manifest_digest",
        "export_id",
        "package_format",
        "package_version",
        "signing_context",
        "signed_at",
        "signer",
        "signature",
    }
)
_REQUIRED_SIGNATURE_KEYS = _SIGNATURE_KEYS - {"signer"}
_TRUST_STORE_KEYS = frozenset({"format", "keys", "description"})
_TRUSTED_KEY_KEYS = frozenset(
    {
        "key_id",
        "algorithm",
        "public_key_base64",
        "status",
        "label",
        "not_before",
        "not_after",
    }
)


class SignatureError(ValueError):
    """A signature or trust store is malformed and must not be guessed at."""


def canonical_json_bytes(payload: Any) -> bytes:
    """The exact bytes this module signs and verifies."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise SignatureError(f"{field_name} is not a timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SignatureError(f"{field_name} is not a timestamp") from exc
    if parsed.tzinfo is None:
        raise SignatureError(f"{field_name} must include a timezone")
    return parsed.astimezone(UTC)


def _timestamp_text(value: datetime | None) -> str:
    moment = value or datetime.now(UTC)
    if moment.tzinfo is None:
        raise SignatureError("signed_at must include a timezone")
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise SignatureError(f"{field_name} is not a lowercase SHA-256 digest")
    return value


def _manifest_from_package(package_bytes: bytes) -> tuple[dict[str, Any], str]:
    """Read only ``manifest.json`` from the package and check its digest.

    No entry is extracted to disk. The verifier is still responsible for the
    full package structure; this function only establishes the two identities
    a detached signature binds.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(package_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise SignatureError("the package is not a readable ZIP archive") from exc
    with archive:
        try:
            info = archive.getinfo(MANIFEST_NAME)
        except KeyError as exc:
            raise SignatureError("the package has no manifest.json") from exc
        if info.file_size > _MAX_MANIFEST_BYTES:
            raise SignatureError("the manifest exceeds the signature size limit")
        try:
            manifest_bytes = archive.read(MANIFEST_NAME)
        except Exception as exc:  # noqa: BLE001 - malformed archives fail closed
            raise SignatureError("the manifest could not be read") from exc
    if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
        raise SignatureError("the manifest exceeds the signature size limit")
    try:
        manifest = json.loads(manifest_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SignatureError("the manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise SignatureError("the manifest is not a JSON object")
    declared = manifest.get("manifest_digest")
    if not isinstance(declared, str) or not _HEX64.match(declared):
        raise SignatureError("the manifest has no valid manifest_digest")
    content = {key: value for key, value in manifest.items() if key != "manifest_digest"}
    actual = _sha256(canonical_json_bytes(content))
    if actual != declared:
        raise SignatureError("the manifest digest does not match its content")
    return manifest, actual


def _signature_payload(document: dict[str, Any]) -> bytes:
    return canonical_json_bytes(
        {key: value for key, value in document.items() if key != "signature"}
    )


@dataclass(frozen=True)
class DetachedSignature:
    """A signature sidecar, independent of the package it covers."""

    document: dict[str, Any] = field(repr=False)

    @property
    def key_id(self) -> str:
        return str(self.document["key_id"])

    @property
    def package_digest(self) -> str:
        return str(self.document["package_digest"])

    @property
    def manifest_digest(self) -> str:
        return str(self.document["manifest_digest"])

    @property
    def export_id(self) -> str:
        return str(self.document["export_id"])

    @property
    def signed_at(self) -> str:
        return str(self.document["signed_at"])

    def to_bytes(self) -> bytes:
        """Stable sidecar bytes; the signature verifies regardless of formatting."""
        return canonical_json_bytes(self.document) + b"\n"

    def public_summary(self) -> dict[str, Any]:
        """A sidecar summary that never includes the signature itself."""
        return {
            "format": self.document["format"],
            "algorithm": self.document["algorithm"],
            "key_id": self.document["key_id"],
            "package_digest": self.document["package_digest"],
            "manifest_digest": self.document["manifest_digest"],
            "export_id": self.document["export_id"],
            "package_format": self.document["package_format"],
            "package_version": self.document["package_version"],
            "signed_at": self.document["signed_at"],
            "signer": self.document.get("signer"),
            "canonicalization": CANONICALIZATION,
            "limitation": SIGNATURE_LIMITATION,
        }


def create_detached_signature(
    package_bytes: bytes,
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
    signed_at: datetime | None = None,
    signer: str | None = None,
) -> DetachedSignature:
    """Sign a package's identity with an Ed25519 key.

    The caller is responsible for verifying the full package before signing;
    :mod:`droidtrace.tools.sign_package` does exactly that. This function
    refuses a package with a missing or inconsistent manifest because a
    signature over garbage would be worse than no signature.
    """
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SignatureError("only Ed25519 private keys are supported")
    if not _KEY_ID.match(key_id or ""):
        raise SignatureError("key_id contains unsupported characters or is empty")
    manifest, manifest_digest = _manifest_from_package(package_bytes)
    if manifest.get("package_format") != PACKAGE_FORMAT:
        raise SignatureError("the manifest package_format is not supported")
    if manifest.get("package_version") != PACKAGE_VERSION:
        raise SignatureError("the manifest package_version is not supported")
    export_id = manifest.get("export_id")
    if not isinstance(export_id, str) or not export_id or len(export_id) > 64:
        raise SignatureError("the manifest export_id is missing or malformed")
    moment = signed_at or datetime.now(UTC)
    payload: dict[str, Any] = {
        "format": SIGNATURE_FORMAT,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "package_digest": _sha256(package_bytes),
        "manifest_digest": manifest_digest,
        "export_id": export_id,
        "package_format": PACKAGE_FORMAT,
        "package_version": PACKAGE_VERSION,
        "signing_context": SIGNING_CONTEXT,
        "signed_at": _timestamp_text(moment),
    }
    if signer is not None:
        cleaned = signer.strip()
        if not cleaned or len(cleaned) > 255:
            raise SignatureError("signer must be 1..255 characters")
        payload["signer"] = cleaned
    signature = private_key.sign(canonical_json_bytes(payload))
    document = {**payload, "signature": base64.b64encode(signature).decode("ascii")}
    return DetachedSignature(document=document)


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    algorithm: str
    public_key: Ed25519PublicKey = field(repr=False)
    status: str
    label: str | None
    not_before: datetime | None
    not_after: datetime | None


@dataclass(frozen=True)
class TrustStore:
    keys: dict[str, TrustedKey] = field(repr=False)
    digest: str
    description: str | None

    def get(self, key_id: str) -> TrustedKey | None:
        return self.keys.get(key_id)


def load_trust_store(raw: bytes) -> TrustStore:
    """Load a small, explicit JSON trust store.

    The store is a trust anchor, not a signed document. Its digest is
    reported so an operator can pin it out of band. Duplicate ids, unknown
    algorithms, private-key-shaped material and malformed keys are refused.
    """
    if not raw:
        raise SignatureError("the trust store is empty")
    if len(raw) > _MAX_TRUST_STORE_BYTES:
        raise SignatureError("the trust store exceeds its size limit")
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SignatureError("the trust store is not valid JSON") from exc
    if not isinstance(document, dict):
        raise SignatureError("the trust store is not a JSON object")
    unknown = set(document) - _TRUST_STORE_KEYS
    if unknown:
        raise SignatureError(
            "the trust store has unsupported fields: " + ", ".join(sorted(unknown))
        )
    if document.get("format") != TRUST_STORE_FORMAT:
        raise SignatureError("the trust store format is not supported")
    entries = document.get("keys")
    if not isinstance(entries, list) or not entries:
        raise SignatureError("the trust store has no keys")
    if len(entries) > 256:
        raise SignatureError("the trust store has too many keys")

    keys: dict[str, TrustedKey] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise SignatureError("a trust store key is not a JSON object")
        unknown = set(entry) - _TRUSTED_KEY_KEYS
        if unknown:
            raise SignatureError(
                "a trust store key has unsupported fields: " + ", ".join(sorted(unknown))
            )
        key_id = entry.get("key_id")
        if not isinstance(key_id, str) or not _KEY_ID.match(key_id):
            raise SignatureError("a trust store key has an invalid key_id")
        if key_id in keys:
            raise SignatureError(f"the trust store repeats key_id {key_id!r}")
        algorithm = entry.get("algorithm")
        if algorithm != SIGNATURE_ALGORITHM:
            raise SignatureError(f"key {key_id!r} uses an unsupported algorithm")
        encoded = entry.get("public_key_base64")
        if not isinstance(encoded, str):
            raise SignatureError(f"key {key_id!r} has no public_key_base64")
        try:
            public_bytes = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SignatureError(f"key {key_id!r} has invalid base64") from exc
        if len(public_bytes) != 32:
            raise SignatureError(f"key {key_id!r} is not a 32-byte Ed25519 public key")
        try:
            public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
        except ValueError as exc:
            raise SignatureError(f"key {key_id!r} is not an Ed25519 public key") from exc
        status = entry.get("status")
        if status not in {"active", "revoked"}:
            raise SignatureError(f"key {key_id!r} has an unsupported status")
        label = entry.get("label")
        if label is not None and (not isinstance(label, str) or len(label) > 255):
            raise SignatureError(f"key {key_id!r} has an invalid label")
        not_before = (
            _parse_timestamp(entry["not_before"], f"key {key_id!r} not_before")
            if entry.get("not_before") is not None
            else None
        )
        not_after = (
            _parse_timestamp(entry["not_after"], f"key {key_id!r} not_after")
            if entry.get("not_after") is not None
            else None
        )
        if not_before is not None and not_after is not None and not_before > not_after:
            raise SignatureError(f"key {key_id!r} has an inverted validity window")
        keys[key_id] = TrustedKey(
            key_id=key_id,
            algorithm=algorithm,
            public_key=public_key,
            status=status,
            label=label,
            not_before=not_before,
            not_after=not_after,
        )
    description = document.get("description")
    if description is not None and (not isinstance(description, str) or len(description) > 1024):
        raise SignatureError("the trust store description is malformed")
    return TrustStore(keys=keys, digest=_sha256(raw), description=description)


@dataclass(frozen=True)
class SignatureVerification:
    """The result of verifying a detached signature.

    ``signed`` means a signature document was supplied, not that it is valid.
    Callers must require both ``signature_verified`` and a successful package
    verification before showing a signed-package confidence.
    """

    signed: bool
    signature_verified: bool
    key_id: str | None
    algorithm: str | None
    signer: str | None
    signed_at: str | None
    package_digest: str | None
    manifest_digest: str | None
    export_id: str | None
    key_status: str | None
    trust_store_digest: str
    failures: tuple[str, ...] = field(default_factory=tuple)
    canonicalization: str = CANONICALIZATION
    trust_policy: str = TRUST_POLICY
    limitation: str = SIGNATURE_LIMITATION

    def as_dict(self) -> dict[str, Any]:
        return {
            "signed": self.signed,
            "signature_verified": self.signature_verified,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "signer": self.signer,
            "signed_at": self.signed_at,
            "package_digest": self.package_digest,
            "manifest_digest": self.manifest_digest,
            "export_id": self.export_id,
            "key_status": self.key_status,
            "trust_store_digest": self.trust_store_digest,
            "failures": list(self.failures),
            "canonicalization": self.canonicalization,
            "trust_policy": self.trust_policy,
            "limitation": self.limitation,
        }


def _parse_signature_document(signature_bytes: bytes) -> dict[str, Any]:
    if not signature_bytes:
        raise SignatureError("the signature file is empty")
    if len(signature_bytes) > _MAX_SIGNATURE_BYTES:
        raise SignatureError("the signature file exceeds its size limit")
    try:
        document = json.loads(signature_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SignatureError("the signature file is not valid JSON") from exc
    if not isinstance(document, dict):
        raise SignatureError("the signature file is not a JSON object")
    unknown = set(document) - _SIGNATURE_KEYS
    if unknown:
        raise SignatureError("the signature has unsupported fields: " + ", ".join(sorted(unknown)))
    missing = _REQUIRED_SIGNATURE_KEYS - set(document)
    if missing:
        raise SignatureError("the signature is missing: " + ", ".join(sorted(missing)))
    if document.get("format") != SIGNATURE_FORMAT:
        raise SignatureError("the signature format is not supported")
    if document.get("algorithm") != SIGNATURE_ALGORITHM:
        raise SignatureError("the signature algorithm is not supported")
    if document.get("signing_context") != SIGNING_CONTEXT:
        raise SignatureError("the signature context is not supported")
    key_id = document.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID.match(key_id):
        raise SignatureError("the signature key_id is invalid")
    _sha256_hex(document.get("package_digest"), "package_digest")
    _sha256_hex(document.get("manifest_digest"), "manifest_digest")
    export_id = document.get("export_id")
    if not isinstance(export_id, str) or not export_id or len(export_id) > 64:
        raise SignatureError("the signature export_id is invalid")
    if document.get("package_format") != PACKAGE_FORMAT:
        raise SignatureError("the signed package_format is not supported")
    if document.get("package_version") != PACKAGE_VERSION:
        raise SignatureError("the signed package_version is not supported")
    _parse_timestamp(document.get("signed_at"), "signed_at")
    signer = document.get("signer")
    if signer is not None and (not isinstance(signer, str) or len(signer) > 255):
        raise SignatureError("the signature signer is malformed")
    encoded = document.get("signature")
    if not isinstance(encoded, str):
        raise SignatureError("the signature has no signature value")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignatureError("the signature value is not valid base64") from exc
    if len(signature) != 64:
        raise SignatureError("the signature value is not a 64-byte Ed25519 signature")
    return document


def verify_detached_signature(
    package_bytes: bytes,
    signature_bytes: bytes,
    trust_store: TrustStore,
) -> SignatureVerification:
    """Verify a detached signature against an explicit trust store."""
    try:
        document = _parse_signature_document(signature_bytes)
    except SignatureError as exc:
        return SignatureVerification(
            signed=True,
            signature_verified=False,
            key_id=None,
            algorithm=None,
            signer=None,
            signed_at=None,
            package_digest=None,
            manifest_digest=None,
            export_id=None,
            key_status=None,
            trust_store_digest=trust_store.digest,
            failures=(str(exc),),
        )

    key_id = str(document["key_id"])
    package_digest = str(document["package_digest"])
    manifest_digest = str(document["manifest_digest"])
    export_id = str(document["export_id"])
    signed_at = str(document["signed_at"])
    signer = document.get("signer")
    failures: list[str] = []
    key = trust_store.get(key_id)
    key_status: str | None = None
    if key is None:
        failures.append(f"the signing key {key_id!r} is not in the trust store")
    else:
        key_status = key.status
        if key.status == "revoked":
            failures.append(f"the signing key {key_id!r} is revoked")
        moment = _parse_timestamp(signed_at, "signed_at")
        if key.not_before is not None and moment < key.not_before:
            failures.append(f"the signing key {key_id!r} was not valid at signed_at")
        if key.not_after is not None and moment > key.not_after:
            failures.append(f"the signing key {key_id!r} had expired at signed_at")
        try:
            signature = base64.b64decode(str(document["signature"]), validate=True)
            key.public_key.verify(signature, _signature_payload(document))
        except (InvalidSignature, ValueError, binascii.Error):
            failures.append("the Ed25519 signature did not verify")

    if _sha256(package_bytes) != package_digest:
        failures.append("the package bytes do not match the signed package_digest")
    try:
        manifest, actual_manifest_digest = _manifest_from_package(package_bytes)
    except SignatureError as exc:
        failures.append(str(exc))
        manifest = None
        actual_manifest_digest = None
    if actual_manifest_digest is not None and actual_manifest_digest != manifest_digest:
        failures.append("the package manifest does not match the signed manifest_digest")
    if manifest is not None:
        if manifest.get("export_id") != export_id:
            failures.append("the package export_id does not match the signed export_id")
        if manifest.get("package_format") != PACKAGE_FORMAT:
            failures.append("the manifest package_format is not supported")
        if manifest.get("package_version") != PACKAGE_VERSION:
            failures.append("the manifest package_version is not supported")

    return SignatureVerification(
        signed=True,
        signature_verified=not failures,
        key_id=key_id,
        algorithm=str(document["algorithm"]),
        signer=signer if isinstance(signer, str) else None,
        signed_at=signed_at,
        package_digest=package_digest,
        manifest_digest=manifest_digest,
        export_id=export_id,
        key_status=key_status,
        trust_store_digest=trust_store.digest,
        failures=tuple(failures),
    )


__all__ = [
    "CANONICALIZATION",
    "DetachedSignature",
    "SIGNATURE_ALGORITHM",
    "SIGNATURE_FORMAT",
    "SIGNATURE_LIMITATION",
    "SIGNING_CONTEXT",
    "SignatureError",
    "SignatureVerification",
    "TRUST_POLICY",
    "TRUST_STORE_FORMAT",
    "TrustStore",
    "TrustedKey",
    "canonical_json_bytes",
    "create_detached_signature",
    "load_trust_store",
    "verify_detached_signature",
]
