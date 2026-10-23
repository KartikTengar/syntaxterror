"""Create a detached Ed25519 signature sidecar for an evidence package.

This is an offline operator tool. It does not generate, store or manage keys:
the caller supplies a PEM-encoded Ed25519 private key. The package remains
byte-for-byte unchanged; the signature is written beside it as JSON.

Production signing is intentionally not enabled (ADR-021). Use is limited to
a disposable test key and offline verification until private-key custody,
rotation and revocation distribution exist.

Exit codes
----------
* ``0`` - the signature was written;
* ``1`` - the package failed the normal evidence-package verifier;
* ``2`` - the input, key, or output path could not be used.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from droidtrace.services.package_signature import (
    SignatureError,
    create_detached_signature,
)
from droidtrace.services.report_export_service import verify_package_bytes


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")


def _parse_signed_at(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("signed-at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("signed-at must include a timezone")
    return parsed.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="droidtrace-sign-package",
        description="Create a detached Ed25519 signature for an evidence package.",
    )
    parser.add_argument("package", type=Path, help="path to the .zip evidence package")
    parser.add_argument("--private-key", type=Path, required=True, help="PEM Ed25519 private key")
    parser.add_argument("--key-id", required=True, help="public key identifier for the trust store")
    parser.add_argument("--output", type=Path, required=True, help="path to write the .sig.json")
    parser.add_argument("--signer", default=None, help="optional human-readable signer label")
    parser.add_argument("--signed-at", default=None, help="optional ISO-8601 timestamp")
    parser.add_argument("--force", action="store_true", help="replace an existing signature file")
    args = parser.parse_args(argv)

    try:
        signed_at = _parse_signed_at(args.signed_at)
    except ValueError as exc:
        _emit({"signed": False, "error": str(exc)})
        return 2

    if args.output.exists() and not args.force:
        _emit({"signed": False, "error": "the output file already exists; use --force"})
        return 2
    if args.output.resolve() == args.package.resolve():
        _emit({"signed": False, "error": "the signature output must not overwrite the package"})
        return 2

    try:
        package_bytes = args.package.read_bytes()
    except OSError as exc:
        _emit(
            {
                "signed": False,
                "error": "the package could not be read",
                "reason": type(exc).__name__,
            }
        )
        return 2
    package_verification = verify_package_bytes(package_bytes)
    if not package_verification.verified:
        _emit(
            {
                "signed": False,
                "error": "the package failed verification and was not signed",
                "package_digest": package_verification.package_digest,
                "failures": list(package_verification.failures),
            }
        )
        return 1

    try:
        key_bytes = args.private_key.read_bytes()
        key = load_pem_private_key(key_bytes, password=None)
    except (OSError, ValueError, TypeError) as exc:
        _emit(
            {
                "signed": False,
                "error": "the private key could not be loaded",
                "reason": type(exc).__name__,
            }
        )
        return 2
    if not isinstance(key, Ed25519PrivateKey):
        _emit({"signed": False, "error": "only an Ed25519 private key is accepted"})
        return 2

    try:
        signature = create_detached_signature(
            package_bytes,
            key,
            key_id=args.key_id,
            signed_at=signed_at,
            signer=args.signer,
        )
    except SignatureError as exc:
        _emit({"signed": False, "error": str(exc)})
        return 2

    data = signature.to_bytes()
    try:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
        descriptor = os.open(args.output, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except OSError as exc:
        _emit(
            {
                "signed": False,
                "error": "the signature could not be written",
                "reason": type(exc).__name__,
            }
        )
        return 2

    summary = signature.public_summary()
    summary["signature_file"] = str(args.output)
    summary["signature_size_bytes"] = len(data)
    summary["package_verified"] = True
    _emit(summary)
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    raise SystemExit(main())
