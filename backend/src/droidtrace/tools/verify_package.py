"""Offline verification of a DroidTrace evidence package (Phase 13, Slice D).

Usage::

    python -m droidtrace.tools.verify_package report-<id>.zip
    python -m droidtrace.tools.verify_package report-<id>.zip \
        --signature report-<id>.zip.sig.json --trust-store trust-store.json

The command reads files, verifies the package with the same bounded verifier
the API uses, optionally verifies a detached signature against an explicit
trust store, prints a JSON result and exits:

* ``0`` - the package is internally consistent and, when a signature was
  supplied, that signature verifies under the trust store;
* ``1`` - something was read but failed verification;
* ``2`` - an input could not be read or exceeds the verifier's input limit,
  or a signature was requested without its required trust store.

It never extracts the archive, never contacts the network and never needs
the database, the artifact store or an AI provider. The JSON result names
each failure; it does not include file contents or private-key material.
An unsigned package still verifies on content integrity, but the result
explicitly says ``signed: false`` and ``signature_verified: false``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from droidtrace.core.config import get_settings
from droidtrace.services.package_signature import (
    SignatureError,
    load_trust_store,
    verify_detached_signature,
)
from droidtrace.services.report_export_service import verify_package_bytes

_MAX_SIDECAR_BYTES = 1024 * 1024


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="droidtrace-verify-package",
        description="Verify a DroidTrace evidence package without extracting it.",
    )
    parser.add_argument("package", type=Path, help="path to the .zip evidence package")
    parser.add_argument(
        "--signature",
        type=Path,
        default=None,
        help="optional detached signature sidecar (.sig.json)",
    )
    parser.add_argument(
        "--trust-store",
        type=Path,
        default=None,
        help="offline JSON trust store required with --signature",
    )
    args = parser.parse_args(argv)

    if (args.signature is None) != (args.trust_store is None):
        _emit(
            {
                "verified": False,
                "package_verified": False,
                "signed": args.signature is not None,
                "signature_verified": False,
                "error": "--signature and --trust-store must be supplied together",
            }
        )
        return 2

    settings = get_settings()
    max_bytes = settings.PACKAGE_MAX_BYTES + 16 * 1024 * 1024
    try:
        size = args.package.stat().st_size
    except OSError as exc:
        _emit(
            {
                "verified": False,
                "package": str(args.package),
                "error": "the package could not be read",
                "reason": type(exc).__name__,
            }
        )
        return 2
    if size > max_bytes:
        _emit(
            {
                "verified": False,
                "package": str(args.package),
                "error": "the package exceeds the verifier input limit",
                "size_bytes": size,
                "limit_bytes": max_bytes,
            }
        )
        return 2

    try:
        data = args.package.read_bytes()
    except OSError as exc:
        _emit(
            {
                "verified": False,
                "package": str(args.package),
                "error": "the package could not be read",
                "reason": type(exc).__name__,
            }
        )
        return 2

    result = verify_package_bytes(data)
    signature_result = None
    if args.signature is not None and args.trust_store is not None:
        try:
            signature_bytes = args.signature.read_bytes()
        except OSError as exc:
            _emit(
                {
                    "verified": False,
                    "package_verified": result.verified,
                    "signed": True,
                    "signature_verified": False,
                    "error": "the signature file could not be read",
                    "reason": type(exc).__name__,
                }
            )
            return 2
        if len(signature_bytes) > _MAX_SIDECAR_BYTES:
            _emit(
                {
                    "verified": False,
                    "package_verified": result.verified,
                    "signed": True,
                    "signature_verified": False,
                    "error": "the signature file exceeds the verifier input limit",
                }
            )
            return 2
        try:
            trust_bytes = args.trust_store.read_bytes()
            trust_store = load_trust_store(trust_bytes)
        except OSError as exc:
            _emit(
                {
                    "verified": False,
                    "package_verified": result.verified,
                    "signed": True,
                    "signature_verified": False,
                    "error": "the trust store could not be read",
                    "reason": type(exc).__name__,
                }
            )
            return 2
        except SignatureError as exc:
            _emit(
                {
                    "verified": False,
                    "package_verified": result.verified,
                    "signed": True,
                    "signature_verified": False,
                    "error": str(exc),
                }
            )
            return 2
        signature_result = verify_detached_signature(data, signature_bytes, trust_store)

    signed = signature_result is not None
    signature_verified = (
        signature_result.signature_verified if signature_result is not None else False
    )
    verified = result.verified and (signature_verified if signed else True)
    payload: dict = {
        "verified": verified,
        "package_verified": result.verified,
        "signed": signed,
        "signature_verified": signature_verified,
        "integrity_scope": result.integrity_scope,
        "package": str(args.package),
        "package_digest": result.package_digest,
        "manifest_digest": result.manifest_digest,
        "report_digest": result.report_digest,
        "export_id": result.export_id,
        "artifact_count": result.artifact_count,
        "file_count": result.file_count,
        "failures": list(result.failures),
    }
    if signature_result is not None:
        payload["signature"] = signature_result.as_dict()
        payload["failures"] = [*result.failures, *signature_result.failures]
    _emit(payload)
    return 0 if verified else 1


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    raise SystemExit(main())
