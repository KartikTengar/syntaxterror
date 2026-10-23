"""Detached Ed25519 signature tests (Phase 17).

These tests use disposable keys generated inside the test process. No private
key is written to the repository, the fixtures or the evidence directory.
The package in this file is deliberately minimal: the cryptographic layer is
tested independently of the full report verifier, which has its own Phase 13
tests. The CLI integration test that uses a real package lives in
``test_report_export_service.py``.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from droidtrace.services.package_signature import (
    CANONICALIZATION,
    SIGNATURE_FORMAT,
    TRUST_STORE_FORMAT,
    SignatureError,
    canonical_json_bytes,
    create_detached_signature,
    load_trust_store,
    verify_detached_signature,
)
from droidtrace.services.report_export_service import MANIFEST_NAME

SIGNED_AT = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
KEY_ID = "phase17-test-key"


def _manifest(export_id: str = "export-phase17-test") -> dict[str, object]:
    manifest: dict[str, object] = {
        "package_format": "droidtrace-evidence-package/1.0",
        "package_version": "1.0",
        "export_id": export_id,
    }
    content = {key: value for key, value in manifest.items() if key != "manifest_digest"}
    manifest["manifest_digest"] = hashlib.sha256(canonical_json_bytes(content)).hexdigest()
    return manifest


def _package(manifest: dict[str, object], *, extra: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(MANIFEST_NAME, json.dumps(manifest).encode("utf-8"))
        if extra:
            archive.writestr("extra.bin", extra)
    return buffer.getvalue()


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _trust_store(
    key: Ed25519PrivateKey,
    *,
    status: str = "active",
    not_before: str | None = None,
    not_after: str | None = None,
    key_id: str = KEY_ID,
) -> bytes:
    entry: dict[str, object] = {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key_base64": base64.b64encode(_public_bytes(key)).decode("ascii"),
        "status": status,
        "label": "disposable Phase 17 test key",
    }
    if not_before is not None:
        entry["not_before"] = not_before
    if not_after is not None:
        entry["not_after"] = not_after
    return json.dumps({"format": TRUST_STORE_FORMAT, "keys": [entry]}).encode("utf-8")


def _sign(package: bytes, key: Ed25519PrivateKey):
    return create_detached_signature(package, key, key_id=KEY_ID, signed_at=SIGNED_AT)


def test_signature_round_trips_and_sidecar_is_stable() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    store = load_trust_store(_trust_store(key))

    first = verify_detached_signature(package, signature.to_bytes(), store)
    second = verify_detached_signature(package, signature.to_bytes(), store)
    again = _sign(package, key)

    assert first.signed is True
    assert first.signature_verified is True, first.failures
    assert first.failures == ()
    assert first.key_status == "active"
    assert first.signed_at == "2026-10-23T12:00:00Z"
    assert first.canonicalization == CANONICALIZATION
    assert "does not prove" in first.limitation
    assert second.as_dict() == first.as_dict()
    assert again.to_bytes() == signature.to_bytes()


def test_a_signature_moved_to_another_package_is_refused() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    other = _package(_manifest(export_id="export-other"), extra=b"different bytes")
    signature = _sign(package, key)
    store = load_trust_store(_trust_store(key))

    result = verify_detached_signature(other, signature.to_bytes(), store)

    assert result.signature_verified is False
    assert any("package_digest" in failure for failure in result.failures)
    assert any("manifest_digest" in failure for failure in result.failures)


def test_a_tampered_package_is_refused() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    tampered = _package(_manifest(export_id="export-other"), extra=b"tampered")
    store = load_trust_store(_trust_store(key))

    result = verify_detached_signature(tampered, signature.to_bytes(), store)

    assert result.signature_verified is False
    assert any("package_digest" in failure for failure in result.failures)


def test_a_tampered_signature_value_is_refused() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    document = json.loads(signature.to_bytes())
    document["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    store = load_trust_store(_trust_store(key))

    result = verify_detached_signature(package, json.dumps(document).encode("utf-8"), store)

    assert result.signed is True
    assert result.signature_verified is False
    assert any("did not verify" in failure for failure in result.failures)


def test_an_unknown_key_is_refused() -> None:
    signer = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, signer)
    store = load_trust_store(_trust_store(other, key_id="some-other-key"))

    result = verify_detached_signature(package, signature.to_bytes(), store)

    assert result.signature_verified is False
    assert any("not in the trust store" in failure for failure in result.failures)


def test_a_revoked_key_is_refused_even_before_its_revocation_time() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    store = load_trust_store(_trust_store(key, status="revoked"))

    result = verify_detached_signature(package, signature.to_bytes(), store)

    assert result.signature_verified is False
    assert result.key_status == "revoked"
    assert any("revoked" in failure for failure in result.failures)


def test_key_validity_is_checked_against_signed_at() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    later = (SIGNED_AT + timedelta(days=1)).isoformat().replace("+00:00", "Z")
    earlier = (SIGNED_AT - timedelta(days=1)).isoformat().replace("+00:00", "Z")

    not_yet = verify_detached_signature(
        package, signature.to_bytes(), load_trust_store(_trust_store(key, not_before=later))
    )
    expired = verify_detached_signature(
        package, signature.to_bytes(), load_trust_store(_trust_store(key, not_after=earlier))
    )

    assert not_yet.signature_verified is False
    assert any("not valid at signed_at" in failure for failure in not_yet.failures)
    assert expired.signature_verified is False
    assert any("had expired at signed_at" in failure for failure in expired.failures)


def test_an_unknown_signature_algorithm_fails_closed() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    signature = _sign(package, key)
    document = json.loads(signature.to_bytes())
    document["algorithm"] = "rsa-pkcs1v15-sha256"
    store = load_trust_store(_trust_store(key))

    result = verify_detached_signature(package, json.dumps(document).encode("utf-8"), store)

    assert result.signed is True
    assert result.signature_verified is False
    assert any("algorithm is not supported" in failure for failure in result.failures)


def test_a_malformed_signature_is_reported_not_guessed() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    store = load_trust_store(_trust_store(key))

    result = verify_detached_signature(package, b"not-json", store)

    assert result.signed is True
    assert result.signature_verified is False
    assert any("not valid JSON" in failure for failure in result.failures)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda entry: entry.update({"status": "unknown"}),
        lambda entry: entry.update({"algorithm": "rsa"}),
        lambda entry: entry.update({"public_key_base64": base64.b64encode(b"short").decode()}),
        lambda entry: entry.update({"not_before": "not-a-date"}),
        lambda entry: entry.update({"private_key": "must-not-be-here"}),
    ],
)
def test_the_trust_store_refuses_ambiguous_or_private_key_material(mutate) -> None:
    key = Ed25519PrivateKey.generate()
    document = json.loads(_trust_store(key))
    mutate(document["keys"][0])
    with pytest.raises(SignatureError):
        load_trust_store(json.dumps(document).encode("utf-8"))


def test_the_trust_store_refuses_duplicate_key_ids() -> None:
    key = Ed25519PrivateKey.generate()
    document = json.loads(_trust_store(key))
    document["keys"].append(dict(document["keys"][0]))
    with pytest.raises(SignatureError, match="repeats"):
        load_trust_store(json.dumps(document).encode("utf-8"))


def test_the_signature_document_names_its_format_and_limitation() -> None:
    key = Ed25519PrivateKey.generate()
    signature = _sign(_package(_manifest()), key)
    summary = signature.public_summary()
    assert signature.document["format"] == SIGNATURE_FORMAT
    assert signature.document["algorithm"] == "ed25519"
    assert "signature" not in summary
    assert summary["manifest_digest"] == signature.manifest_digest
    assert "official export" in summary["limitation"]
    assert "not independently timestamped" in summary["limitation"]


def test_a_naive_signed_at_and_blank_signer_are_refused() -> None:
    key = Ed25519PrivateKey.generate()
    package = _package(_manifest())
    with pytest.raises(SignatureError, match="timezone"):
        create_detached_signature(
            package,
            key,
            key_id=KEY_ID,
            signed_at=datetime(2026, 10, 23, 12, 0),
        )
    with pytest.raises(SignatureError, match="signer"):
        create_detached_signature(package, key, key_id=KEY_ID, signer="   ")
