#!/usr/bin/env python3
"""Reproducible Phase 17 mechanics evaluation (STIX + detached signatures).

This is **not** a detection benchmark. It measures the properties the two
released Phase 17 extensions actually claim:

* the STIX export is deterministic and validates against its published
  profile schema, including YARA observations remaining non-indicators;
* the detached signature accepts the matching package/key and refuses a
  tampered package, a wrong key, a revoked key and an expired key.

The script creates disposable keys in memory, never writes them, and needs no
database, network or artifact store. Output is JSON for retention as raw
evidence. Timing is reported for capacity sanity only; it is not an SLA.

Usage::

    uv run --project backend python scripts/phase17_research_eval.py \
        --output /tmp/opencode/droidtrace-p17/phase17-research-eval.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import logging
import platform
import statistics
import sys
import time
import zipfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

import jsonschema
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from droidtrace.db.models import IntelIndicator, IntelSnapshot
from droidtrace.services.intel_stix_export import (
    export_case_bundle,
    export_snapshot_bundle,
)
from droidtrace.services.package_signature import (
    canonical_json_bytes,
    create_detached_signature,
    load_trust_store,
    verify_detached_signature,
)
from droidtrace.services.report_export_service import (
    MANIFEST_NAME,
    PACKAGE_FORMAT,
    PACKAGE_VERSION,
)

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPOSITORY_ROOT / "shared" / "evidence-contracts" / "stix-export-v1.schema.json"
FIXED_TIME = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
SNAPSHOT_ID = "snap_phase17_eval"
BULK_INDICATORS = 1_000
SIGNATURE_ITERATIONS = 100

log = logging.getLogger(__name__)


def _checks() -> list[dict[str, Any]]:
    return []


def _record(
    checks: list[dict[str, Any]],
    name: str,
    passed: bool,
    detail: Any | None = None,
) -> None:
    item: dict[str, Any] = {"check": name, "passed": bool(passed)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def _snapshot() -> IntelSnapshot:
    return IntelSnapshot(
        id=UUID("11111111-1111-4111-8111-111111111111"),
        snapshot_id=SNAPSHOT_ID,
        name="Phase 17 synthetic STIX evaluation snapshot",
        source="Synthetic fixture (not a real feed)",
        source_version="2026.10",
        license="CC0-1.0 synthetic evaluation data",
        redistribution_notes="Synthetic values only; not an operational feed.",
        schema_version="2.1",
        bundle_sha256="a" * 64,
        signature_status="not_provided",
        object_count=BULK_INDICATORS + 1,
        indicator_count=BULK_INDICATORS,
        skipped_count=1,
        warnings=["object 1000 of type 'malware' is not an indicator and was not imported"],
        active=True,
        imported_at=FIXED_TIME,
        imported_by="phase17-eval",
    )


def _indicator(snapshot: IntelSnapshot, index: int) -> IntelIndicator:
    value = f"https://host-{index:04d}.example.test/path"
    stix_id = str(uuid5(NAMESPACE_URL, f"https://droidtrace.example.test/phase17/{index}"))
    labels = ["evaluation", "synthetic"] if index % 3 == 0 else []
    valid_until = FIXED_TIME + timedelta(days=30) if index % 2 == 0 else None
    return IntelIndicator(
        id=uuid5(NAMESPACE_URL, f"https://droidtrace.example.test/row/{index}"),
        snapshot_id=snapshot.id,
        stix_id=f"indicator--{stix_id}",
        indicator_type="url",
        indicator_subtype=None,
        value=value,
        value_digest=hashlib.sha256(value.encode("utf-8")).hexdigest(),
        pattern=f"[url:value = '{value}']",
        name=f"Synthetic indicator {index:04d}",
        description="Phase 17 mechanics evaluation fixture.",
        confidence=50 if index % 2 == 0 else None,
        labels=labels,
        valid_from=FIXED_TIME - timedelta(days=1),
        valid_until=valid_until,
        revoked=False,
        external_references=[
            {
                "source_name": "phase17-evaluation",
                "external_id": f"P17-{index:04d}",
            }
        ],
        details={"evaluation": True, "index": index},
    )


def _validate_stix(document: dict[str, Any], schema: dict[str, Any]) -> None:
    jsonschema.validate(
        instance=document,
        schema=schema,
        format_checker=jsonschema.FormatChecker(),
    )


def _stix_evaluation() -> dict[str, Any]:
    checks = _checks()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    snapshot = _snapshot()
    indicators = [_indicator(snapshot, index) for index in range(BULK_INDICATORS)]

    durations: list[float] = []
    digests: set[str] = set()
    sizes: set[int] = set()
    last = None
    for _ in range(5):
        started = time.perf_counter()
        result = export_snapshot_bundle(snapshot, indicators)
        durations.append((time.perf_counter() - started) * 1000)
        digests.add(result.digest)
        sizes.add(len(result.content))
        last = result
    assert last is not None

    _record(checks, "five exports have byte-identical SHA-256", len(digests) == 1, sorted(digests))
    _record(checks, "five exports have one size", len(sizes) == 1, sorted(sizes))
    _record(
        checks,
        "bundle validates against stix-export-v1 schema",
        True,
    )
    try:
        _validate_stix(last.document, schema)
    except jsonschema.ValidationError as exc:
        checks[-1]["passed"] = False
        checks[-1]["detail"] = str(exc)
    _record(
        checks,
        "bulk export contains 1000 indicators plus export metadata",
        last.indicator_count == BULK_INDICATORS and len(last.document["objects"]) == 1001,
        {
            "indicator_count": last.indicator_count,
            "object_count": len(last.document["objects"]),
        },
    )
    snapshot_warning_present = any("not an indicator" in warning for warning in last.warnings)
    _record(
        checks,
        "source skipped-object warning survives re-export",
        snapshot_warning_present,
        list(last.warnings),
    )

    sample = next(
        item
        for item in last.document["objects"]
        if item["type"] == "indicator"
        and item["x_droidtrace_value_digest"]
        == hashlib.sha256(indicators[0].value.encode("utf-8")).hexdigest()
    )
    _record(
        checks,
        "retained confidence and labels are exported",
        sample.get("confidence") == 50 and sample.get("labels") == ["evaluation", "synthetic"],
        {
            "confidence": sample.get("confidence"),
            "labels": sample.get("labels"),
            "confidence_state": sample["x_droidtrace_confidence_state"],
            "labels_state": sample["x_droidtrace_labels_state"],
        },
    )
    _record(
        checks,
        "source timestamp and valid_from basis are labelled",
        sample["x_droidtrace_timestamp_basis"] == "snapshot_import_time_source_dates_not_retained"
        and sample["x_droidtrace_valid_from_basis"] == "source_valid_from",
        {
            "created": sample["created"],
            "timestamp_basis": sample["x_droidtrace_timestamp_basis"],
            "valid_from_basis": sample["x_droidtrace_valid_from_basis"],
        },
    )

    limited = next(
        item
        for item in last.document["objects"]
        if item["type"] == "indicator"
        and item["x_droidtrace_value_digest"]
        == hashlib.sha256(indicators[1].value.encode("utf-8")).hexdigest()
    )
    _record(
        checks,
        "absent imported values remain absent rather than fabricated",
        "confidence" not in limited
        and "labels" not in limited
        and "valid_until" not in limited
        and limited["x_droidtrace_confidence_state"] == "not_available",
        {
            "confidence_present": "confidence" in limited,
            "labels_present": "labels" in limited,
            "valid_until_present": "valid_until" in limited,
            "confidence_state": limited["x_droidtrace_confidence_state"],
        },
    )

    matched_indicator = indicators[0]
    case_id = "44444444-4444-4444-8444-444444444444"
    match = {
        "node_id": "22222222-2222-4222-8222-222222222222",
        "artifact_id": "33333333-3333-4333-8333-333333333333",
        "finding_id": "finding-phase17-eval",
        "observed_label": matched_indicator.value,
        "indicator_type": matched_indicator.indicator_type,
        "indicator_name": matched_indicator.name,
        "indicator_value": matched_indicator.value,
        "confidence": matched_indicator.confidence,
        "stix_id": matched_indicator.stix_id,
        "snapshot_id": SNAPSHOT_ID,
    }
    observation = {
        "case_id": case_id,
        "analysis_run_id": "55555555-5555-4555-8555-555555555555",
        "artifact_id": match["artifact_id"],
        "finding_id": "finding-phase17-yara",
        "artifact_sha256": "b" * 64,
        "engine": "yara",
        "engine_version": "4.5.0",
        "rule_id": "Phase17_Evaluation_Rule",
        "rule_title": "Synthetic rule observation",
        "rule_version": "1.0",
        "pack_id": "yara_phase17_eval",
        "pack_name": "Phase 17 evaluation pack",
        "pack_version": "1.0",
        "pack_source": "synthetic",
        "pack_license": "CC0-1.0 synthetic evaluation data",
        "rules_sha256": "c" * 64,
        "severity": "low",
        "native_severity": "low",
        "confidence": 0.5,
        "evidence_classification": "heuristic",
        "evidence_strength": "weak",
        "observed_at": "2026-10-23T12:00:00Z",
        "tags": ["synthetic"],
        "source_location": {"start": 0, "end": 1},
        "evidence": [{"kind": "synthetic-match"}],
        "raw_output_object_id": "obj_phase17_eval",
        "raw_output_sha256": "d" * 64,
        "triage_status": "open",
    }
    case_result = export_case_bundle(
        case_id=case_id,
        matches=[match],
        indicators=[matched_indicator],
        yara_observations=[observation],
        snapshot=snapshot,
        match_status="hit",
    )
    try:
        _validate_stix(case_result.document, schema)
        case_schema_ok = True
    except jsonschema.ValidationError as exc:
        case_schema_ok = False
        case_detail = str(exc)
    else:
        case_detail = None
    _record(
        checks, "case bundle validates against stix-export-v1 schema", case_schema_ok, case_detail
    )
    types = Counter(item["type"] for item in case_result.document["objects"])
    yara_objects = [
        item
        for item in case_result.document["objects"]
        if item["type"] == "x-droidtrace-yara-observation"
    ]
    _record(
        checks,
        "YARA match is a custom observation, never an indicator",
        types["indicator"] == 1
        and types["x-droidtrace-yara-observation"] == 1
        and all(item["type"] != "indicator" for item in yara_objects)
        and yara_objects[0]["x_droidtrace_not_an_indicator"] is True,
        {
            "object_types": dict(sorted(types.items())),
            "rule_match_semantics": yara_objects[0]["x_droidtrace_rule_match_semantics"],
        },
    )
    _record(
        checks,
        "match records source indicator identity and confidence basis",
        case_result.match_count == 1
        and any(
            item.get("x_droidtrace_confidence_is_source_indicator_confidence") is True
            for item in case_result.document["objects"]
        ),
        {"match_count": case_result.match_count},
    )

    return {
        "hypothesis": (
            "A bounded STIX 2.1 profile can round-trip DroidTrace's imported "
            "equality indicators deterministically without inventing source fields, "
            "and can carry YARA observations without turning them into indicators."
        ),
        "scope": "Synthetic mechanics evaluation; not a feed-conformance or detection test.",
        "checks": checks,
        "metrics": {
            "bulk_indicator_count": BULK_INDICATORS,
            "bundle_size_bytes": sorted(sizes)[0],
            "bundle_sha256": sorted(digests)[0],
            "export_duration_ms": [round(value, 3) for value in durations],
            "export_duration_median_ms": round(statistics.median(durations), 3),
            "case_object_types": dict(sorted(types.items())),
        },
    }


def _manifest(export_id: str = "export-phase17-evaluation") -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "package_format": PACKAGE_FORMAT,
        "package_version": PACKAGE_VERSION,
        "export_id": export_id,
    }
    manifest["manifest_digest"] = hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()
    return manifest


def _package(manifest: dict[str, Any], extra: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(MANIFEST_NAME, json.dumps(manifest).encode("utf-8"))
        if extra:
            archive.writestr("artifact.bin", extra)
    return buffer.getvalue()


def _public_base64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def _trust_store(
    key: Ed25519PrivateKey,
    *,
    key_id: str,
    status: str = "active",
    not_before: str | None = None,
    not_after: str | None = None,
) -> bytes:
    entry: dict[str, Any] = {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key_base64": _public_base64(key),
        "status": status,
        "label": "ephemeral Phase 17 evaluation key; not a trust root",
    }
    if not_before is not None:
        entry["not_before"] = not_before
    if not_after is not None:
        entry["not_after"] = not_after
    return json.dumps(
        {
            "format": "droidtrace-trust-store/1.0",
            "description": "Disposable evaluation store; never use in production.",
            "keys": [entry],
        }
    ).encode("utf-8")


def _signature_evaluation() -> dict[str, Any]:
    checks = _checks()
    key_id = "phase17-eval-disposable-key"
    package = _package(_manifest(), b"phase17 evaluation artifact")
    key = Ed25519PrivateKey.generate()
    signature = create_detached_signature(
        package,
        key,
        key_id=key_id,
        signed_at=FIXED_TIME,
        signer="Phase 17 mechanics evaluation",
    )
    active_store = load_trust_store(_trust_store(key, key_id=key_id))

    positive = verify_detached_signature(package, signature.to_bytes(), active_store)
    _record(
        checks,
        "matching package, key and trust store verify",
        positive.signature_verified and positive.key_status == "active" and positive.failures == (),
        positive.as_dict(),
    )
    _record(
        checks,
        "verification names the authorization and timestamp limits",
        "does not prove" in positive.limitation and "asserted by the signer" in positive.limitation,
        positive.limitation,
    )
    _record(
        checks,
        "canonical payload verifies despite different sidecar whitespace",
        verify_detached_signature(
            package,
            json.dumps(signature.document, indent=2, sort_keys=False).encode("utf-8"),
            active_store,
        ).signature_verified,
    )

    tampered = verify_detached_signature(package + b"tampered", signature.to_bytes(), active_store)
    _record(
        checks,
        "a package modified after signing is refused",
        not tampered.signature_verified
        and any("package_digest" in failure for failure in tampered.failures),
        list(tampered.failures),
    )

    wrong_key = Ed25519PrivateKey.generate()
    wrong_store = load_trust_store(_trust_store(wrong_key, key_id=key_id))
    wrong = verify_detached_signature(package, signature.to_bytes(), wrong_store)
    _record(
        checks,
        "a different public key under the same key_id is refused",
        not wrong.signature_verified
        and any("did not verify" in failure for failure in wrong.failures),
        list(wrong.failures),
    )

    revoked_store = load_trust_store(_trust_store(key, key_id=key_id, status="revoked"))
    revoked = verify_detached_signature(package, signature.to_bytes(), revoked_store)
    _record(
        checks,
        "a revoked key is refused even when the signature is cryptographically valid",
        not revoked.signature_verified
        and revoked.key_status == "revoked"
        and any("revoked" in failure for failure in revoked.failures),
        list(revoked.failures),
    )

    expired_store = load_trust_store(
        _trust_store(
            key,
            key_id=key_id,
            not_after=(FIXED_TIME - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
        )
    )
    expired = verify_detached_signature(package, signature.to_bytes(), expired_store)
    _record(
        checks,
        "a key validity window that does not contain signed_at is refused",
        not expired.signature_verified
        and any("expired" in failure for failure in expired.failures),
        list(expired.failures),
    )

    forged_document = dict(signature.document)
    forged_document["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    forged = verify_detached_signature(
        package, json.dumps(forged_document).encode("utf-8"), active_store
    )
    _record(
        checks,
        "a forged signature value is refused",
        not forged.signature_verified
        and any("did not verify" in failure for failure in forged.failures),
        list(forged.failures),
    )

    durations: list[float] = []
    timed_ok = True
    for _ in range(SIGNATURE_ITERATIONS):
        started = time.perf_counter()
        candidate = create_detached_signature(package, key, key_id=key_id, signed_at=FIXED_TIME)
        timed_ok = (
            verify_detached_signature(
                package, candidate.to_bytes(), active_store
            ).signature_verified
            and timed_ok
        )
        durations.append((time.perf_counter() - started) * 1000)
    _record(
        checks,
        "all timed sign/verify iterations verify",
        timed_ok,
        {"iterations": SIGNATURE_ITERATIONS},
    )

    return {
        "hypothesis": (
            "A detached Ed25519 sidecar can bind a package and manifest digest "
            "under an explicit offline trust store without changing the default "
            "unsigned package or claiming signer authorization."
        ),
        "scope": (
            "Synthetic manifest-only package for cryptographic mechanics. The "
            "Phase 13 offline verifier and package structure are covered by the "
            "report-export suite; this evaluation does not replace it."
        ),
        "checks": checks,
        "metrics": {
            "signature_size_bytes": len(signature.to_bytes()),
            "signature_sha256": hashlib.sha256(signature.to_bytes()).hexdigest(),
            "package_sha256": signature.package_digest,
            "manifest_sha256": signature.manifest_digest,
            "ephemeral_public_key_sha256": hashlib.sha256(
                key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ).hexdigest(),
            "trust_store_sha256": active_store.digest,
            "sign_verify_iterations": SIGNATURE_ITERATIONS,
            "sign_verify_median_ms": round(statistics.median(durations), 3),
            "sign_verify_max_ms": round(max(durations), 3),
            "private_key_persisted": False,
            "production_trust_root": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="JSON evidence path")
    args = parser.parse_args(argv)

    stix = _stix_evaluation()
    signature = _signature_evaluation()
    all_checks = [*stix["checks"], *signature["checks"]]
    failures = [item for item in all_checks if not item["passed"]]
    payload = {
        "phase": "17",
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "label": (
            "Mechanics evaluation only. No detection accuracy, feed conformance, "
            "authorship or production trust is asserted."
        ),
        "extensions": {
            "stix_interoperability": stix,
            "detached_package_signature": signature,
        },
        "checks_total": len(all_checks),
        "checks_passed": len(all_checks) - len(failures),
        "checks_failed": len(failures),
        "all_checks_passed": not failures,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log.info(
        "Evaluation written to %s: %d total, %d passed, %d failed, all_passed=%s",
        str(args.output),
        payload["checks_total"],
        payload["checks_passed"],
        payload["checks_failed"],
        payload["all_checks_passed"],
    )
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
