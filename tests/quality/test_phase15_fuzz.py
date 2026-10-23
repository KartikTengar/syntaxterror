"""Bounded, deterministic adversarial tests for the Phase 15 surfaces.

These are seed-driven structure-aware fuzz tests, not a substitute for a
coverage-guided fuzzer. Every case is generated locally, capped in size and
run under a timeout. A crash or an exception outside the documented vocabulary
is a finding; an explicit rejection is a correct result.
"""

from __future__ import annotations

import importlib.util
import io
import json
import random
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.quality.benchmark import run_static

RANDOM_SEED = 1505


def _local_stix_module():
    path = Path(__file__).resolve().parents[2] / "backend" / "src" / "droidtrace" / "services" / "intel_stix.py"
    spec = importlib.util.spec_from_file_location("phase15_fuzz_stix", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("the STIX module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _random_zip(rng: random.Random, *, entries: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for index in range(entries):
            name = "".join(
                rng.choice("abcdefghijklmnopqrstuvwxyz/._-ABZ0123456789")
                for _ in range(rng.randrange(1, 40))
            )
            data = rng.randbytes(rng.randrange(0, 256))
            archive.writestr(f"{index}-{name}", data)
    return buffer.getvalue()


def _yara_context(raw: bytes, document: dict) -> object:
    from droidtrace_evidence.normalizers.base import NormalizationContext

    return NormalizationContext(
        engine="yara",
        engine_version="fuzz",
        subject_sha256=str(document.get("input_sha256", "0" * 64))[:64].ljust(64, "0"),
        observed_at=datetime(2026, 10, 23, tzinfo=UTC),
        raw_output_format="droidtrace.yara/1.0",
        raw_output_sha256="a" * 64,
        ruleset_digest=str(document.get("rules_sha256", ""))[:64],
    )


def test_zip_inventory_never_escapes_or_crashes(tmp_path: Path) -> None:
    from droidtrace.engines.adapters.zip_inventory import ZipInventoryAdapter
    from droidtrace.engines.base import InvalidOutputError, UnsupportedInputError

    rng = random.Random(RANDOM_SEED)
    base = (Path(__file__).resolve().parents[1] / "fixtures" / "phase15" / "benign.apk").read_bytes()
    cases: list[bytes] = [b"", b"PK\x03\x04", rng.randbytes(512)]
    for _ in range(20):
        mutated = bytearray(base)
        for _ in range(rng.randrange(1, 10)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        cases.append(bytes(mutated))
    for entries in (1, 5, 12):
        cases.append(_random_zip(rng, entries=entries))

    adapter = ZipInventoryAdapter()
    for index, data in enumerate(cases):
        path = tmp_path / f"case-{index}.zip"
        path.write_bytes(data)
        scratch = tmp_path / f"scratch-{index}"
        scratch.mkdir()
        try:
            inventory = adapter.run(path, scratch)
        except (InvalidOutputError, UnsupportedInputError):
            continue
        assert isinstance(inventory, dict)
        assert isinstance(inventory.get("entries"), list)
        assert len(inventory["entries"]) <= 20
        files = [item for item in scratch.rglob("*") if item.is_file()]
        assert files == [scratch / "zip-inventory-report.json"]


def test_static_runner_survives_malformed_apk_structures(tmp_path: Path) -> None:
    from droidtrace_fixtures.apk import ApkSpec, build_apk

    rng = random.Random(RANDOM_SEED + 1)
    for index in range(6):
        if index == 0:
            data = (Path(__file__).resolve().parents[1] / "fixtures" / "phase15" / "truncated.apk").read_bytes()
        else:
            payload = rng.randbytes(rng.randrange(0, 4096))
            if index % 2:
                payload = b"<?xml version='1.0'?><network-security-config>" + payload
            data = build_apk(
                ApkSpec(
                    package=f"org.example.fuzz{index}",
                    extra_entries={
                        f"res/xml/fuzz-{index}.xml": payload,
                        "assets/fuzz.bin": rng.randbytes(rng.randrange(0, 256)),
                    },
                )
            )
        path = tmp_path / f"fuzz-{index}.apk"
        path.write_bytes(data)
        observation = run_static({}, path, timeout=30)
        assert observation.status != "timeout", index
        assert observation.status in {"completed", "invalid_output", "failed"}, index
        if observation.status == "completed":
            assert isinstance(observation.details["complete"], bool)
            assert observation.details["error_count"] <= 100
            assert len(observation.details["rule_ids"]) <= 1000


def test_stix_parser_rejects_without_crashing() -> None:
    module = _local_stix_module()
    rng = random.Random(RANDOM_SEED + 2)
    inputs: list[bytes] = [
        rng.randbytes(length)
        for length in (0, 1, 8, 64, 1024)
    ]
    for depth in (64, 600, 1600):
        inputs.append(
            (
                '{"type":"bundle","objects":['
                + "[" * depth
                + "0"
                + "]" * depth
                + "]}"
            ).encode()
        )
    for _ in range(30):
        pattern = "".join(
            rng.choice("[]'url:value = \\\u202e\u4f60abcdef0123456789")
            for _ in range(rng.randrange(0, 120))
        )
        inputs.append(
            json.dumps(
                {
                    "type": "bundle",
                    "objects": [
                        {
                            "type": "indicator",
                            "id": "indicator--" + str(rng.randrange(10**8)),
                            "pattern": pattern,
                            "pattern_type": rng.choice(["stix", "other", None]),
                            "labels": rng.choice([[1, 2], "labels", None]),
                            "confidence": rng.choice([0, 100, 101, "high", None]),
                        }
                    ],
                }
            ).encode()
        )
    for data in inputs:
        try:
            parsed = module.parse_bundle(data, max_bytes=64 * 1024, max_objects=100)
        except module.StixImportError:
            continue
        assert parsed.indicator_count <= 1
        assert parsed.object_count <= 100
        assert len(parsed.warnings) <= 200


def test_json_report_parser_rejects_deep_nesting() -> None:
    from droidtrace_evidence.normalizers.base import RawReportError, parse_json_report

    with pytest.raises(RawReportError, match="nesting limit"):
        parse_json_report(
            ('{"a":' + "[" * 1600 + "0" + "]" * 1600 + "}").encode()
        )


def test_yara_normalizer_is_bounded_and_only_rejects_documented_inputs() -> None:
    from droidtrace_evidence.normalizers.base import RawReportError
    from droidtrace_evidence.normalizers.yara import normalize

    rng = random.Random(RANDOM_SEED + 3)
    documents: list[bytes] = [rng.randbytes(32), b"[]", b"null"]
    documents.append(('{"a":' + "[" * 1600 + "0" + "]" * 1600 + "}").encode())
    for _ in range(20):
        document = {
            "schema_version": rng.choice(["1.0", "2.0", 1]),
            "engine": rng.choice(["yara", "other", None]),
            "rules_sha256": rng.choice(["a" * 64, "bad", None]),
            "input_sha256": rng.choice(["b" * 64, "bad", None]),
            "rules_loaded": rng.choice([0, 1, 999999]),
            "truncated": rng.choice([True, False, "yes"]),
            "matches": rng.choice(
                [
                    [],
                    [{"rule": "r", "meta": {"severity": "high"}, "strings": []}],
                    [{"rule": 123, "tags": "not-a-list", "strings": "no"}],
                    [None, 1, "x"],
                    "no",
                ]
            ),
        }
        documents.append(json.dumps(document).encode())
    for data in documents:
        try:
            document = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            document = {}
        try:
            result = normalize(data, _yara_context(data, document if isinstance(document, dict) else {}))
        except RawReportError:
            continue
        assert len(result.findings) <= 1000
        assert len(result.diagnostics) <= 1000
        assert all(0.0 <= value <= 1.0 for value in result.coverage.values())


def test_yara_match_and_string_limits_are_enforced() -> None:
    from droidtrace_evidence.normalizers.yara import normalize

    document = {
        "schema_version": "1.0",
        "engine": "yara",
        "engine_version": "fuzz",
        "rules_sha256": "c" * 64,
        "input_sha256": "d" * 64,
        "rules_loaded": 1,
        "truncated": False,
        "matches": [
            {
                "rule": f"rule_{index}",
                "namespace": "fuzz",
                "tags": ["x"] * 100,
                "meta": {f"k{key}": key for key in range(100)},
                "strings": [
                    {
                        "identifier": "$a",
                        "instances": [
                            {"offset": i, "length": i, "data_hex": "00" * 200}
                            for i in range(100)
                        ],
                    }
                ],
            }
            for index in range(1100)
        ],
    }
    raw = json.dumps(document).encode()
    result = normalize(raw, _yara_context(raw, document))
    assert len(result.findings) == 1000
    assert result.coverage["file_scan"] == 0.5
    assert "yara_matches_truncated" in result.skipped_reasons
    for finding in result.findings:
        assert len(finding.tags) <= 50
        assert len(finding.evidence) <= 100
        assert len(finding.evidence[0].data.get("instances", [])) <= 20


def test_indicator_normalizers_do_not_raise_on_hostile_unicode() -> None:
    from droidtrace_evidence import indicators

    rng = random.Random(RANDOM_SEED + 4)
    alphabet = (
        "".join(chr(code) for code in range(32, 127))
        + " \x00\x7f\u202e\u0430\u4f60\U0001f600"
    )
    string_functions = (
        indicators.normalize_hash,
        indicators.normalize_host,
        indicators.normalize_subdomain,
        indicators.normalize_ip,
        indicators.normalize_url,
        indicators.normalize_package_id,
        indicators.normalize_file_path,
        indicators.normalize_vulnerability_reference,
    )
    for _ in range(300):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 120)))
        for function in string_functions:
            indicator = function(value)
            assert isinstance(indicator.valid, bool)
            assert isinstance(indicator.canonical, str)
            assert isinstance(indicator.validation_errors, tuple)
            assert len(indicator.digest) == 64
        coordinate = indicators.normalize_library_coordinate(value, value, value)
        assert isinstance(coordinate.valid, bool)
        rule = indicators.normalize_rule_identity(value, value, ruleset_version=value)
        assert isinstance(rule.valid, bool)


def test_trace_validator_rejects_hostile_json_without_crashing() -> None:
    from droidtrace.dynamic_trace_schema import TraceEnvelope

    rng = random.Random(RANDOM_SEED + 5)
    cases = [b"", b"null", b"[]", rng.randbytes(64)]
    for depth in (64, 600, 1600):
        cases.append(
            (
                '{"manifest":{},"events":[] ,"x":'
                + "[" * depth
                + "0"
                + "]" * depth
                + "}"
            ).encode()
        )
    for data in cases:
        with pytest.raises(ValidationError):
            TraceEnvelope.model_validate_json(data)
