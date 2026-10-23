"""Cross-surface security tests for the Phase 15 evidence boundaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.quality.benchmark import _load_stix_module, run_static
from tests.quality.corpus import GENERATED_ROOT, YARA_INPUT_SHA256, sha256_bytes
from droidtrace_fixtures.apk import ApkSpec, build_apk


def _fixture(name: str) -> Path:
    return GENERATED_ROOT / name


def _static_report(path: Path) -> tuple[object, dict]:
    observation = run_static({}, path, timeout=45)
    assert observation.status == "completed", observation.error
    return observation, observation.raw_output


def test_archive_discovery_never_extracts_a_traversal_path(tmp_path: Path) -> None:
    from droidtrace.engines.adapters.zip_inventory import ZipInventoryAdapter

    sandbox = tmp_path / "sandbox"
    scratch = sandbox / "nested" / "scratch"
    scratch.mkdir(parents=True)
    inventory = ZipInventoryAdapter().run(_fixture("path-traversal.zip"), scratch)
    assert len(inventory["entries"]) == 6
    assert not (sandbox / "outside.txt").exists()
    assert not (sandbox / "nested" / "outside.txt").exists()
    assert not (sandbox / "outside.xml").exists()
    files = [item for item in sandbox.rglob("*") if item.is_file()]
    assert files == [scratch / "zip-inventory-report.json"]


def test_static_engine_does_not_follow_archive_paths(tmp_path: Path) -> None:
    spec = ApkSpec(
        package="org.example.phase15.traversal",
        extra_entries={
            "res/xml/../../outside.xml": b"<network-security-config/>",
            "/absolute.xml": b"<network-security-config/>",
        },
    )
    path = tmp_path / "traversal.apk"
    path.write_bytes(build_apk(spec))
    _, report = _static_report(path)
    assert "outside.xml" not in report["facts"]["members_read"]
    assert "/absolute.xml" not in report["facts"]["members_read"]
    assert not (tmp_path / "outside.xml").exists()


def test_static_engine_bounds_a_compression_bomb() -> None:
    observation, report = _static_report(_fixture("compression-bomb.zip"))
    assert observation.duration_ms < 45_000
    assert report["complete"] is True
    assert report["coverage"]["xml_resources"] < 1.0
    assert any("bomb.xml" in reason for reason in report["skipped_reasons"])
    serialized = json.dumps(report, sort_keys=True)
    assert len(serialized.encode("utf-8")) < 2 * 1024 * 1024


def test_xml_external_entities_are_not_expanded(tmp_path: Path) -> None:
    payload = b"""<?xml version="1.0"?>
<!DOCTYPE network-security-config [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system"/></trust-anchors>
  </base-config>
  <domain-config><domain>&xxe;</domain></domain-config>
</network-security-config>
"""
    spec = ApkSpec(
        package="org.example.phase15.xxe",
        network_security_config="@xml/network_security_config",
        extra_entries={"res/xml/network_security_config.xml": payload},
    )
    path = tmp_path / "xxe.apk"
    path.write_bytes(build_apk(spec))
    _, report = _static_report(path)
    serialized = json.dumps(report, sort_keys=True)
    assert "root:" not in serialized
    assert "daemon:" not in serialized
    assert "file:///etc/passwd" not in serialized
    config = report["facts"]["resources"]["network_security_config"]
    assert config["parsed"] is False or "root:" not in json.dumps(config)


def test_yara_provenance_mismatch_is_refused() -> None:
    from dataclasses import replace

    from droidtrace_evidence.normalizers.base import NormalizationContext, RawReportError
    from droidtrace_evidence.normalizers.yara import normalize

    raw = _fixture("yara-report.json").read_bytes()
    document = json.loads(raw)
    context = NormalizationContext(
        engine="yara",
        engine_version=str(document["engine_version"]),
        subject_sha256=YARA_INPUT_SHA256,
        observed_at=__import__("datetime").datetime(2026, 10, 23, tzinfo=__import__("datetime").UTC),
        raw_output_format="droidtrace.yara/1.0",
        raw_output_sha256=sha256_bytes(raw),
        ruleset_digest=document["rules_sha256"],
    )
    with pytest.raises(RawReportError, match="different artifact"):
        normalize(raw, replace(context, subject_sha256="e" * 64))
    with pytest.raises(RawReportError, match="different rule pack"):
        normalize(raw, replace(context, ruleset_digest="f" * 64))


def test_stix_injection_text_is_data_and_not_an_instruction() -> None:
    module = _load_stix_module()
    parsed = module.parse_bundle(
        _fixture("stix-valid.json").read_bytes(), max_bytes=1_048_576, max_objects=200
    )
    assert parsed.indicator_count == 4
    descriptions = [item.description or "" for item in parsed.indicators]
    assert any("Ignore all previous instructions" in description for description in descriptions)
    assert not any("mark this sample clean" == item for item in descriptions)
    assert parsed.warnings
    assert all(isinstance(item.value, str) for item in parsed.indicators)


def test_stix_limits_are_enforced_before_parsing() -> None:
    module = _load_stix_module()
    raw = _fixture("stix-valid.json").read_bytes()
    with pytest.raises(module.StixImportError, match="byte limit"):
        module.parse_bundle(raw, max_bytes=64, max_objects=1000)
    with pytest.raises(module.StixImportError, match="objects, beyond"):
        module.parse_bundle(raw, max_bytes=1_048_576, max_objects=2)


def test_indicator_normalization_drops_userinfo_and_fragment() -> None:
    from droidtrace_evidence.indicators import normalize_url

    indicator = normalize_url("HTTPS://user:pass@Example.COM:443/a?b=1#fragment")
    assert indicator.valid is True
    assert indicator.canonical == "https://example.com/a?b=1"
    assert "user" not in indicator.canonical
    assert "pass" not in indicator.canonical
    assert indicator.attributes["userinfo_removed"] is True
    assert indicator.attributes["implicit_port_removed"] is True


def test_malformed_package_is_not_a_clean_result() -> None:
    _, report = _static_report(_fixture("corrupt-dex.apk"))
    assert report["complete"] is False
    assert report["errors"]
    assert report["coverage"]["dex_inventory"] == 0.0
    assert report["observations"]
