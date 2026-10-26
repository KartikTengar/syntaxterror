"""The Phase 06 engines: signing certificates and software composition.

The tests run the supervised runner programs over synthetic APKs. The
certificate test signs a generated APK with the JDK's own ``keytool`` and
``jarsigner`` when they are present, so the v1 PKCS#7 path is exercised
against a real signature rather than a hand-written ASN.1 blob.

Two claims are kept apart throughout:

* a certificate that is present is not a certificate that was verified, and
* a Tier B library family inferred from DEX names has no artifact version.
"""

from __future__ import annotations

import asyncio
import json
import shlex
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from droidtrace.engines.adapters.certificate import CertificateAdapter
from droidtrace.engines.adapters.sca_adapter import ScaEngineAdapter
from droidtrace.engines.base import UnsupportedInputError
from droidtrace.engines.programs import certificate_runner, sca_runner
from droidtrace.execution.supervisor import ResourceLimits, run_supervised
from droidtrace_evidence.models import EvidenceClassification, EvidenceType
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import NormalizationContext

pytestmark = pytest.mark.integration

SUBJECT_SHA256 = "a" * 64


def _context(engine: str, report_format: str) -> NormalizationContext:
    return NormalizationContext(
        engine=engine,
        engine_version="1.0.0",
        subject_sha256=SUBJECT_SHA256,
        observed_at=datetime(2026, 10, 26, 12, 0, 0, tzinfo=UTC),
        artifact_id="22222222-2222-2222-2222-222222222222",
        raw_output_format=report_format,
        raw_output_sha256="b" * 64,
        raw_output_object_id="raw-object",
        engine_run_id="11111111-1111-1111-1111-111111111111",
        normalizer_version="1.0.0",
    )


def _limits() -> ResourceLimits:
    return ResourceLimits(cpu_seconds=120, memory_mb=1024)


def _runner_script(tmp_path: Path, module: str, name: str) -> Path:
    """A wrapper that starts one runner module with the current interpreter."""
    script = tmp_path / name
    command = " ".join(shlex.quote(part) for part in (sys.executable, "-m", module))
    script.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
    script.chmod(0o755)
    return script


def _sign_apk(apk: Path, directory: Path) -> Path:
    """Sign *apk* with a throwaway v1 (JAR) key, when the JDK provides tools."""
    keytool = shutil.which("keytool")
    jarsigner = shutil.which("jarsigner")
    if keytool is None or jarsigner is None:
        pytest.skip("keytool/jarsigner are not installed in this environment")
    keystore = directory / "test-keystore.jks"
    for command in (
        [
            keytool,
            "-genkeypair",
            "-keystore",
            str(keystore),
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
            "-alias",
            "testkey",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "365",
            "-dname",
            "CN=DroidTrace Test, O=DroidTrace, C=IN",
        ],
        [
            jarsigner,
            "-keystore",
            str(keystore),
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
            str(apk),
            "testkey",
        ],
    ):
        completed = subprocess.run(command, capture_output=True, check=False)
        assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")
    return apk


# --- certificates -----------------------------------------------------------


def test_the_certificate_runner_reports_an_unsigned_package(
    insecure_apk: Path, tmp_path: Path
) -> None:
    report = certificate_runner.analyse(insecure_apk)

    assert report["report_format"] == certificate_runner.REPORT_FORMAT
    assert report["report_schema_version"] == "1.0"
    assert report["input_readable"] is True
    assert report["complete"] is True
    assert report["signer_count"] == 0
    assert report["signers"] == []
    # The absence of a signer is an observation about a readable archive; it
    # is never inferred from a failed read.
    assert report["verification"]["signature_verified"] is False


def test_the_certificate_runner_refuses_a_non_zip(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"not an archive")
    report = certificate_runner.analyse(notes)
    assert report["input_readable"] is False
    assert report["complete"] is False
    assert report["signers"] == []
    assert report["skipped_reasons"]


def test_the_certificate_runner_reads_a_real_v1_signature(
    insecure_apk: Path, tmp_path: Path
) -> None:
    """The PKCS#7 path is exercised against a signature made by jarsigner."""
    _sign_apk(insecure_apk, tmp_path)
    report = certificate_runner.analyse(insecure_apk)

    assert report["input_readable"] is True
    assert report["complete"] is True
    assert report["signer_count"] == 1
    assert "v1" in report["signature_schemes"]
    signer = report["signers"][0]
    assert len(signer["sha256"]) == 64
    assert signer["certificate_fields_parsed"] is True
    assert "DroidTrace Test" in signer["subject"]
    # Reading a certificate is not verifying the APK signature.
    assert report["verification"]["signature_verified"] is False
    assert report["verification"]["python_fallback"] is True


def test_the_certificate_report_normalizes_to_observations(
    insecure_apk: Path, tmp_path: Path
) -> None:
    _sign_apk(insecure_apk, tmp_path)
    report = certificate_runner.analyse(insecure_apk)
    result = normalize_by_format(
        certificate_runner.REPORT_FORMAT,
        json.dumps(report).encode("utf-8"),
        _context("certificates", certificate_runner.REPORT_FORMAT),
    )

    assert result.coverage["certificate_scan"] == 1.0
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "certificates.signer"
    assert finding.evidence_classification is EvidenceClassification.OBSERVED
    assert finding.evidence[0].type is EvidenceType.CERTIFICATE
    assert finding.evidence[0].data["signature_verified"] is False
    assert finding.evidence[0].identifier == report["signers"][0]["sha256"]


def test_an_unsigned_package_produces_an_unsigned_observation(
    insecure_apk: Path,
) -> None:
    report = certificate_runner.analyse(insecure_apk)
    result = normalize_by_format(
        certificate_runner.REPORT_FORMAT,
        json.dumps(report).encode("utf-8"),
        _context("certificates", certificate_runner.REPORT_FORMAT),
    )
    assert [finding.rule_id for finding in result.findings] == ["certificates.no_signer"]
    assert result.coverage["certificate_scan"] == 1.0


def test_a_network_security_config_produces_its_observations() -> None:
    """The normalizer keeps the config's claims separate from proof of use."""
    report = {
        "report_format": certificate_runner.REPORT_FORMAT,
        "report_schema_version": "1.0",
        "input_readable": True,
        "complete": True,
        "signer_count": 0,
        "signers": [],
        "signature_schemes": [],
        "network_security_config": {
            "cleartext_traffic_permitted": True,
            "debug_only_trust": True,
            "custom_trust_anchors": ["user"],
            "parsed": True,
        },
        "verification": {"signature_verified": False},
        "skipped_reasons": [],
        "limitations": [],
    }
    result = normalize_by_format(
        certificate_runner.REPORT_FORMAT,
        json.dumps(report).encode("utf-8"),
        _context("certificates", certificate_runner.REPORT_FORMAT),
    )
    rules = {finding.rule_id for finding in result.findings}
    assert "certificates.network_security_config.cleartext_permitted" in rules
    assert "certificates.network_security_config.debug_trust" in rules
    assert "certificates.network_security_config.custom_trust_anchors" in rules
    cleartext = next(
        finding for finding in result.findings if finding.rule_id.endswith("cleartext_permitted")
    )
    assert "does not prove" in cleartext.description


def test_the_certificate_adapter_runs_the_runner_supervised(
    insecure_apk: Path, tmp_path: Path
) -> None:
    adapter = CertificateAdapter(
        _runner_script(tmp_path, "droidtrace.engines.programs.certificate_runner", "certificates")
    )
    assert adapter.accepts(insecure_apk) is True
    request = adapter.build_request(
        input_path=insecure_apk,
        scratch=tmp_path,
        timeout_seconds=60,
        limits=_limits(),
        max_output_bytes=1024 * 1024,
    )
    result = asyncio.run(run_supervised(request))
    assert result.exit_code == 0, result.stderr.decode("utf-8", "replace")

    raw = adapter.collect_raw_output(result, scratch=tmp_path)
    assert raw is not None
    assert raw.format == certificate_runner.REPORT_FORMAT
    assert adapter.report_is_complete(raw.data) is True
    assert adapter.tool_version(result, scratch=tmp_path) == "1.0.0"


def test_the_certificate_adapter_refuses_a_non_zip(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"not an archive")
    adapter = CertificateAdapter(
        _runner_script(tmp_path, "droidtrace.engines.programs.certificate_runner", "certificates")
    )
    with pytest.raises(UnsupportedInputError):
        adapter.build_request(
            input_path=notes,
            scratch=tmp_path,
            timeout_seconds=60,
            limits=_limits(),
            max_output_bytes=1024 * 1024,
        )


# --- software composition ---------------------------------------------------


def _library_apk(tmp_path: Path) -> Path:
    """An APK with a second DEX whose classes name known library families."""
    from droidtrace_fixtures.apk import ApkSpec, build_apk
    from droidtrace_fixtures.dex import DexClass, DexMethod, build_dex

    extra = build_apk(
        ApkSpec(
            package="org.example.libraries",
            dex_classes=[
                DexClass(
                    descriptor="Lorg/example/libraries/MainActivity;",
                    methods=[DexMethod("onCreate")],
                )
            ],
            extra_entries={
                "classes2.dex": build_dex(
                    [
                        DexClass(descriptor="Landroidx/core/app/ActivityCompat;"),
                        DexClass(descriptor="Lcom/squareup/okhttp3/OkHttpClient;"),
                    ]
                )
            },
        )
    )
    path = tmp_path / "libraries.apk"
    path.write_bytes(extra)
    return path


def test_the_sca_runner_scans_every_dex_member(tmp_path: Path) -> None:
    apk = _library_apk(tmp_path)
    report = sca_runner.analyse(apk)

    assert report["report_format"] == sca_runner.REPORT_FORMAT
    assert report["complete"] is True
    assert report["dex_members_scanned"] == 2
    families = {component["name"]: component for component in report["tier_b_identifications"]}
    assert "androidx-libraries" in families
    assert "okhttp" in families
    for component in families.values():
        # The APK does not carry the artifact version; none is invented.
        assert component["version"] is None
        assert component["version_state"] == "version_unknown"
    assert report["vulnerability_matching"]["state"] == "not_configured"
    assert any("snapshot" in reason for reason in report["skipped_reasons"])


def test_the_sca_report_carries_a_cyclonedx_inventory(tmp_path: Path) -> None:
    """The SBOM is built from the same evidence, with no invented version."""
    apk = _library_apk(tmp_path)
    report = sca_runner.analyse(apk)
    sbom = report["sbom"]

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.4"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["version"] == 1
    assert isinstance(sbom["metadata"], dict)
    assert sbom["metadata"]["tools"][0]["name"] == "droidtrace-sca"

    components = {component["name"]: component for component in sbom["components"]}
    assert set(components) == {"androidx-libraries", "okhttp"}
    for component in components.values():
        assert "version" not in component
        assert "@unknown" not in component["purl"]
        properties = {item["name"]: item["value"] for item in component["properties"]}
        assert properties["droidtrace:version_state"] == "version_unknown"

    metadata = {item["name"]: item["value"] for item in sbom["metadata"]["properties"]}
    assert metadata["droidtrace:unknown_version_count"] == str(len(components))


def test_the_sca_runner_reports_a_missing_snapshot_honestly(tmp_path: Path) -> None:
    apk = _library_apk(tmp_path)
    report = sca_runner.analyse(apk, tmp_path / "missing-snapshot.json")
    assert report["vulnerability_matching"]["state"] == "source_unavailable"
    assert report["vulnerability_matching"]["matches"] == []
    assert report["complete"] is True


def test_the_sca_report_normalizes_without_inventing_a_version(tmp_path: Path) -> None:
    apk = _library_apk(tmp_path)
    report = sca_runner.analyse(apk)
    result = normalize_by_format(
        sca_runner.REPORT_FORMAT,
        json.dumps(report).encode("utf-8"),
        _context("sca", sca_runner.REPORT_FORMAT),
    )
    assert result.coverage["sca_component_scan"] == 1.0
    assert result.coverage["sca_vulnerability_matching"] == 0.0
    findings = [finding for finding in result.findings if finding.rule_id == "sca.component.tier_b"]
    assert findings
    for finding in findings:
        assert finding.evidence_classification is EvidenceClassification.HEURISTIC
        evidence = finding.evidence[0]
        assert evidence.data["version"] is None
        assert evidence.data["version_state"] == "version_unknown"


def test_a_configured_osv_snapshot_is_matched_offline(tmp_path: Path) -> None:
    apk = _library_apk(tmp_path)
    snapshot = tmp_path / "osv.json"
    snapshot.write_text(
        json.dumps(
            {
                "advisories": {
                    "CVE-2026-0001": {
                        "ecosystem": "maven",
                        "name": "androidx-libraries",
                        "range": "..0.0.0",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report = sca_runner.analyse(apk, snapshot)
    matching = report["vulnerability_matching"]
    assert matching["state"] == "completed"
    assert matching["snapshot_digest"]
    # With an unknown component version, the matcher must not claim an exact
    # match; the advisory is recorded as a candidate at most.
    for match in matching["matches"]:
        assert match["state"] in {
            "candidate",
            "no_matching_advisory",
            "source_unavailable",
            "version_unknown",
        }
    matched = next(
        match for match in matching["matches"] if match.get("advisory_id") == "CVE-2026-0001"
    )
    # The package matches, but the APK carries no version, so no exact match
    # is claimed.
    assert matched["state"] == "version_unknown"


def test_the_sca_adapter_runs_the_runner_supervised(tmp_path: Path) -> None:
    apk = _library_apk(tmp_path)
    adapter = ScaEngineAdapter(
        _runner_script(tmp_path, "droidtrace.engines.programs.sca_runner", "sca")
    )
    assert adapter.accepts(apk) is True
    request = adapter.build_request(
        input_path=apk,
        scratch=tmp_path,
        timeout_seconds=60,
        limits=_limits(),
        max_output_bytes=1024 * 1024,
    )
    result = asyncio.run(run_supervised(request))
    assert result.exit_code == 0, result.stderr.decode("utf-8", "replace")

    raw = adapter.collect_raw_output(result, scratch=tmp_path)
    assert raw is not None
    assert raw.format == sca_runner.REPORT_FORMAT
    assert adapter.report_is_complete(raw.data) is True
    assert adapter.tool_version(result, scratch=tmp_path) == "1.0.0"


def test_the_sca_adapter_refuses_a_non_zip(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"not an archive")
    adapter = ScaEngineAdapter(
        _runner_script(tmp_path, "droidtrace.engines.programs.sca_runner", "sca")
    )
    with pytest.raises(UnsupportedInputError):
        adapter.build_request(
            input_path=notes,
            scratch=tmp_path,
            timeout_seconds=60,
            limits=_limits(),
            max_output_bytes=1024 * 1024,
        )
