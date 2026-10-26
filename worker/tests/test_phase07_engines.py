"""The Phase 07 safe-archive engines.

The five modes are one supervised runner program. The tests build a single
synthetic archive that carries one of each signal, run every mode through the
runner and normalizer, and check that a hit stays an observation. Nothing is
extracted, executed or fetched.
"""

from __future__ import annotations

import asyncio
import io
import json
import shlex
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from droidtrace.engines.adapters.elf_jni import ElfJniAdapter
from droidtrace.engines.adapters.entropy_analysis import EntropyAnalysisAdapter
from droidtrace.engines.adapters.nested_artifacts import NestedArtifactsAdapter
from droidtrace.engines.adapters.packer_signals import PackerSignalsAdapter
from droidtrace.engines.adapters.zip_inventory import ZipInventoryAdapter
from droidtrace.engines.base import UnsupportedInputError
from droidtrace.engines.programs import phase07_runner
from droidtrace.execution.supervisor import ResourceLimits, run_supervised
from droidtrace_evidence.models import EvidenceClassification
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import NormalizationContext

pytestmark = pytest.mark.integration

ENGINES = (
    "zip_inventory",
    "nested_artifacts",
    "entropy_analysis",
    "packer_signals",
    "elf_jni",
)

ADAPTERS = {
    "zip_inventory": ZipInventoryAdapter,
    "nested_artifacts": NestedArtifactsAdapter,
    "entropy_analysis": EntropyAnalysisAdapter,
    "packer_signals": PackerSignalsAdapter,
    "elf_jni": ElfJniAdapter,
}


def _context(engine: str, report_format: str) -> NormalizationContext:
    return NormalizationContext(
        engine=engine,
        engine_version="1.0.0",
        subject_sha256="a" * 64,
        observed_at=datetime(2026, 10, 26, 12, 0, 0, tzinfo=UTC),
        artifact_id="22222222-2222-2222-2222-222222222222",
        raw_output_format=report_format,
        raw_output_sha256="b" * 64,
        raw_output_object_id="raw-object",
        engine_run_id="11111111-1111-1111-1111-111111111111",
        normalizer_version="1.0.0",
    )


def _nested_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inside.txt", b"nested")
    return buffer.getvalue()


@pytest.fixture
def signal_apk(tmp_path: Path) -> Path:
    """One archive that exercises every Phase 07 mode."""
    from droidtrace_fixtures.apk import ApkSpec, build_apk
    from droidtrace_fixtures.dex import DexClass, DexMethod

    apk = build_apk(
        ApkSpec(
            package="org.example.phase07",
            dex_classes=[
                DexClass(
                    descriptor="Lorg/example/phase07/MainActivity;",
                    methods=[DexMethod("onCreate")],
                )
            ],
            extra_entries={
                "assets/inner.zip": _nested_zip(),
                "assets/UPX-payload.bin": b"UPX" + b"\x00" * 64,
                "assets/photo.jpg.exe": b"not really an image",
                "assets/encrypted.bin": bytes(range(256)) * 8,
            },
            native_libraries=["libnative.so"],
        )
    )
    path = tmp_path / "signals.apk"
    path.write_bytes(apk)
    return path


def _runner_script(tmp_path: Path) -> Path:
    script = tmp_path / "phase07"
    command = " ".join(
        shlex.quote(part)
        for part in (sys.executable, "-m", "droidtrace.engines.programs.phase07_runner")
    )
    script.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
    script.chmod(0o755)
    return script


# --- the reports ------------------------------------------------------------


def test_every_mode_produces_its_own_complete_report(signal_apk: Path) -> None:
    for mode in ENGINES:
        report = phase07_runner.analyse(signal_apk, mode)
        assert report["report_format"] == phase07_runner.REPORT_FORMATS[mode]
        assert report["report_schema_version"] == "1.0"
        assert report["engine"] == mode
        assert report["complete"] is True
        assert report["input_size_bytes"] == signal_apk.stat().st_size
        assert len(report["input_sha256"]) == 64
        assert phase07_runner.RESULT_KEYS[mode] in report
        assert report["limitations"]


def test_the_zip_inventory_records_naming_anomalies(signal_apk: Path) -> None:
    report = phase07_runner.analyse(signal_apk, "zip_inventory")
    inventory = report["inventory"]
    assert "assets/photo.jpg.exe" in inventory["entries"]
    assert inventory["metadata"]["has_double_extensions"] is True
    assert inventory["metadata"]["has_executables"] is True
    assert any("double_extension" in item for item in inventory["anomalies"])


def test_the_nested_mode_finds_the_embedded_archive(signal_apk: Path) -> None:
    report = phase07_runner.analyse(signal_apk, "nested_artifacts")
    nested = report["nested"]
    assert [entry["entry_name"] for entry in nested] == ["assets/inner.zip"]
    assert nested[0]["format_hint"] == "zip"


def test_the_entropy_mode_measures_the_high_entropy_entry(signal_apk: Path) -> None:
    report = phase07_runner.analyse(signal_apk, "entropy_analysis")
    entries = {entry["entry_name"]: entry for entry in report["entries"] if entry.get("entry_name")}
    assert entries["assets/encrypted.bin"]["entropy"] >= 7.0


def test_the_packer_mode_records_packer_and_masquerade_signals(signal_apk: Path) -> None:
    report = phase07_runner.analyse(signal_apk, "packer_signals")
    entries = {entry["entry_name"]: entry for entry in report["entries"] if entry.get("entry_name")}
    assert entries["assets/UPX-payload.bin"]["signals"]["is_packer"] is True
    assert entries["assets/photo.jpg.exe"]["signals"]["is_masquerade"] is True


def test_the_elf_mode_reads_the_native_library(signal_apk: Path) -> None:
    report = phase07_runner.analyse(signal_apk, "elf_jni")
    entries = {entry["entry_name"]: entry for entry in report["entries"] if entry.get("entry_name")}
    native = entries["lib/arm64-v8a/libnative.so"]
    assert native["is_native_library"] is True
    assert native["elf"]["is_elf"] is True


# --- normalizers ------------------------------------------------------------


def test_each_report_normalizes_with_its_own_rule(signal_apk: Path) -> None:
    expected = {
        "zip_inventory": "zip_inventory.double_extension",
        "nested_artifacts": "nested_artifacts.embedded_archive",
        "entropy_analysis": "entropy_analysis.high_entropy",
        "packer_signals": "packer_signals.packer",
        "elf_jni": "elf_jni.native_library",
    }
    for mode, rule_id in expected.items():
        report = phase07_runner.analyse(signal_apk, mode)
        result = normalize_by_format(
            phase07_runner.REPORT_FORMATS[mode],
            json.dumps(report).encode("utf-8"),
            _context(mode, phase07_runner.REPORT_FORMATS[mode]),
        )
        assert result.coverage["archive_scan"] == 1.0
        assert rule_id in {finding.rule_id for finding in result.findings}


def test_an_archive_signal_is_never_a_verdict(signal_apk: Path) -> None:
    for mode in ENGINES:
        report = phase07_runner.analyse(signal_apk, mode)
        result = normalize_by_format(
            phase07_runner.REPORT_FORMATS[mode],
            json.dumps(report).encode("utf-8"),
            _context(mode, phase07_runner.REPORT_FORMATS[mode]),
        )
        for finding in result.findings:
            assert finding.evidence_classification in {
                EvidenceClassification.OBSERVED,
                EvidenceClassification.HEURISTIC,
            }
            assert finding.severity.value in {"info", "low"}


# --- the supervised adapters ------------------------------------------------


def test_the_five_adapters_run_through_the_supervisor(signal_apk: Path, tmp_path: Path) -> None:
    executable = _runner_script(tmp_path)
    for mode in ENGINES:
        adapter = ADAPTERS[mode](executable)
        assert adapter.accepts(signal_apk) is True
        request = adapter.build_request(
            input_path=signal_apk,
            scratch=tmp_path,
            timeout_seconds=60,
            limits=ResourceLimits(cpu_seconds=60, memory_mb=512),
            max_output_bytes=1024 * 1024,
        )
        result = asyncio.run(run_supervised(request))
        assert result.exit_code == 0, result.stderr.decode("utf-8", "replace")
        raw = adapter.collect_raw_output(result, scratch=tmp_path)
        assert raw is not None
        assert raw.format == phase07_runner.REPORT_FORMATS[mode]
        assert adapter.report_is_complete(raw.data) is True
        assert adapter.tool_version(result, scratch=tmp_path) == "1.0.0"


def test_the_adapters_refuse_a_non_zip(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"not an archive")
    executable = _runner_script(tmp_path)
    for mode in ENGINES:
        adapter = ADAPTERS[mode](executable)
        assert adapter.accepts(notes) is False
        with pytest.raises(UnsupportedInputError):
            adapter.build_request(
                input_path=notes,
                scratch=tmp_path,
                timeout_seconds=60,
                limits=ResourceLimits(cpu_seconds=60, memory_mb=512),
                max_output_bytes=1024 * 1024,
            )
