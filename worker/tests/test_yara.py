"""The YARA adapter, runner and normalizer (Phase 14).

The runner is executed as a real isolated process against a real YARA
library. The test does not mock the engine: the point is that a rule pack is
compiled with includes disabled and that a match is reported as a heuristic
indicator rather than as a malware verdict.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from droidtrace.engines.adapters.yara import YaraAdapter, YaraPack
from droidtrace.execution.supervisor import ResourceLimits
from droidtrace_evidence.normalizers.base import NormalizationContext, RawReportError
from droidtrace_evidence.normalizers.yara import normalize
from droidtrace_evidence.version import NORMALIZER_VERSION

pytestmark = pytest.mark.integration

RULES = """rule test_rule : demo malware {
    meta:
        severity = "high"
        description = "A synthetic test rule"
    strings:
        $a = "MZ"
    condition:
        $a
}
"""
INPUT = b"MZ synthetic payload bytes"
RULES_SHA256 = hashlib.sha256(RULES.encode()).hexdigest()
INPUT_SHA256 = hashlib.sha256(INPUT).hexdigest()


def _run_runner(
    tmp_path: Path, *, rules: str = RULES, data: bytes = INPUT, digest: str | None = None
):
    rules_path = tmp_path / "rules.yar"
    input_path = tmp_path / "sample.bin"
    rules_path.write_text(rules, encoding="utf-8")
    input_path.write_bytes(data)
    expected = digest or hashlib.sha256(rules.encode()).hexdigest()
    command = [
        sys.executable,
        "-m",
        "droidtrace.engines.programs.yara_runner",
        str(rules_path),
        str(input_path),
        expected,
    ]
    return subprocess.run(
        command,
        cwd=tmp_path,
        capture_output=True,
        check=False,
        timeout=60,
    )


def _context(
    rules_digest: str = RULES_SHA256, subject_sha256: str = INPUT_SHA256
) -> NormalizationContext:
    return NormalizationContext(
        engine="yara",
        engine_version="3.11.0",
        subject_sha256=subject_sha256,
        observed_at=datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC),
        artifact_id="22222222-2222-2222-2222-222222222222",
        raw_output_format="droidtrace.yara/1.0",
        raw_output_sha256="b" * 64,
        raw_output_object_id="raw-object",
        engine_run_id="11111111-1111-1111-1111-111111111111",
        ruleset_version="fixture:1.0",
        ruleset_digest=rules_digest,
        normalizer_version=NORMALIZER_VERSION,
    )


def test_the_real_runner_scans_and_the_normalizer_reports_a_match(tmp_path: Path) -> None:
    completed = _run_runner(tmp_path)
    assert completed.returncode == 0, completed.stderr.decode("utf-8", errors="replace")
    document = json.loads(completed.stdout)
    assert document["engine"] == "yara"
    assert document["rules_loaded"] == 1
    assert document["rules_sha256"] == RULES_SHA256
    assert document["input_sha256"] == INPUT_SHA256
    assert document["matches"][0]["rule"] == "test_rule"

    result = normalize(completed.stdout, _context())
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "yara.rule.test_rule"
    assert finding.evidence_classification.value == "heuristic"
    assert finding.severity.value == "info"
    assert finding.native_severity == "high"
    assert finding.tags == ("demo", "malware")
    assert finding.provenance.ruleset_digest == RULES_SHA256
    assert finding.evidence[0].data["rule"] == "test_rule"
    assert result.coverage["file_scan"] == 1.0
    assert result.engine_metadata["rules_loaded"] == 1


def test_a_scanned_artifact_with_no_match_is_not_a_clean_verdict(tmp_path: Path) -> None:
    data = b"nothing to see"
    completed = _run_runner(tmp_path, data=data)
    assert completed.returncode == 0
    result = normalize(completed.stdout, _context(subject_sha256=hashlib.sha256(data).hexdigest()))
    assert result.findings == []
    assert result.coverage["file_scan"] == 1.0
    assert result.engine_metadata["rules_loaded"] == 1


def test_rule_includes_are_disabled(tmp_path: Path) -> None:
    rules = 'include "other.yar"\nrule a { condition: true }\n'
    completed = _run_runner(tmp_path, rules=rules)
    assert completed.returncode == 2
    assert b"did not compile" in completed.stderr


def test_a_pack_with_the_wrong_digest_is_refused(tmp_path: Path) -> None:
    completed = _run_runner(tmp_path, digest="f" * 64)
    assert completed.returncode == 2
    assert b"does not match the digest" in completed.stderr


def test_the_normalizer_refuses_a_report_from_another_pack(tmp_path: Path) -> None:
    completed = _run_runner(tmp_path)
    assert completed.returncode == 0
    with pytest.raises(RawReportError, match="different rule pack"):
        normalize(completed.stdout, _context(rules_digest="f" * 64))

    document = json.loads(completed.stdout)
    document["rules_sha256"] = "f" * 64
    with pytest.raises(RawReportError, match="different rule pack"):
        normalize(json.dumps(document).encode(), _context())


def test_a_report_from_another_artifact_is_refused(tmp_path: Path) -> None:
    completed = _run_runner(tmp_path)
    context = replace(_context(), subject_sha256="e" * 64)
    with pytest.raises(RawReportError, match="different artifact"):
        normalize(completed.stdout, context)


def test_a_non_list_tags_value_is_ignored(tmp_path: Path) -> None:
    completed = _run_runner(tmp_path)
    document = json.loads(completed.stdout)
    document["matches"][0]["tags"] = "demo"
    result = normalize(json.dumps(document).encode(), _context())
    assert result.findings[0].tags == ()


def test_the_adapter_binds_one_pack_per_task(tmp_path: Path) -> None:
    executable = tmp_path / "droidtrace-yara"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    pack = YaraPack(
        pack_id="yara_fixture",
        name="fixture",
        version="1.0",
        source="fixture",
        license="test-only",
        rules_sha256=RULES_SHA256,
        rules_text=RULES,
    )
    adapter = YaraAdapter(executable, pack=pack)
    declaration = adapter.capabilities()
    assert declaration.engine == "yara"
    assert declaration.external_network_required is False
    assert declaration.raw_output_format == "droidtrace.yara/1.0"
    assert "malware_verdict" in declaration.unsupported_operations
    assert declaration.ruleset.digest == RULES_SHA256
    assert adapter.rules_digest() == RULES_SHA256

    request = adapter.build_request(
        input_path=tmp_path / "sample.bin",
        scratch=tmp_path,
        timeout_seconds=30,
        limits=ResourceLimits(cpu_seconds=10, memory_mb=128),
        max_output_bytes=1024,
    )
    assert request.argv[0] == str(executable)
    assert request.argv[2] == str(tmp_path / "sample.bin")
    assert request.argv[3] == RULES_SHA256
    assert request.argv[4] == "yara_fixture"
    assert (tmp_path / "rules.yar").read_text(encoding="utf-8") == RULES


class _YaraApi:
    def __init__(self, pack: dict[str, str] | None) -> None:
        self.pack = pack
        self.uploaded: bytes | None = None
        self.uploaded_digest: str | None = None

    async def fetch_yara_pack(self) -> dict[str, str] | None:
        return self.pack

    async def fetch_artifact(self, artifact_id: str) -> bytes:
        return INPUT

    async def upload_raw_output(
        self, artifact_id: str, engine: str, engine_version: str, payload: bytes, **kwargs
    ) -> dict[str, str]:
        self.uploaded = payload
        self.uploaded_digest = hashlib.sha256(self.uploaded).hexdigest()
        return {"object_id": "raw-yara", "sha256": self.uploaded_digest}


def _claim() -> dict[str, object]:
    return {
        "engine_run_id": "11111111-1111-1111-1111-111111111111",
        "engine": "yara",
        "engine_version": "3.11.0",
        "artifact_id": "22222222-2222-2222-2222-222222222222",
        "artifact_sha256": INPUT_SHA256,
        "artifact_size_bytes": len(INPUT),
        "timeout_seconds": 60,
        "resource_limits": {"cpu_seconds": 30, "memory_mb": 256},
        "attempt_number": 1,
    }


async def test_the_orchestrator_does_not_scan_without_an_active_pack(
    tmp_path: Path, monkeypatch
) -> None:
    from droidtrace.engines import registry
    from droidtrace.orchestrator import main as orchestrator

    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    executable = tmp_path / "droidtrace-yara"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    original = registry.ENGINE_REGISTRY.get("yara")
    try:
        registry.register(
            registry.EngineSpec(
                name="yara",
                version="3.11.0",
                integration="integrated",
                executable=executable,
                ruleset_version="active-pack",
            )
        )
        outcome = await orchestrator.execute_task(
            _YaraApi(None),
            orchestrator.WorkerContext(worker_id="w", redis=None, http=None),  # type: ignore[arg-type]
            _claim(),
        )
    finally:
        if original is not None:
            registry.register(original)

    assert outcome.outcome == orchestrator.OUTCOME_UNSUPPORTED_CAPABILITY
    assert "No YARA rule pack" in (outcome.error_detail or "")
    assert "not a no-findings result" in (outcome.error_detail or "")


async def test_the_orchestrator_executes_the_active_pack_end_to_end(
    tmp_path: Path, monkeypatch
) -> None:
    from droidtrace.engines import registry
    from droidtrace.orchestrator import main as orchestrator

    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    executable = tmp_path / "droidtrace-yara"
    executable.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" -m ' 'droidtrace.engines.programs.yara_runner "$@"\n',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    pack = {
        "pack_id": "yara_fixture",
        "name": "fixture",
        "version": "1.0",
        "source": "fixture",
        "license": "test-only",
        "rules_sha256": RULES_SHA256,
        "rules_text": RULES,
    }
    api = _YaraApi(pack)
    original = registry.ENGINE_REGISTRY.get("yara")
    try:
        registry.register(
            registry.EngineSpec(
                name="yara",
                version="3.11.0",
                integration="integrated",
                executable=executable,
                ruleset_version="active-pack",
            )
        )
        outcome = await orchestrator.execute_task(
            api,
            orchestrator.WorkerContext(worker_id="w", redis=None, http=None),  # type: ignore[arg-type]
            _claim(),
        )
    finally:
        if original is not None:
            registry.register(original)

    assert outcome.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS, outcome
    assert outcome.findings_summary[0]["rule_id"] == "yara.rule.test_rule"
    assert outcome.ruleset_version == "yara_fixture:1.0"
    assert api.uploaded is not None
    assert api.uploaded_digest == outcome.raw_output_sha256
    document = json.loads(api.uploaded)
    assert document["rules_sha256"] == RULES_SHA256
