"""The first-party static engine (Phase 05).

The engine was delivered as source in Phase 05 but was not connected to the
worker registry or the worker image, so a request for ``droidtrace-static``
was answered with ``unsupported_capability``. These tests are the acceptance
evidence for the connection:

* the vendored rule catalogue matches the shared source of truth;
* the real runner program analyses a synthetic APK under the supervisor;
* the raw report normalizes into findings through the shared contract.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from droidtrace.engines.adapters.static import StaticAdapter
from droidtrace.execution.supervisor import ResourceLimits, run_supervised
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import NormalizationContext

pytestmark = pytest.mark.integration

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SHARED_CATALOGUE = REPOSITORY_ROOT / "shared" / "static-rules" / "droidtrace-static-rules.json"
VENDORED_CATALOGUE = (
    REPOSITORY_ROOT / "worker" / "src" / "droidtrace_static_rules" / "droidtrace-static-rules.json"
)


def _limits() -> ResourceLimits:
    return ResourceLimits(cpu_seconds=120, memory_mb=2048)


def test_the_vendored_catalogue_matches_the_shared_source() -> None:
    """The generated copy is never allowed to drift from the shared source."""
    assert VENDORED_CATALOGUE.is_file(), "run python3 scripts/sync_static_rules.py"
    assert (
        hashlib.sha256(VENDORED_CATALOGUE.read_bytes()).digest()
        == hashlib.sha256(SHARED_CATALOGUE.read_bytes()).digest()
    )


def test_the_registry_runs_the_static_engine(tmp_path: Path) -> None:
    """The engine is integrated, not declared."""
    from droidtrace.engines import registry

    spec = registry.resolve("droidtrace-static")
    assert spec is not None
    assert spec.is_integrated is True
    assert spec.adapter is not None
    assert spec.adapter.name == "droidtrace-static"


def test_the_real_static_runner_analyses_a_synthetic_apk(
    tmp_path: Path, insecure_apk: Path
) -> None:
    """The real runner program parses the manifest and evaluates the rules."""
    script = tmp_path / "droidtrace-static"
    script.write_text(
        f"#!/bin/sh\nexec {shlex.quote(sys.executable)} "
        f'-m droidtrace.engines.programs.static_runner "$@"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)

    adapter = StaticAdapter(script)
    request = adapter.build_request(
        input_path=insecure_apk,
        scratch=tmp_path,
        timeout_seconds=120,
        limits=_limits(),
        max_output_bytes=1024 * 1024,
    )
    result = asyncio.run(run_supervised(request))
    assert result.exit_code == 0, result.stderr.decode("utf-8", errors="replace")

    raw = adapter.collect_raw_output(result, scratch=tmp_path)
    assert raw is not None
    document = json.loads(raw.data.decode("utf-8"))
    assert document["report_format"] == "droidtrace.static.report/1.0"
    assert document["engine"] == "droidtrace-static"
    assert document["complete"] is True
    assert document["catalogue"]["rule_count"] == 20
    assert document["observations"], "the insecure fixture must produce observations"

    context = NormalizationContext(
        engine="droidtrace-static",
        engine_version="1.0.0",
        subject_sha256=hashlib.sha256(insecure_apk.read_bytes()).hexdigest(),
        observed_at=datetime(2026, 10, 24, 12, 0, 0, tzinfo=UTC),
        raw_output_format=raw.format,
        raw_output_sha256=hashlib.sha256(raw.data).hexdigest(),
        normalizer_version="1.0.0",
    )
    normalized = normalize_by_format(raw.format, raw.data, context)
    assert normalized.findings
    assert all(finding.engine == "droidtrace-static" for finding in normalized.findings)
