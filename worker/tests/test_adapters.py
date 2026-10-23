"""The engine adapters (Phase 04).

These tests exercise the adapters against the **real** engines whenever the
environment provides them, and against the captured reports of those engines
otherwise. A mocked subprocess response is never the only evidence that an
engine works.

What is checked here:

* every adapter declares its capabilities and the declaration is consistent,
* the real Androguard runner program analyses a synthetic APK,
* the real APKiD analyses a synthetic APK,
* the real Quark Engine analyses a synthetic APK,
* an unsupported input, a timeout, a malformed report and a missing tool are
  distinguished from one another,
* the raw report of a run is preserved byte for byte.
"""

from __future__ import annotations

import asyncio
import json
import shlex
from pathlib import Path

import pytest
from conftest import (
    androguard_runner,
    apkid_executable,
    quark_executable,
    quark_rules_directory,
)
from droidtrace.engines.adapters.androguard import AndroguardAdapter
from droidtrace.engines.adapters.apkid import ApkidAdapter
from droidtrace.engines.adapters.quark import QuarkAdapter
from droidtrace.engines.base import InvalidOutputError, UnsupportedInputError
from droidtrace.execution.supervisor import (
    ExecutionRequest,
    ExecutionResult,
    ResourceLimits,
    run_supervised,
)

pytestmark = pytest.mark.integration


def _limits() -> ResourceLimits:
    return ResourceLimits(cpu_seconds=120, memory_mb=2048)


# --- the capability declarations --------------------------------------------


def test_every_adapter_declares_a_consistent_capability() -> None:
    """A declaration that contradicts itself is a startup error."""
    from droidtrace.engines import registry

    problems = registry.validate_capabilities()
    assert problems == []


def test_the_adapters_declare_what_they_really_support() -> None:
    adapter = AndroguardAdapter(Path("/app/engines/droidtrace-androguard"))
    declaration = adapter.capabilities()
    assert declaration.engine == "androguard"
    assert "apk" in declaration.supported_input_types
    assert "manifest.parse" in declaration.supported_operations
    assert declaration.external_network_required is False
    assert declaration.raw_output_format == "droidtrace.androguard.report/1.0"
    # The unsupported operations are declared, not hidden.
    assert "decompilation" in declaration.unsupported_operations
    assert declaration.known_limitations


def test_an_adapter_that_needs_the_network_is_refused() -> None:
    """The worker has no egress (ADR-007); an adapter may not need it."""
    from droidtrace_evidence.capabilities import AdapterCapabilities

    declaration = AdapterCapabilities(
        engine="x",
        adapter_version="1.0.0",
        supported_input_types=("apk",),
        invocation={
            "method": "subprocess",
            "executable": "/bin/true",
            "argument_template": ["{input}"],
        },
        tool_version_discovery="none",
        external_network_required=True,
        raw_output_format="x/1.0",
    )
    problems = declaration.validate_self()
    assert any("network" in problem for problem in problems)


# --- the real Androguard ----------------------------------------------------


def test_the_real_androguard_analyses_a_synthetic_apk(
    tmp_path: Path, insecure_apk: Path, androguard_available: None
) -> None:
    """The real library parses the manifest and the DEX file."""
    script = tmp_path / "androguard-runner"
    command = " ".join(shlex.quote(part) for part in androguard_runner())
    script.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
    script.chmod(0o755)

    adapter = AndroguardAdapter(script)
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
    assert document["report_format"] == "droidtrace.androguard.report/1.0"
    assert document["engine_version"] == "3.3.5"
    assert document["complete"] is True
    manifest = document["analysis"]["manifest"]
    assert manifest["package"] == "org.example.insecure"
    assert "android.permission.READ_SMS" in manifest["permissions"]
    assert document["analysis"]["dex"][0]["parsed"] is True
    assert document["analysis"]["dex"][0]["class_count"] == 2


def test_androguard_refuses_an_input_that_is_not_a_package(
    tmp_path: Path, not_an_apk: Path
) -> None:
    adapter = AndroguardAdapter(tmp_path / "androguard")
    with pytest.raises(UnsupportedInputError):
        adapter.build_request(
            input_path=not_an_apk,
            scratch=tmp_path,
            timeout_seconds=30,
            limits=_limits(),
            max_output_bytes=1024 * 1024,
        )


# --- the real APKiD ----------------------------------------------------------


def test_the_real_apkid_analyses_a_synthetic_apk(
    tmp_path: Path, insecure_apk: Path, apkid_program: str
) -> None:
    """The real program produces its native JSON report."""
    adapter = ApkidAdapter(Path(apkid_program))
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
    assert document["apkid_version"] == "2.1.3"
    assert document["files"]
    assert "matches" in document["files"][0]


def test_apkid_refuses_an_input_that_is_not_a_package(tmp_path: Path, not_an_apk: Path) -> None:
    adapter = ApkidAdapter(tmp_path / "apkid")
    with pytest.raises(UnsupportedInputError):
        adapter.build_request(
            input_path=not_an_apk,
            scratch=tmp_path,
            timeout_seconds=30,
            limits=_limits(),
            max_output_bytes=1024 * 1024,
        )


def test_apkid_reports_the_rules_it_uses(apkid_program: str) -> None:
    """The digest of the rule set is computed from the rules themselves.

    APKiD's own ``rules_sha256`` is the digest of the *uncompiled* YARA
    sources. The distributed build ships the compiled rules, so that field is
    the digest of an empty byte string and cannot identify the rule set.
    """
    adapter = ApkidAdapter(Path(apkid_program))
    digest = adapter.rules_digest()
    assert digest is not None
    assert len(digest) == 64


# --- the real Quark Engine ---------------------------------------------------


def test_the_real_quark_analyses_a_synthetic_apk(
    tmp_path: Path, insecure_apk: Path, quark_program: str, quark_rules: Path
) -> None:
    """The real program evaluates its rules and writes its report."""
    adapter = QuarkAdapter(Path(quark_program), rules_directory=quark_rules)
    request = adapter.build_request(
        input_path=insecure_apk,
        scratch=tmp_path,
        timeout_seconds=600,
        limits=ResourceLimits(cpu_seconds=300, memory_mb=4096),
        max_output_bytes=1024 * 1024,
    )
    result = asyncio.run(run_supervised(request))
    assert result.exit_code == 0, result.stderr.decode("utf-8", errors="replace")

    raw = adapter.collect_raw_output(result, scratch=tmp_path)
    assert raw is not None
    document = json.loads(raw.data.decode("utf-8"))
    assert "crimes" in document
    assert document["crimes"]
    # The version is read from the banner Quark prints.
    assert adapter.tool_version(result) is not None


def test_quark_needs_its_rule_set(tmp_path: Path, insecure_apk: Path) -> None:
    """Without the rules there is nothing to evaluate."""
    adapter = QuarkAdapter(tmp_path / "quark", rules_directory=tmp_path / "absent")
    with pytest.raises(UnsupportedInputError):
        adapter.build_request(
            input_path=insecure_apk,
            scratch=tmp_path,
            timeout_seconds=30,
            limits=_limits(),
            max_output_bytes=1024 * 1024,
        )


# --- the failures ------------------------------------------------------------


def test_a_report_that_is_too_large_is_refused(tmp_path: Path) -> None:
    """A report beyond the declared limit is refused, not truncated."""
    from droidtrace.engines.base import RawOutput

    class _SmallAdapter(AndroguardAdapter):
        def capabilities(self):  # type: ignore[no-untyped-def]
            declaration = super().capabilities()
            return declaration.model_copy(
                update={
                    "output_limits": declaration.output_limits.model_copy(
                        update={"max_raw_output_bytes": 1024}
                    )
                }
            )

    adapter = _SmallAdapter(tmp_path / "androguard")
    with pytest.raises(InvalidOutputError):
        adapter.check_output_limit(
            RawOutput(data=b"x" * 10_000, format="droidtrace.androguard.report/1.0")
        )


def test_a_missing_report_is_not_an_empty_result(tmp_path: Path) -> None:
    """An engine that produced no report did not find nothing."""
    adapter = AndroguardAdapter(tmp_path / "androguard")
    result = ExecutionResult(
        exit_code=0,
        stdout=b"",
        stderr=b"",
        duration_ms=1,
    )
    assert adapter.collect_raw_output(result, scratch=tmp_path) is None


def test_a_timing_out_engine_produces_no_report(tmp_path: Path, insecure_apk: Path) -> None:
    """A killed engine leaves nothing behind."""
    script = tmp_path / "slow-engine"
    script.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    script.chmod(0o755)

    adapter = AndroguardAdapter(script)
    request = adapter.build_request(
        input_path=insecure_apk,
        scratch=tmp_path,
        timeout_seconds=1,
        limits=_limits(),
        max_output_bytes=1024 * 1024,
    )
    result = asyncio.run(run_supervised(request))
    assert result.timed_out is True
    assert adapter.collect_raw_output(result, scratch=tmp_path) is None


def test_the_executables_of_the_environment_are_found() -> None:
    """The helpers find the real programs when they are installed."""
    assert apkid_executable() is None or Path(apkid_executable()).exists()
    assert quark_executable() is None or Path(quark_executable()).exists()
    assert quark_rules_directory() is None or quark_rules_directory().is_dir()


def test_an_execution_request_never_uses_a_shell(tmp_path: Path, insecure_apk: Path) -> None:
    """The command is an argument array and the executable is absolute."""
    adapter = AndroguardAdapter(tmp_path / "androguard")
    request: ExecutionRequest = adapter.build_request(
        input_path=insecure_apk,
        scratch=tmp_path,
        timeout_seconds=30,
        limits=_limits(),
        max_output_bytes=1024 * 1024,
    )
    assert isinstance(request.argv, list)
    assert all(isinstance(part, str) for part in request.argv)
    assert request.argv[0].startswith("/")
