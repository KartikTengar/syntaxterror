"""The adapter for the first-party static analysis program (Phase 05).

This adapter runs the ``droidtrace-static`` engine program (``static_runner.py``)
as a supervised subprocess, exactly like the Androguard adapter runs the
Androguard runner. The engine program produces a raw JSON report with the format
``droidtrace.static.report/1.0``; this adapter reads it and returns it as a
:class:`~droidtrace.engine_base.RawOutput`.

The adapter declares the operations it supports and the capabilities required
by the orchestrator. It does not perform any analysis itself — it delegates to
the engine program.
"""

from __future__ import annotations

import json
from pathlib import Path

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
    RulesetSpec,
)

from droidtrace.engines.base import EngineAdapter, RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The format of the raw report the runner program writes.
REPORT_FORMAT = "droidtrace.static.report/1.0"

#: The name of the report file the runner program writes in the scratch directory.
REPORT_FILE_NAME = "static-report.json"


#: The magic bytes of a ZIP archive (APKs are ZIP archives).
ZIP_MAGIC = b"PK\x03\x04"


class StaticAdapter(EngineAdapter):
    """Runs the ``droidtrace-static`` engine program over an APK."""

    name = "droidtrace-static"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, version: str = "1.0.0") -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk",),
            supported_operations=(
                "manifest.parse",
                "manifest.permissions",
                "manifest.components",
                "manifest.application_flags",
                "manifest.exported_components",
                "dex.inventory",
                "dex.api_references",
                "dex.strings",
                "resource_table.analysis",
                "network_security_config.parse",
                "indicators.extract",
            ),
            unsupported_operations=(
                "dynamic_analysis",
                "native_library.inventory",
                "decompilation",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("{input}", "--output", REPORT_FILE_NAME),
                output_file=REPORT_FILE_NAME,
                environment={},
                in_process=False,
            ),
            raw_output_format=REPORT_FORMAT,
            tool_version_discovery=(
                "the runner program reports the static analysis version in the " "report it writes"
            ),
            ruleset=RulesetSpec(
                name="droidtrace-static-rules",
                version="1.0.0",
                bundled=True,
            ),
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
                memory_mb=2048,
                max_output_bytes=1024 * 1024,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=32 * 1024 * 1024,
                max_findings=2000,
                max_evidence_items=32,
            ),
            known_limitations=(
                "The engine analyses only the static structure of the APK: manifest, "
                "DEX files and resource tables.",
                "Native libraries are not analysed (Phase 07 handles that surface).",
                "A DEX file that the engine cannot parse is reported as a parse "
                "failure and the analysis of that file is declared partial.",
                "The observations are not judgements: the detectors that turn them "
                "into findings are delivered in Phase 05, and the normaliser turns "
                "them into findings in the shared evidence contract.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """Whether this adapter can analyse the given artifact."""
        try:
            with input_path.open("rb") as handle:
                return handle.read(4) == ZIP_MAGIC
        except OSError:
            return False

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """The supervised execution of the runner program."""
        if not self.accepts(input_path):
            raise UnsupportedInputError(
                "the artifact is not a ZIP archive, so it is not an Android package"
            )
        report_path = scratch / REPORT_FILE_NAME
        return ExecutionRequest(
            argv=[
                str(self._executable),
                str(input_path),
                "--output",
                str(report_path),
            ],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            label=self.name,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The report the runner program wrote."""
        report_path = scratch / REPORT_FILE_NAME
        try:
            data = report_path.read_bytes()
        except OSError:
            return None
        if not data.strip():
            return None
        return RawOutput(
            data=data,
            format=REPORT_FORMAT,
            schema_version="1.0",
            file_name=REPORT_FILE_NAME,
        )

    def tool_version(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> str | None:
        """The static analysis version the runner program used."""
        report_path = scratch / REPORT_FILE_NAME
        try:
            document = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        version = document.get("engine_version")
        return str(version) if version else None

    def tool_files(self) -> list[Path]:
        """The files that determine the behaviour of the engine."""
        import importlib.util

        files = [self._executable]
        try:
            spec = importlib.util.find_spec("droidtrace_static_rules")
        except (ImportError, ValueError):
            spec = None
        if spec is not None and spec.origin:
            files.append(Path(spec.origin).parent / "__init__.py")
        return files

    def report_is_complete(self, data: bytes) -> bool:
        """Whether the report says that the analysis was complete."""
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return bool(document.get("complete"))
