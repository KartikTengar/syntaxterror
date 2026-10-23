"""The Androguard adapter (Phase 04).

Androguard is a Python library, not a report-producing program. The adapter
therefore starts a small **runner program** (``androguard_runner``) as a real
subprocess under the supervisor. The analysis therefore still runs with the
supervisor's timeout, resource limits, output bounds and process group, and a
parser bug in Androguard cannot take the worker down with it.

The runner writes a JSON report with the format
``droidtrace.androguard.report/1.0``; the report is preserved verbatim and
the shared normalizer turns it into normalized findings.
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

from droidtrace.engines.base import (
    EngineAdapter,
    RawOutput,
    UnsupportedInputError,
)
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The name of the report the runner program writes in the scratch directory.
REPORT_FILE_NAME = "androguard-report.json"

#: The format of the report.
REPORT_FORMAT = "droidtrace.androguard.report/1.0"

#: The magic bytes of a ZIP archive, which is what an APK is.
ZIP_MAGIC = b"PK\x03\x04"


class AndroguardAdapter(EngineAdapter):
    """Runs the Androguard runner program over an APK."""

    name = "androguard"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, version: str = "3.3.5") -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.1.0",
            supported_input_types=("apk",),
            supported_operations=(
                "manifest.parse",
                "manifest.identity",
                "manifest.permissions",
                "manifest.components",
                "manifest.application_flags",
                "dex.inventory",
                "dex.strings",
                "native_library.inventory",
            ),
            unsupported_operations=(
                "resource_table.analysis",
                "certificate.analysis",
                "decompilation",
                "dynamic_analysis",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("{input}", "--output", REPORT_FILE_NAME),
                output_file=REPORT_FILE_NAME,
                environment={},
                in_process=False,
            ),
            tool_version_discovery=(
                "the runner program reports the Androguard version it used in the "
                "report it writes"
            ),
            ruleset=RulesetSpec(
                name="androguard-builtin",
                version=self._version,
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
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "Androguard does not decompile the DEX files; only their structure and "
                "their string pool are read.",
                "The resource table (resources.arsc) is not analysed in this phase.",
                "A DEX file that Androguard cannot parse is reported as a parse "
                "failure and the analysis of that file is declared partial.",
                "The observations are not judgements: the detectors that turn them "
                "into findings are delivered in Phase 05.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """Androguard analyses Android packages, which are ZIP archives."""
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
        """The Androguard version the runner program used.

        The runner program reports the version it actually imported, so the
        version is the one of the library in the image and not the one the
        registry declares.
        """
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
            spec = importlib.util.find_spec("androguard")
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


__all__ = ["REPORT_FILE_NAME", "REPORT_FORMAT", "AndroguardAdapter"]
