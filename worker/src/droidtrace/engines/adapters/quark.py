"""The Quark Engine adapter (Phase 04).

Quark Engine is a program that evaluates behavioural rules against an APK and
writes a JSON report. The adapter starts it as a subprocess under the
supervisor and keeps the report exactly as Quark wrote it.

Two operational facts shape this adapter:

* **Quark lives in its own environment.** The pinned Quark release requires
  a different Androguard release than the one the worker uses, so it is
  installed in an isolated environment and started through a fixed wrapper in
  the engine directory. The worker itself is not destabilised.
* **Quark needs a writable home.** It creates its configuration directory
  when it starts, so the task's scratch directory is used as the home
  directory of the process. The scratch directory is removed afterwards.
"""

from __future__ import annotations

import re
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

#: The format of the native Quark JSON report.
REPORT_FORMAT = "quark.json/1.0"

#: The name of the report Quark writes in the scratch directory.
REPORT_FILE_NAME = "quark-report.json"

#: The magic bytes of a ZIP archive, which is what an APK is.
ZIP_MAGIC = b"PK\x03\x04"

#: The version of Quark in the banner it prints.
_VERSION_PATTERN = re.compile(r"v(\d+\.\d+\.\d+)")


class QuarkAdapter(EngineAdapter):
    """Runs Quark Engine over an APK and keeps its native JSON report."""

    name = "quark"
    adapter_version = "1.0.0"

    def __init__(
        self,
        executable: Path,
        *,
        version: str = "26.10.1",
        rules_directory: Path | None = None,
    ) -> None:
        self._executable = executable
        self._version = version
        self._rules_directory = rules_directory

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk",),
            supported_operations=(
                "behavioural_rule_evaluation",
                "permission_rule_evaluation",
                "native_api_rule_evaluation",
            ),
            unsupported_operations=(
                "certificate.analysis",
                "dynamic_analysis",
                "rizin_core",
                "radare2_core",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("-a", "{input}", "-o", REPORT_FILE_NAME),
                output_file=REPORT_FILE_NAME,
                environment={"HOME": "{scratch}"},
                in_process=False,
            ),
            tool_version_discovery=(
                "the version is read from the banner Quark prints, and the pinned "
                "version of the registry is used as the fallback"
            ),
            ruleset=RulesetSpec(
                name="quark-rules",
                version=None,
                location=str(self._rules_directory) if self._rules_directory else None,
                bundled=True,
            ),
            required_configuration={
                "rules_directory": (str(self._rules_directory) if self._rules_directory else None)
            },
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=600,
                cpu_seconds=300,
                memory_mb=4096,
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
                "Quark's rule set is downloaded at build time and pinned by commit; "
                "it is not updated while the worker runs.",
                "Quark's score and threat level are the engine's own and are kept "
                "apart from DroidTrace's triage score.",
                "A rule that Quark evaluated but that produced no observation is not "
                "a finding and is reported through the coverage of the run.",
                "The permission stage of a Quark rule is satisfied by any rule without "
                "a permission requirement, so the confidence of such a rule says "
                "nothing about the application.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """Quark analyses Android packages, which are ZIP archives."""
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
        """The supervised execution of Quark."""
        if not self.accepts(input_path):
            raise UnsupportedInputError(
                "the artifact is not a ZIP archive, so it is not an Android package"
            )
        if self._rules_directory is None or not self._rules_directory.is_dir():
            raise UnsupportedInputError("the Quark rule set is not present in this worker image")
        report_path = scratch / REPORT_FILE_NAME
        return ExecutionRequest(
            argv=[
                str(self._executable),
                "-a",
                str(input_path),
                "-o",
                str(report_path),
                "-r",
                str(self._rules_directory),
            ],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            # Quark creates its configuration directory when it starts, so the
            # task's scratch directory is used as the home of the process.
            env={"HOME": str(scratch)},
            label=self.name,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The report Quark wrote."""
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
        """The version of Quark, read from the banner it prints."""
        text = result.stdout.decode("utf-8", errors="replace")
        match = _VERSION_PATTERN.search(text)
        if match is not None:
            return match.group(1)
        return None

    def tool_files(self) -> list[Path]:
        """The files that determine the behaviour of the engine.

        Quark lives in its own environment, so its package is usually not
        importable from the worker. The wrapper is then the only file the
        worker can see, and the digest identifies that.
        """
        import importlib.util

        files = [self._executable]
        try:
            spec = importlib.util.find_spec("quark")
        except (ImportError, ValueError):
            spec = None
        if spec is not None and spec.origin:
            files.append(Path(spec.origin).parent / "__init__.py")
        return files


__all__ = ["REPORT_FILE_NAME", "REPORT_FORMAT", "QuarkAdapter"]
