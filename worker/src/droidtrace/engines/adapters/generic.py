"""The default adapter.

Some engines in the registry have not declared an adapter of their own. They
are still executed under the supervisor — never in the worker's own process —
and their standard output is still preserved as the raw report.

This adapter is the smallest honest one: the program is started with the
artifact as its only argument and its standard output is the report.
"""

from __future__ import annotations

from pathlib import Path

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
)

from droidtrace.engines.base import EngineAdapter, RawOutput
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The format of a report that was read from the standard output.
REPORT_FORMAT = "droidtrace.generic.stdout/1.0"


class GenericAdapter(EngineAdapter):
    """Runs a program with the artifact and reads its standard output."""

    name = "generic"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, engine: str = "generic") -> None:
        self._executable = executable
        self._engine = engine

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self._engine,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk", "any"),
            supported_operations=("engine_report",),
            unsupported_operations=(),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("{input}",),
                environment={},
                in_process=False,
            ),
            tool_version_discovery="the version is the one the registry declares",
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(),
            output_limits=OutputLimits(),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "The engine has no adapter of its own, so the report is not "
                "interpreted beyond being a JSON document.",
            ),
        )

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """The supervised execution of the program."""
        return ExecutionRequest(
            argv=[str(self._executable), str(input_path)],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            label=self._engine,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The standard output of the program."""
        data = result.stdout
        if not data.strip():
            return None
        return RawOutput(data=data, format=REPORT_FORMAT, schema_version="1.0")

    def tool_files(self) -> list[Path]:
        """The files that determine the behaviour of the engine."""
        return [self._executable]


__all__ = ["REPORT_FORMAT", "GenericAdapter"]
