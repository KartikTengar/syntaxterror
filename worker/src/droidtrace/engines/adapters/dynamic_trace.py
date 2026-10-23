"""The dynamic-trace engine adapter.

Runs the Phase 08 dynamic-evidence pipeline (import + deterministic replay)
as a supervised subprocess. The engine reads a versioned dynamic trace
(JSONL/NDJSON) and never executes its content: it reprocesses recorded
observations and applies the replay rule evaluators, so a live-capture trace
and a synthetic trace are handled identically and honestly.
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

#: The format of a dynamic-trace report.
REPORT_FORMAT = "droidtrace.dynamic-trace/1.0"

#: The version of the dynamic-trace pipeline (schema + replay rules).
PIPELINE_VERSION = "1.0"


class DynamicTraceAdapter(EngineAdapter):
    """Runs the dynamic-trace import and replay pipeline."""

    name = "dynamic-trace"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, version: str = PIPELINE_VERSION) -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine="dynamic-trace",
            adapter_version=self.adapter_version,
            normalizer_version=self._version,
            supported_input_types=("jsonl", "ndjson", "any"),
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
                "Replay is deterministic and offline: it evaluates recorded "
                "observations only and cannot reveal behaviour the trace did "
                "not capture. Coverage gaps stay visible in the report.",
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
        """The supervised execution of the pipeline."""
        return ExecutionRequest(
            argv=[str(self._executable), str(input_path)],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            label="dynamic-trace",
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The standard output of the pipeline."""
        data = result.stdout
        if not data.strip():
            return None
        return RawOutput(data=data, format=REPORT_FORMAT, schema_version="1.0")

    def tool_files(self) -> list[Path]:
        """The files that determine the behaviour of the engine."""
        return [self._executable]


__all__ = ["REPORT_FORMAT", "PIPELINE_VERSION", "DynamicTraceAdapter"]
