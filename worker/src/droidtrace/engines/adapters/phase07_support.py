"""Shared supervised-protocol helpers for the Phase 07 adapters.

Each Phase 07 engine is one mode of the same runner program. The analysis is
static and read-only; the adapter only builds the request, reads the bounded
report the runner wrote and reports its version. Keeping that plumbing in one
place makes the five adapters differ only in their analysis method and their
declared capabilities.
"""

from __future__ import annotations

import json
from pathlib import Path

from droidtrace.engines.base import RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: An APK is a ZIP archive. The orchestrator writes the fetched artifact as
#: ``input.bin``, so the suffix proves nothing; the magic does.
ZIP_MAGIC = b"PK\x03\x04"


def accepts_zip(input_path: Path) -> bool:
    """Whether the path starts with the ZIP local-file magic."""
    try:
        with input_path.open("rb") as handle:
            return handle.read(4) == ZIP_MAGIC
    except OSError:
        return False


def build_phase07_request(
    *,
    executable: Path,
    mode: str,
    report_file_name: str,
    input_path: Path,
    scratch: Path,
    timeout_seconds: float,
    limits: ResourceLimits,
    max_output_bytes: int,
) -> ExecutionRequest:
    """Build the supervised request for one Phase 07 mode."""
    if not accepts_zip(input_path):
        raise UnsupportedInputError(
            "the artifact is not a ZIP archive, so there is no archive to inspect"
        )
    return ExecutionRequest(
        argv=[
            str(executable),
            "--mode",
            mode,
            str(input_path),
            "--output",
            str(scratch / report_file_name),
        ],
        cwd=scratch,
        timeout_seconds=timeout_seconds,
        limits=limits,
        max_output_bytes=max_output_bytes,
        label=mode,
    )


def collect_phase07_report(
    *,
    result: ExecutionResult,
    scratch: Path,
    report_file_name: str,
    report_format: str,
) -> RawOutput | None:
    """Read the raw report the runner wrote, if it wrote one."""
    report_path = scratch / report_file_name
    try:
        data = report_path.read_bytes()
    except OSError:
        return None
    if not data.strip():
        return None
    return RawOutput(
        data=data,
        format=report_format,
        schema_version="1.0",
        file_name=report_file_name,
    )


def phase07_tool_version(*, scratch: Path, report_file_name: str) -> str | None:
    """The runner version recorded in the report."""
    report_path = scratch / report_file_name
    try:
        document = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    version = document.get("engine_version")
    return str(version) if version else None


def phase07_report_is_complete(data: bytes, *, result_key: str) -> bool:
    """Whether the report declares a complete observation of its result key."""
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if document.get("complete") is not True:
        return False
    key = "inventory" if result_key == "inventory" else result_key
    return key in document


__all__ = [
    "ZIP_MAGIC",
    "accepts_zip",
    "build_phase07_request",
    "collect_phase07_report",
    "phase07_report_is_complete",
    "phase07_tool_version",
]
