"""The nested-artifact discovery adapter (Phase 07 Slice B).

Discovers nested ZIP/JAR/APK archives within a parent archive without
executing or extracting their content.  Reports each discovered nested
artifact with its path, format hint, and size.  All discovery is metadata-only
and safe (ADR-007: no network egress, no execution of entries).

The raw report format is ``droidtrace.nested_artifacts.report/1.0``.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
)

from droidtrace.engines.adapters.phase07_support import (
    accepts_zip,
    build_phase07_request,
    collect_phase07_report,
    phase07_report_is_complete,
    phase07_tool_version,
)
from droidtrace.engines.base import (
    EngineAdapter,
    InvalidOutputError,
    RawOutput,
    UnsupportedInputError,
)
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

# ──────────────────────────────────────────────────────────────────────
# Report format
# ──────────────────────────────────────────────────────────────────────


REPORT_FORMAT = "droidtrace.nested_artifacts.report/1.0"

# ──────────────────────────────────────────────────────────────────────
# Nested artifact adapter
# ──────────────────────────────────────────────────────────────────────


class NestedArtifactsAdapter(EngineAdapter):
    """Discovers nested ZIP/JAR/APK archives within a parent archive (Phase 07 Slice B)."""

    name = "nested_artifacts"
    adapter_version = "1.0.0"

    #: The format of the report this adapter produces.
    REPORT_FORMAT = REPORT_FORMAT

    #: Report file name written into the scratch directory.
    REPORT_FILE_NAME = "nested-artifacts-report.json"

    def __init__(self, executable: Path | None = None, *, version: str = "1.0.0") -> None:
        self._executable = executable or Path("/app/engines/droidtrace-phase07")
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("zip", "apk"),
            supported_operations=(
                "zip.nested_discovery",
                "zip.entries",
            ),
            unsupported_operations=(
                "zip.extract",
                "zip.execute",
                "zip.dynamic",
                "resource_table.analysis",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=(
                    "--mode",
                    self.name,
                    "{input}",
                    "--output",
                    self.REPORT_FILE_NAME,
                ),
                output_file=self.REPORT_FILE_NAME,
            ),
            tool_version_discovery="the runner records its version in the report",
            raw_output_format=self.REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "Nested archives are located by entry name and metadata only; their "
                "content is not extracted or parsed.",
                "A nested archive whose name does not carry an archive extension is "
                "not reported by this mode.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """APKs and ZIPs are both ZIP archives, whatever the request named them."""
        return accepts_zip(input_path)

    def _discover_nested(self, zip_path: Path) -> list[dict[str, Any]]:
        """Scan a ZIP archive for nested archive entries.

        Returns a list of dicts, each with keys: "entry_name", "size", "format_hint".
        """
        nested: list[dict[str, Any]] = []

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    # Check if the entry looks like a nested archive
                    lower = name.lower()
                    is_nested = (
                        lower.endswith(".zip")
                        or lower.endswith(".jar")
                        or lower.endswith(".apk")
                        or lower.endswith(".ear")
                        or lower.endswith(".aar")
                    )
                    if is_nested:
                        # Determine format hint from extension
                        if lower.endswith(".zip"):
                            format_hint = "zip"
                        elif lower.endswith(".jar"):
                            format_hint = "jar"
                        elif lower.endswith(".apk"):
                            format_hint = "apk"
                        elif lower.endswith(".ear"):
                            format_hint = "ear"
                        else:
                            format_hint = "unknown"

                        nested.append(
                            {
                                "entry_name": name,
                                "size": info.file_size,
                                "compressed_size": info.compress_size,
                                "format_hint": format_hint,
                            }
                        )
        except zipfile.BadZipFile as exc:
            raise InvalidOutputError(f"Invalid ZIP archive: {zip_path}") from exc
        except RuntimeError as exc:
            # Non-UTF-8 filenames in ZIP
            raise InvalidOutputError(f"Cannot parse ZIP entry names: {zip_path}") from exc

        return nested

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """Build the supervised request for the nested-artifact runner."""
        return build_phase07_request(
            executable=self._executable,
            mode=self.name,
            report_file_name=self.REPORT_FILE_NAME,
            input_path=input_path,
            scratch=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The report the runner wrote. There is no in-process fallback."""
        return collect_phase07_report(
            result=result,
            scratch=scratch,
            report_file_name=self.REPORT_FILE_NAME,
            report_format=self.REPORT_FORMAT,
        )

    def tool_version(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> str | None:
        """The runner version reported by the runner."""
        return phase07_tool_version(scratch=scratch, report_file_name=self.REPORT_FILE_NAME)

    def report_is_complete(self, data: bytes) -> bool:
        """A complete report declares its nested list."""
        return phase07_report_is_complete(data, result_key="nested")

    def run_report(self, input_path: Path) -> list[dict[str, Any]]:
        """The nested-artifact payload (runner helper)."""
        if not input_path.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")
        return self._discover_nested(input_path)

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the nested-artifact discovery analysis.

        Returns a dict with keys: "nested" (list of discovered nested archives).
        """
        inp = Path(input_path)
        if not inp.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")

        # Discover nested archives (metadata-only, safe)
        nested = self._discover_nested(inp)

        # Build the report
        report = {"nested": nested}

        # Write raw report to scratch directory
        report_path = output_dir / self.REPORT_FILE_NAME
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, sort_keys=True))

        return report

    def get_nested_summary(self, report: dict[str, Any]) -> dict[str, int]:
        """Produce a summary count of nested archives by format hint."""
        summary: dict[str, int] = {
            "total_nested": len(report.get("nested", [])),
            "zip": 0,
            "jar": 0,
            "apk": 0,
            "ear": 0,
            "unknown": 0,
        }
        for entry in report.get("nested", []):
            hint = entry.get("format_hint", "unknown")
            if hint in summary:
                summary[hint] += 1
            else:
                summary["unknown"] += 1
        return summary
