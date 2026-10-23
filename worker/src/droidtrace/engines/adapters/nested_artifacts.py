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

from droidtrace.engines.base import (
    EngineAdapter,
    InvalidOutputError,
    RawOutput,
    UnsupportedInputError,
)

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
                executable="",
                argument_template=("{input}",),
            ),
            tool_version_discovery=("the adapter reports the version of the tool it ran"),
            raw_output_format="droidtrace.nested_artifacts.report/1.0",
        )

    def accepts(self, input_path: Path) -> bool:
        """Return True if *input_path* points to a ZIP archive we can process."""
        p = input_path
        if not p.is_file():
            return False
        suffix = p.suffix.lower()
        if suffix in (".zip", ".apk"):
            return True
        if p.suffixes:
            return p.suffixes[-1].lower() == ".zip"
        return False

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
        input_path: Path,
        scratch: Path,
        timeout_seconds: int,
        limits: Any,
        max_output_bytes: int,
    ) -> dict[str, Any]:
        """Build the execution request dict for the supervisor."""
        return {
            "input_path": str(input_path),
            "scratch_dir": str(scratch),
            "timeout_seconds": timeout_seconds,
            "max_output_bytes": max_output_bytes,
            "adapter": self.name,
        }

    def collect_raw_output(self, result: Any, scratch: Path) -> RawOutput:
        """Collect and parse the raw nested artifacts report from the supervisor.

        Falls back to in-process discovery if no valid supervisor report is found.
        """
        report_path = scratch / self.REPORT_FILE_NAME
        if report_path.is_file():
            try:
                data = report_path.read_bytes()
                report = json.loads(data)
                if (
                    isinstance(report, dict)
                    and "nested" in report
                    and isinstance(report["nested"], list)
                ):
                    return RawOutput(
                        data=data,
                        format=self.REPORT_FORMAT,
                        file_name=self.REPORT_FILE_NAME,
                    )
            except (json.JSONDecodeError, OSError):
                pass  # fall through to in-process

        # Fall back to in-process discovery
        # Use the last input path tracked by the parent adapter
        inp = getattr(self, "_last_input_path", None)
        if inp and Path(inp).is_file():
            nested = self._discover_nested(Path(inp))
        else:
            nested = []

        report = {
            "nested": nested,
        }

        report_data = json.dumps(report, sort_keys=True).encode()
        return RawOutput(
            data=report_data,
            format=self.REPORT_FORMAT,
            file_name=self.REPORT_FILE_NAME,
        )

    def report_is_complete(self, raw: RawOutput) -> bool:
        """A complete report has a 'nested' list key."""
        if not isinstance(raw.data, bytes):
            return False
        try:
            report = json.loads(raw.data)
        except json.JSONDecodeError:
            return False
        return (
            isinstance(report, dict) and "nested" in report and isinstance(report["nested"], list)
        )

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
