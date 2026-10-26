"""The ZIP inventory and anomaly analysis adapter (Phase 07 Slice A).

Parses ZIP archives safely, enumerates entries, and detects anomaly signals
such as double extensions, contradictory metadata, embedded executable
scripts, and suspicious file naming patterns.

The raw report format is ``droidtrace.zip_inventory.report/1.0``.

Safety properties (ADR-007):
  - No execution of entries.
  - No network egress.
  - Only metadata and naming-pattern inspection.
  - Content-addressed immutable storage of raw reports.
"""

from __future__ import annotations

import json
import re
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
# ZIP anomaly signal types
# ──────────────────────────────────────────────────────────────────────


DOUBLE_EXTENSION_PATTERN = re.compile(r"\.[a-z0-9]{1,5}\.[a-z0-9]{1,5}$", re.IGNORECASE)
SUSPICIOUS_SCRIPT_EXTENSIONS = frozenset(
    {".sh", ".ps1", ".bat", ".cmd", ".js", ".vbs", ".pl", ".rb", ".py"}
)
EXECUTABLE_EXTENSIONS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".app", ".deb", ".rpm", ".apk", ".msi", ".bat", ".cmd"}
)
CONTRADICTORY_META_PATTERNS = [
    r'(?i)password.*=.*["\']',
    r'(?i)passwd.*=.*["\']',
    r'(?i)secret.*=.*["\']',
    r'(?i)api.key.*=.*["\']',
    r'(?i)private.*key.*=.*["\']',
]

# ──────────────────────────────────────────────────────────────────────
# ZIP inventory adapter
# ──────────────────────────────────────────────────────────────────────


class ZipInventoryAdapter(EngineAdapter):
    """Performs safe ZIP inventory and anomaly analysis (Phase 07 Slice A)."""

    name = "zip_inventory"
    adapter_version = "1.0.0"

    #: The format of the report this adapter produces.
    REPORT_FORMAT = "droidtrace.zip_inventory.report/1.0"

    #: Report file name written into the scratch directory.
    REPORT_FILE_NAME = "zip-inventory-report.json"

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
                "zip.inventory",
                "zip.anomalies",
                "zip.entries",
                "zip.metadata",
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
                "Inventory and anomaly signals are metadata and naming observations; "
                "a signal is not a malware verdict.",
                "No entry is extracted, executed or followed outside the archive.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """APKs and ZIPs are both ZIP archives, whatever the request named them."""
        return accepts_zip(input_path)

    def _parse_zip_safe(self, zip_path: Path) -> dict[str, Any]:
        """Parse a ZIP archive and extract entries with anomaly signals.

        Returns a dict with:
          - "entries": list of entry names
          - "anomalies": list of detected anomaly signals
          - "metadata": dict with total_entries, has_scripts, has_executables, etc.
        """
        entries: list[str] = []
        anomalies: list[str] = []
        has_scripts = False
        has_executables = False
        has_double_extensions = False
        contradictory_meta_found = False

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    entries.append(name)

                    # Check for double extensions
                    if DOUBLE_EXTENSION_PATTERN.search(name):
                        has_double_extensions = True
                        anomalies.append(f"double_extension: {name}")

                    # Check for suspicious script extensions
                    *_, ext = name.lower().rsplit(".", 1) if "." in name else (name, "")
                    ext = "." + ext
                    if ext in SUSPICIOUS_SCRIPT_EXTENSIONS:
                        has_scripts = True
                        anomalies.append(f"suspicious_script: {name}")

                    # Check for executable extensions
                    if ext in EXECUTABLE_EXTENSIONS:
                        has_executables = True
                        anomalies.append(f"executable: {name}")

                    # Check for contradictory metadata in entry names
                    for pattern in CONTRADICTORY_META_PATTERNS:
                        if re.search(pattern, name):
                            contradictory_meta_found = True
                            anomalies.append(f"contradictory_metadata: {name}")

        except zipfile.BadZipFile as exc:
            raise InvalidOutputError(f"Invalid ZIP archive: {exc}") from exc
        except RuntimeError as exc:
            # ZIP entries with non-UTF-8 filenames
            raise InvalidOutputError(f"ZIP parse error: {exc}") from exc

        metadata = {
            "total_entries": len(entries),
            "has_scripts": has_scripts,
            "has_executables": has_executables,
            "has_double_extensions": has_double_extensions,
            "contradictory_metadata": contradictory_meta_found,
            "entry_count": len(entries),
        }

        return {
            "entries": entries,
            "anomalies": anomalies,
            "metadata": metadata,
        }

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """Build the supervised request for the ZIP inventory runner."""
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
        """A complete report declares its inventory."""
        return phase07_report_is_complete(data, result_key="inventory")

    def run_report(self, input_path: Path) -> dict[str, Any]:
        """The inventory payload, without writing a report (runner helper)."""
        if not input_path.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")
        return self._parse_zip_safe(input_path)

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the ZIP inventory and anomaly analysis.

        Returns a dict with keys: "inventory", "anomalies", "metadata".
        """
        inp = Path(input_path)
        if not inp.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")

        # Parse the ZIP archive in-process for the legacy library API; the
        # worker path goes through run_report() in the supervised runner.

        parsed = self._parse_zip_safe(inp)

        # Build the inventory dict
        inventory = {
            "entries": parsed["entries"],
            "anomalies": parsed["anomalies"],
            "metadata": parsed["metadata"],
        }

        # Also write a raw report file into the scratch directory for
        # the supervisor / normalizer pipeline
        report_path = output_dir / self.REPORT_FILE_NAME
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_content = json.dumps(inventory, sort_keys=True)
        report_path.write_text(report_content)

        return inventory

    def get_anomaly_summary(self, inventory: dict[str, Any]) -> dict[str, int]:
        """Produce a summary count of anomaly signals from an inventory dict."""
        summary: dict[str, int] = {
            "total_anomalies": 0,
            "double_extensions": 0,
            "suspicious_scripts": 0,
            "executables": 0,
            "contradictory_metadata": 0,
        }
        for anomaly in inventory.get("anomalies", []):
            if anomaly.startswith("double_extension:"):
                summary["double_extensions"] += 1
            elif anomaly.startswith("suspicious_script:"):
                summary["suspicious_scripts"] += 1
            elif anomaly.startswith("executable:"):
                summary["executables"] += 1
            elif anomaly.startswith("contradictory_metadata:"):
                summary["contradictory_metadata"] += 1
            summary["total_anomalies"] += 1
        return summary
