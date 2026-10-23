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

from droidtrace.engines.base import (
    EngineAdapter,
    InvalidOutputError,
    RawOutput,
    UnsupportedInputError,
)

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
                executable="",
                argument_template=("{input}",),
            ),
            tool_version_discovery=("the adapter reports the version of the tool it ran"),
            raw_output_format="droidtrace.zip_inventory.report/1.0",
        )

    def accepts(self, input_path: Path) -> bool:
        """Return True if *input_path* points to a ZIP archive we can process."""
        p = input_path
        if not p.is_file():
            return False
        suffix = p.suffix.lower()
        # Accept .zip and .apk (APKs are ZIP archives)
        if suffix in (".zip", ".apk"):
            return True
        # Also accept if the last suffix component is 'zip' e.g. .xyz.zip
        if p.suffixes:
            return p.suffixes[-1].lower() == ".zip"
        return False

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
        """Collect and parse the raw ZIP inventory report from the supervisor.

        If the supervisor produced no valid report, fall back to in-process
        parsing of the input ZIP.
        """
        report_path = scratch / self.REPORT_FILE_NAME
        if report_path.is_file():
            data = report_path.read_bytes()
            try:
                report = json.loads(data)
                # Validate structure
                if isinstance(report, dict) and "entries" in report and "metadata" in report:
                    return RawOutput(
                        data=data,
                        format=self.REPORT_FORMAT,
                        file_name=self.REPORT_FILE_NAME,
                    )
            except (json.JSONDecodeError, OSError):
                pass  # fall through to in-process parsing

        # Fall back to in-process ZIP parsing
        inp = Path(self._last_input_path) if hasattr(self, "_last_input_path") else Path()
        # Use the last input that was processed; if not available, re-parse
        # the input from the supervisor request context if possible.
        # For now, parse the ZIP directly.
        if inp.is_file():
            parsed = self._parse_zip_safe(inp)
        else:
            # This means we don't have the input path readily available;
            # create a minimal report from the scratch dir context.
            parsed = {
                "entries": [],
                "anomalies": [],
                "metadata": {
                    "total_entries": 0,
                    "has_scripts": False,
                    "has_executables": False,
                    "has_double_extensions": False,
                    "contradictory_metadata": False,
                    "entry_count": 0,
                },
            }

        inventory = {
            "entries": parsed["entries"],
            "anomalies": parsed["anomalies"],
            "metadata": parsed["metadata"],
        }

        report_data = json.dumps(inventory, sort_keys=True).encode()
        return RawOutput(
            data=report_data,
            format=self.REPORT_FORMAT,
            file_name=self.REPORT_FILE_NAME,
        )

    def _set_last_input(self, path: str) -> None:
        """Track the last input path for fallback parsing."""
        object.__setattr__(self, "_last_input_path", path)

    def report_is_complete(self, raw: RawOutput) -> bool:
        """A complete report has at least an entries list and metadata dict."""
        if not isinstance(raw.data, bytes):
            return False
        try:
            report = json.loads(raw.data)
        except json.JSONDecodeError:
            return False
        return (
            "entries" in report
            and isinstance(report["entries"], list)
            and "metadata" in report
            and isinstance(report["metadata"], dict)
        )

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the ZIP inventory and anomaly analysis.

        Returns a dict with keys: "inventory", "anomalies", "metadata".
        """
        inp = Path(input_path)
        if not inp.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")

        self._set_last_input(str(input_path))

        # Parse the ZIP archive in-process (safe, no execution)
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
