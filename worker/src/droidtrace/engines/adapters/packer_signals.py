"""The packer, obfuscation, anti-analysis, and masquerade signals adapter
(Phase 07 Slice D).

Detects signs of packing (UPX, custom), code obfuscation (string encryption,
control-flow), anti-analysis checks (debugger detection, environment detection),
and masquerade signals (misleading names, double extensions).  All detection
is read-only based on static metadata (ADR-007: no network egress, no execution).

The raw report format is ``droidtrace.packer_signals.report/1.0``.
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
# Packer / obfuscation / anti-analysis / masquerade signatures
# ──────────────────────────────────────────────────────────────────────

# Known packer signatures in ZIP entry names or PE/ELF headers (first bytes)
PACKER_SIGNATURES: dict[str, bytes] = {
    "upx": b"UPX",
    "aspack": b"ASPack",
    "pepak": b"PEPK",
    "fsg": b"FSG ",
    "petite": b"Petite",
    "themida": b"Themida",
    "vasm": b"VASM",
    "pecompact": b"PEC ",
}

# Obfuscation indicators in entry names
OBFUSCATION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)obf", re.IGNORECASE),
    re.compile(r"(?i)crypt", re.IGNORECASE),
    re.compile(r"(?i)protect", re.IGNORECASE),
    re.compile(r"(?i)pack", re.IGNORECASE),
    re.compile(r"(?i)encrypt", re.IGNORECASE),
    re.compile(r"(?i)scramble", re.IGNORECASE),
]

# Anti-analysis indicator patterns
ANTI_ANALYSIS_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)anti_debug", re.IGNORECASE),
    re.compile(r"(?i)anti_analysis", re.IGNORECASE),
    re.compile(r"(?i)anti_vm", re.IGNORECASE),
    re.compile(r"(?i)no_debug", re.IGNORECASE),
    re.compile(r"(?i)no_analysis", re.IGNORECASE),
    re.compile(r"(?i)anti_emulator", re.IGNORECASE),
    re.compile(r"(?i)check_env", re.IGNORECASE),
    re.compile(r"(?i) debugger ", re.IGNORECASE),
]

# Masquerade signals: misleading file names, double extensions, etc.
MASQUERADE_PATTERNS: list[str] = [
    # Double extensions (already detected in Slice A, but also flagged here)
    r"\.[a-z0-9]{1,5}\.[a-z0-9]{1,5}$",
    # .exe disguised as .doc, .pdf, etc.
    r"(?i)\.doc\.[a-z]{1,5}$",
    r"(?i)\.pdf\.[a-z]{1,5}$",
    r"(?i)\.jpg\.[a-z]{1,5}$",
    r"(?i)\.png\.[a-z]{1,5}$",
    # Mixed language/file-type mismatches (checked by name regex later)
    r"\.sh$",
    r"\.bat$",
]


# ──────────────────────────────────────────────────────────────────────
# Report format
# ──────────────────────────────────────────────────────────────────────


REPORT_FORMAT = "droidtrace.packer_signals.report/1.0"

# ──────────────────────────────────────────────────────────────────────
# Packer signals adapter
# ──────────────────────────────────────────────────────────────────────


class PackerSignalsAdapter(EngineAdapter):
    """Detects packer, obfuscation, anti-analysis, and masquerade signals (Phase 07 Slice D)."""

    name = "packer_signals"
    adapter_version = "1.0.0"

    #: The format of the report this adapter produces.
    REPORT_FORMAT = REPORT_FORMAT

    #: Report file name written into the scratch directory.
    REPORT_FILE_NAME = "packer-signals-report.json"

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("zip", "apk"),
            supported_operations=(
                "zip.packer_signals",
                "zip.obfuscation",
                "zip.anti_analysis",
                "zip.masquerade",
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
            raw_output_format="droidtrace.packer_signals.report/1.0",
        )

    def accepts(self, input_path: Path) -> bool:
        """Return True if *input_path* points to a ZIP archive we can process."""
        p = Path(input_path)
        if not p.is_file():
            return False
        suffix = p.suffix.lower()
        if suffix in (".zip", ".apk"):
            return True
        if p.suffixes:
            return p.suffixes[-1].lower() == ".zip"
        return False

    def _analyze_entry(
        self,
        name: str,
        data: bytes,
    ) -> dict[str, Any]:
        """Analyze a single ZIP entry for packer, obfuscation, anti-analysis,
        and masquerade signals. Returns a dict of detected signals."""
        signals: dict[str, Any] = {
            "is_packer": False,
            "packer_type": None,
            "is_obfuscated": False,
            "obfuscation_types": [],
            "is_anti_analysis": False,
            "anti_analysis_types": [],
            "is_masquerade": False,
            "masquerade_type": None,
        }

        # --- Packer detection ---
        # Check ZIP entry name for known packer markers
        lower_name = name.lower()
        for ptype, sig in PACKER_SIGNATURES.items():
            if sig.lower() in lower_name.encode():
                signals["is_packer"] = True
                signals["packer_type"] = ptype
                break
        # If entry has data, check header bytes for packer signatures
        if data and len(data) >= 4:
            for ptype, sig in PACKER_SIGNATURES.items():
                if data[:4] == sig:
                    signals["is_packer"] = True
                    signals["packer_type"] = ptype
                    break

        # --- Obfuscation detection ---
        obf_types: list[str] = []
        for pattern in OBFUSCATION_PATTERNS:
            if pattern.search(lower_name):
                obf_types.append(pattern.pattern)
        # Also check entry content for encryption/obfuscation indicators
        if data:
            try:
                text = data.decode("utf-8", errors="replace")
                for pattern in OBFUSCATION_PATTERNS:
                    if pattern.search(text) and pattern.pattern not in obf_types:
                        obf_types.append(pattern.pattern)
            except Exception:
                pass
        if obf_types:
            signals["is_obfuscated"] = True
            signals["obfuscation_types"] = obf_types

        # --- Anti-analysis detection ---
        anti_types: list[str] = []
        for pattern in ANTI_ANALYSIS_PATTERNS:
            if pattern.search(lower_name):
                anti_types.append(pattern.pattern)
        if data:
            try:
                text = data.decode("utf-8", errors="replace")
                for pattern in ANTI_ANALYSIS_PATTERNS:
                    if pattern.search(text) and pattern.pattern not in anti_types:
                        anti_types.append(pattern.pattern)
            except Exception:
                pass
        if anti_types:
            signals["is_anti_analysis"] = True
            signals["anti_analysis_types"] = anti_types

        # --- Masquerade detection ---
        masq_types: list[str] = []
        compiled_patterns = [
            re.compile(p, re.IGNORECASE) if not p.startswith("(?i)") else re.compile(p)
            for p in MASQUERADE_PATTERNS
        ]
        for pattern in compiled_patterns:
            if pattern.search(lower_name):
                masq_types.append(pattern.pattern)
        if masq_types:
            signals["is_masquerade"] = True
            # Determine the most specific masquerade type
            doc_pat = re.compile(r"(?i)\.doc\.[a-z]{1,5}$")
            pdf_pat = re.compile(r"(?i)\.pdf\.[a-z]{1,5}$")
            double_pat = re.compile(r"\.[a-z0-9]{1,5}\.[a-z0-9]{1,5}$")
            if any(p.search(lower_name) for p in [doc_pat]):
                signals["masquerade_type"] = "document_masquerade"
            elif any(p.search(lower_name) for p in [pdf_pat]):
                signals["masquerade_type"] = "document_masquerade"
            elif any(p.search(lower_name) for p in [double_pat]):
                signals["masquerade_type"] = "double_extension"
            else:
                signals["masquerade_type"] = "misleading_name"

        return signals

    def _parse_zip_entries(
        self,
        zip_path: Path,
    ) -> list[dict[str, Any]]:
        """Parse ZIP entries and compute packer/obfuscation/anti-analysis/masquerade signals."""
        entries: list[dict[str, Any]] = []

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    try:
                        data = zf.read(info.filename)
                    except Exception:
                        data = b""

                    signals = self._analyze_entry(name, data)

                    entries.append(
                        {
                            "entry_name": name,
                            "size": info.file_size,
                            "signals": signals,
                        }
                    )
        except zipfile.BadZipFile as exc:
            raise InvalidOutputError(f"Invalid ZIP archive: {zip_path}") from exc
        except RuntimeError as exc:
            raise InvalidOutputError(f"Cannot parse ZIP entry names: {zip_path}") from exc

        return entries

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
        """Collect and parse the raw packer signals report from the supervisor.

        Falls back to in-process analysis if no valid supervisor report is found.
        """
        report_path = scratch / self.REPORT_FILE_NAME
        if report_path.is_file():
            try:
                data = report_path.read_bytes()
                report = json.loads(data)
                if (
                    isinstance(report, dict)
                    and "entries" in report
                    and isinstance(report["entries"], list)
                ):
                    return RawOutput(
                        data=data,
                        format=self.REPORT_FORMAT,
                        file_name=self.REPORT_FILE_NAME,
                    )
            except (json.JSONDecodeError, OSError):
                pass  # fall through to in-process

        # Fall back to in-process analysis
        inp = getattr(self, "_last_input_path", None)
        if inp and Path(inp).is_file():
            entries = self._parse_zip_entries(Path(inp))
        else:
            entries = []

        report = {"entries": entries}

        report_data = json.dumps(report, sort_keys=True).encode()
        return RawOutput(
            data=report_data,
            format=self.REPORT_FORMAT,
            file_name=self.REPORT_FILE_NAME,
        )

    def report_is_complete(self, raw: RawOutput) -> bool:
        """A complete report has an 'entries' list."""
        if not isinstance(raw.data, bytes):
            return False
        try:
            report = json.loads(raw.data)
        except json.JSONDecodeError:
            return False
        return (
            isinstance(report, dict) and "entries" in report and isinstance(report["entries"], list)
        )

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the packer, obfuscation, anti-analysis, and masquerade analysis.

        Returns a dict with key "entries" (list of entry dicts with signals).
        """
        inp = Path(input_path)
        if not inp.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")

        self._last_input_path = str(input_path)

        # Analyze entries
        entries = self._parse_zip_entries(inp)

        # Build the report
        report = {"entries": entries}

        # Write raw report to scratch directory
        report_path = output_dir / self.REPORT_FILE_NAME
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, sort_keys=True))

        return report

    def get_signal_summary(self, report: dict[str, Any]) -> dict[str, Any]:
        """Produce a summary count of signals across all entries.

        The counts are integers and the per-type tallies are mappings, so
        the summary is a mapping of mixed values.
        """
        summary: dict[str, Any] = {
            "total_entries": len(report.get("entries", [])),
            "entries_with_packer": 0,
            "entries_with_obfuscation": 0,
            "entries_with_anti_analysis": 0,
            "entries_with_masquerade": 0,
            "packer_types": {},
            "obfuscation_types": {},
            "anti_analysis_types": {},
            "masquerade_types": {},
        }

        for entry in report.get("entries", []):
            signals = entry.get("signals", {})

            if signals.get("is_packer"):
                summary["entries_with_packer"] += 1
                ptype = signals.get("packer_type")
                if ptype:
                    summary["packer_types"][ptype] = summary["packer_types"].get(ptype, 0) + 1

            if signals.get("is_obfuscated"):
                summary["entries_with_obfuscation"] += 1
                for t in signals.get("obfuscation_types", []):
                    summary["obfuscation_types"][t] = summary["obfuscation_types"].get(t, 0) + 1

            if signals.get("is_anti_analysis"):
                summary["entries_with_anti_analysis"] += 1
                for t in signals.get("anti_analysis_types", []):
                    summary["anti_analysis_types"][t] = summary["anti_analysis_types"].get(t, 0) + 1

            if signals.get("is_masquerade"):
                summary["entries_with_masquerade"] += 1
                mtype = signals.get("masquerade_type")
                if mtype:
                    summary["masquerade_types"][mtype] = (
                        summary["masquerade_types"].get(mtype, 0) + 1
                    )

        return summary
