"""The entropy analysis and string-decoding adapter (Phase 07 Slice C).

Analyzes ZIP entry content for entropy signals (indicative of encoding/compression)
and extracts candidate strings that look like encoded data (base64, hex, rot13,
url-encoded).  All analysis is read-only; no content is modified or executed
(ADR-007: no network egress, no execution of entries).

The raw report format is ``droidtrace.entropy_analysis.report/1.0``.
"""

from __future__ import annotations

import base64
import collections
import json
import math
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
# Entropy thresholds
# ──────────────────────────────────────────────────────────────────────

# Entropy above this value (per byte, log2) suggests encoding/compression.
# Typical plaintext: 3-5 bits/byte. Compressed/encoded: 7+ bits/byte.
ENTROPY_THRESHOLD = 7.0

# Minimum entry size (bytes) to bother checking entropy.
# Very small entries are unlikely to contain meaningful encoded data.
MIN_ENTROPY_SIZE = 32

# Minimum string length for a candidate decoded string.
MIN_STRING_LENGTH = 8

# ──────────────────────────────────────────────────────────────────────
# Report format
# ──────────────────────────────────────────────────────────────────────


REPORT_FORMAT = "droidtrace.entropy_analysis.report/1.0"

# ──────────────────────────────────────────────────────────────────────
# Helper: Shannon entropy
# ──────────────────────────────────────────────────────────────────────


def _shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy of *data* in bits per byte."""
    if not data:
        return 0.0
    counter = collections.Counter(data)
    length = len(data)
    entropy = -sum(math.log2(count / length) * (count / length) for count in counter.values())
    return entropy


# ──────────────────────────────────────────────────────────────────────
# Helper: string candidate detection
# ──────────────────────────────────────────────────────────────────────


def _is_base64(s: str) -> bool:
    """Heuristic: check if *s* looks like base64 (only base64 chars + padding)."""
    if len(s) < 4 or len(s) % 4 != 0:
        return False
    base64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    return all(ch in base64_chars for ch in s)


def _is_hex(s: str) -> bool:
    """Heuristic: check if *s* looks like a hex string."""
    if len(s) < 4 or len(s) % 2 != 0:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in s)


def _try_decode_base64(s: str) -> str | None:
    """Attempt to base64-decode *s*; return the text if successful."""
    try:
        decoded = base64.b64decode(s, validate=True)
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return None


def _try_decode_hex(s: str) -> str | None:
    """Attempt to hex-decode *s*; return the text if successful."""
    try:
        decoded = bytes.fromhex(s)
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return None


def _extract_candidates(text: str) -> list[dict[str, Any]]:
    """Extract string candidates from *text* that look like encoded data."""
    candidates: list[dict[str, Any]] = []

    # Find potential base64 candidates (sequences of base64-like characters)
    for match in re.finditer(r"[A-Za-z0-9+/]{8,}={0,2}", text):
        candidate = match.group()
        if _is_base64(candidate):
            decoded = _try_decode_base64(candidate)
            candidates.append(
                {
                    "candidate": candidate,
                    "decode_attempt": "base64",
                    "decoded": decoded or "",
                    "entropy": _shannon_entropy(candidate.encode()),
                }
            )
            continue

    # Find potential hex candidates
    for match in re.finditer(r"[0-9a-fA-F]{16,}", text):
        candidate = match.group()
        if _is_hex(candidate):
            decoded = _try_decode_hex(candidate)
            candidates.append(
                {
                    "candidate": candidate,
                    "decode_attempt": "hex",
                    "decoded": decoded or "",
                    "entropy": _shannon_entropy(candidate.encode()),
                }
            )

    # Find run-length sequences that look encoded (high ratio of unique chars)
    for match in re.finditer(r"[!-~]{16,}", text):
        candidate = match.group()
        ent = _shannon_entropy(candidate.encode())
        if ent >= 5.0:
            candidates.append(
                {
                    "candidate": candidate,
                    "decode_attempt": "high_entropy",
                    "decoded": "",
                    "entropy": ent,
                }
            )

    return candidates


# ──────────────────────────────────────────────────────────────────────
# Entropy analysis adapter
# ──────────────────────────────────────────────────────────────────────


class EntropyAnalysisAdapter(EngineAdapter):
    """Analyzes ZIP entry entropy and extracts string-decoding candidates (Phase 07 Slice C)."""

    name = "entropy_analysis"
    adapter_version = "1.0.0"

    #: The format of the report this adapter produces.
    REPORT_FORMAT = REPORT_FORMAT

    #: Report file name written into the scratch directory.
    REPORT_FILE_NAME = "entropy-analysis-report.json"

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
                "zip.entropy",
                "zip.strings",
                "zip.encoding",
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
                "Entropy and decode-candidate detection are heuristics; high entropy "
                "has legitimate causes and is not a verdict.",
                "A decode candidate is a candidate only; decoded text is not treated "
                "as executable content or as evidence of intent.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """APKs and ZIPs are both ZIP archives, whatever the request named them."""
        return accepts_zip(input_path)

    def _parse_zip_entries(self, zip_path: Path) -> list[dict[str, Any]]:
        """Parse ZIP entries and compute entropy/signals for each."""
        entries: list[dict[str, Any]] = []

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    try:
                        data = zf.read(info.filename)
                    except Exception:
                        # Skip entries that can't be read as text/binary
                        data = b""

                    # Compute entropy
                    ent = _shannon_entropy(data) if len(data) >= MIN_ENTROPY_SIZE else 0.0

                    # Extract string candidates
                    candidates: list[dict[str, Any]] = []
                    if data:
                        try:
                            text = data.decode("utf-8", errors="replace")
                            candidates = _extract_candidates(text)
                        except Exception:
                            candidates = []

                    entries.append(
                        {
                            "entry_name": name,
                            "size": info.file_size,
                            "compressed_size": info.compress_size,
                            "entropy": ent,
                            "has_candidates": len(candidates) > 0,
                            "candidate_count": len(candidates),
                            "candidates": candidates[:10],  # cap at 10 per entry
                        }
                    )
        except zipfile.BadZipFile as exc:
            raise InvalidOutputError(f"Invalid ZIP archive: {zip_path}") from exc
        except RuntimeError as exc:
            raise InvalidOutputError(f"Cannot parse ZIP entry names: {zip_path}") from exc

        return entries

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """Build the supervised request for the entropy runner."""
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
        """A complete report declares its entries list."""
        return phase07_report_is_complete(data, result_key="entries")

    def run_report(self, input_path: Path) -> list[dict[str, Any]]:
        """The entropy payload (runner helper)."""
        if not input_path.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")
        return self._parse_zip_entries(input_path)

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the entropy analysis and string-decoding.

        Returns a dict with key "entries" (list of entry dicts with entropy
        and decoding candidates).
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

    def get_high_entropy_entries(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        """Return entries with entropy >= ENTROPY_THRESHOLD."""
        return [
            entry
            for entry in report.get("entries", [])
            if entry.get("entropy", 0) >= ENTROPY_THRESHOLD
        ]

    def get_decoding_summary(self, report: dict[str, Any]) -> dict[str, int]:
        """Produce a summary of decoding candidates found across all entries."""
        summary: dict[str, int] = {
            "total_candidates": 0,
            "base64_candidates": 0,
            "hex_candidates": 0,
            "high_entropy_candidates": 0,
        }
        for entry in report.get("entries", []):
            for cand in entry.get("candidates", []):
                summary["total_candidates"] += 1
                attempt = cand.get("decode_attempt", "")
                if attempt == "base64":
                    summary["base64_candidates"] += 1
                elif attempt == "hex":
                    summary["hex_candidates"] += 1
                elif attempt == "high_entropy":
                    summary["high_entropy_candidates"] += 1
        return summary
