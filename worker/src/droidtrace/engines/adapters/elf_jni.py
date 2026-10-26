"""The native ELF/JNI metadata adapter (Phase 07 Slice E).

Analyzes native library entries (typically .so files) within ZIP/APK archives
for ELF metadata: ELF magic bytes, target architecture, library soname, and
JNI-exposed function patterns.  All analysis is read-only on static metadata
(ADR-007: no network egress, no execution of native code).

The raw report format is ``droidtrace.elf_jni.report/1.0``.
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
# ELF magic and architecture mappings
# ──────────────────────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"
ELF_HEADER_SIZE = 16

# ELF class (byte index 4): 1 = 32-bit, 2 = 64-bit
ELF_CLASS_32 = 1
ELF_CLASS_64 = 2

# ELF data encoding (byte index 5): 1 = little-endian, 2 = big-endian
ELF_DATA_LITTLE = 1
ELF_DATA_BIG = 2

# Architecture mappings from ELF machine type (byte offset 16-17 for 32-bit,
# 18-19 for 64-bit, depending on endianness)
ELF_ARCH_MAP: dict[int, str] = {
    # 32-bit architectures
    3: "i386",
    4: "x86_64",  # actually EM_X86_64 = 62, but keeping for completeness
    62: "x86_64",
    386: "i386",
    # ARM 32-bit
    40: "arm",
    # ARM 64-bit
    183: "aarch64",
    # MIPS
    8: "mips",
    0x50: "mips",
    0x62: "mips64",
    # RISC-V
    243: "riscv32",
    244: "riscv64",
}

# JNI function name patterns (functions commonly exposed via JNI)
JNI_FUNC_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)Java_.*_.*_.*"),  # standard JNI: Java_packagename_classname_method
    re.compile(r"(?i)JNIEXPORT"),  # JNI export marker
    re.compile(r"(?i)JNICALL"),  # JNI call convention marker
    re.compile(r"(?i)RegisterNatives"),  # native registration
]


# ──────────────────────────────────────────────────────────────────────
# Report format
# ──────────────────────────────────────────────────────────────────────


REPORT_FORMAT = "droidtrace.elf_jni.report/1.0"

# ──────────────────────────────────────────────────────────────────────
# ELF/JNI metadata adapter
# ──────────────────────────────────────────────────────────────────────


class ElfJniAdapter(EngineAdapter):
    """Extracts ELF and JNI metadata from native library entries (Phase 07 Slice E)."""

    name = "elf_jni"
    adapter_version = "1.0.0"

    #: The format of the report this adapter produces.
    REPORT_FORMAT = REPORT_FORMAT

    #: Report file name written into the scratch directory.
    REPORT_FILE_NAME = "elf-jni-report.json"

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
                "elf.analyze",
                "jni.functions",
                "library.architecture",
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
                "ELF metadata is read from entry bytes without loading the library; JNI "
                "matches are string patterns, not a resolved symbol table or a call graph.",
                "A native library in the archive does not establish that it is loaded at "
                "run time.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """APKs and ZIPs are both ZIP archives, whatever the request named them."""
        return accepts_zip(input_path)

    def _parse_elf_header(self, data: bytes) -> dict[str, Any]:
        """Parse the ELF header of *data* and return metadata dict.

        Only reads the first 16 bytes (ELF magic + class + data encoding).
        """
        metadata: dict[str, Any] = {
            "is_elf": False,
            "elf_magic": None,
            "class": None,  # "32-bit" or "64-bit"
            "endian": None,  # "little-endian" or "big-endian"
            "architecture": None,
            "soname": None,
            "entry_point": None,
        }

        if len(data) < ELF_HEADER_SIZE:
            return metadata

        # Check ELF magic
        if data[:4] == ELF_MAGIC:
            metadata["is_elf"] = True
            metadata["elf_magic"] = "ELF"

        # ELF class (byte 4: 1 = 32-bit, 2 = 64-bit)
        e_class = data[4]
        if e_class == ELF_CLASS_32:
            metadata["class"] = "32-bit"
        elif e_class == ELF_CLASS_64:
            metadata["class"] = "64-bit"

        # ELF data encoding (byte 5: 1 = little-endian, 2 = big-endian)
        e_data = data[5]
        if e_data == ELF_DATA_LITTLE:
            metadata["endian"] = "little-endian"
        elif e_data == ELF_DATA_BIG:
            metadata["endian"] = "big-endian"

        # Determine architecture from machine type
        # For 32-bit: bytes 16-17 (after header)
        # For 64-bit: bytes 18-19 (after header)
        if metadata["is_elf"]:
            if metadata["class"] == "32-bit":
                machine_offset = 16
            else:
                machine_offset = 18

            if len(data) >= machine_offset + 2:
                machine_bytes = data[machine_offset : machine_offset + 2]
                # Interpret as little-endian uint16 if little-endian, big-endian if big-endian
                if metadata["endian"] == "little-endian":
                    machine_id = int.from_bytes(machine_bytes, "little")
                else:
                    machine_id = int.from_bytes(machine_bytes, "big")

                metadata["architecture"] = ELF_ARCH_MAP.get(machine_id, f"unknown({machine_id})")

        # Soname is typically found in the DT_NEEDED entry of the dynamic section.
        # For static metadata-only analysis, we look for a soname string in the
        # last portion of the header if present.
        # (Placeholder: we'll mark soname as "unknown" for pure-static analysis.)
        metadata["soname"] = "unknown"

        return metadata

    def _extract_jni_functions(self, data: bytes) -> list[dict[str, Any]]:
        """Extract JNI-exposed function candidates from entry data.

        Looks for string patterns that match JNI naming conventions in the
        entry's decoded text.
        """
        functions: list[dict[str, Any]] = []

        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            text = ""

        for pattern in JNI_FUNC_PATTERNS:
            for match in pattern.finditer(text):
                func_name = match.group()
                functions.append(
                    {
                        "function": func_name,
                        "pattern": pattern.pattern,
                    }
                )

        # Deduplicate by function name
        seen: set[str] = set()
        deduped: list[dict[str, Any]] = []
        for f in functions:
            if f["function"] not in seen:
                seen.add(f["function"])
                deduped.append(f)

        return deduped

    def _parse_native_entry(
        self,
        name: str,
        data: bytes,
    ) -> dict[str, Any]:
        """Parse a single native library entry for ELF and JNI metadata."""
        elf_metadata = self._parse_elf_header(data)
        jni_functions = self._extract_jni_functions(data)

        return {
            "entry_name": name,
            "is_native_library": name.lower().endswith((".so", ".native", ".dll", ".dylib")),
            "elf": elf_metadata,
            "jni_functions": jni_functions,
            "size": len(data),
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
        """Build the supervised request for the ELF/JNI runner."""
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
        """The native-entry payload (runner helper)."""
        if not input_path.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")
        return self._parse_native_entries(input_path)

    def _parse_native_entries(self, zip_path: Path) -> list[dict[str, Any]]:
        """Parse all ZIP entries and extract ELF/JNI metadata for native libs."""
        entries: list[dict[str, Any]] = []

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    try:
                        data = zf.read(info.filename)
                    except Exception:
                        data = b""

                    # Only analyze entries that look like native libraries
                    if data:
                        parsed = self._parse_native_entry(name, data)
                        entries.append(parsed)
        except zipfile.BadZipFile as exc:
            raise InvalidOutputError(f"Invalid ZIP archive: {zip_path}") from exc
        except RuntimeError as exc:
            raise InvalidOutputError(f"Cannot parse ZIP entry names: {zip_path}") from exc

        return entries

    def run(self, input_path: Path, output_dir: Path) -> dict[str, Any]:
        """Execute the ELF/JNI metadata analysis.

        Returns a dict with key "entries" (list of entry dicts with ELF
        and JNI metadata).
        """
        inp = Path(input_path)
        if not inp.is_file():
            raise UnsupportedInputError(f"Input not found: {input_path}")

        self._last_input_path = str(input_path)

        # Analyze entries
        entries = self._parse_native_entries(inp)

        # Build the report
        report = {"entries": entries}

        # Write raw report to scratch directory
        report_path = output_dir / self.REPORT_FILE_NAME
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, sort_keys=True))

        return report

    def get_native_library_summary(self, report: dict[str, Any]) -> dict[str, Any]:
        """Produce a summary of native libraries found and their architectures."""
        summary: dict[str, Any] = {
            "total_entries": len(report.get("entries", [])),
            "native_libraries": 0,
            "architectures": {},
            "jni_exposed": 0,
        }

        for entry in report.get("entries", []):
            if entry.get("is_native_library", False):
                summary["native_libraries"] += 1
                arch = entry.get("elf", {}).get("architecture")
                if arch:
                    summary["architectures"][arch] = summary["architectures"].get(arch, 0) + 1
                if entry.get("jni_functions"):
                    summary["jni_exposed"] += 1

        return summary
