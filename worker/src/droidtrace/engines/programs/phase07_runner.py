"""The Phase 07 safe-archive runner program.

The five Phase 07 analyses are static reads of a ZIP archive. They never
extract an entry to disk, execute an entry, resolve a network name or call a
network service. Running them in the worker process would still let a
malformed archive or a parser bug take the worker down, so this program is
the separate process the supervisor starts.

Usage::

    python -m droidtrace.engines.programs.phase07_runner \
        --mode zip_inventory <input> --output <report.json>

The modes are ``zip_inventory``, ``nested_artifacts``, ``entropy_analysis``,
``packer_signals`` and ``elf_jni``. Every report carries its own format and
schema version, the input digest, the engine version and an explicit
``complete`` flag.

An archive that cannot be read exits non-zero. A readable archive that
contains nothing interesting exits zero with a complete, empty observation:
"nothing was found" and "the archive could not be read" are different
answers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from droidtrace.engines.adapters.elf_jni import ElfJniAdapter
from droidtrace.engines.adapters.entropy_analysis import EntropyAnalysisAdapter
from droidtrace.engines.adapters.nested_artifacts import NestedArtifactsAdapter
from droidtrace.engines.adapters.packer_signals import PackerSignalsAdapter
from droidtrace.engines.adapters.zip_inventory import ZipInventoryAdapter
from droidtrace.engines.base import InvalidOutputError, UnsupportedInputError

ENGINE_VERSION = "1.0.0"

#: The report format of every mode.
REPORT_FORMATS: dict[str, str] = {
    "zip_inventory": "droidtrace.zip_inventory.report/1.0",
    "nested_artifacts": "droidtrace.nested_artifacts.report/1.0",
    "entropy_analysis": "droidtrace.entropy_analysis.report/1.0",
    "packer_signals": "droidtrace.packer_signals.report/1.0",
    "elf_jni": "droidtrace.elf_jni.report/1.0",
}

#: The mode-specific top-level key of each report.
RESULT_KEYS: dict[str, str] = {
    "zip_inventory": "inventory",
    "nested_artifacts": "nested",
    "entropy_analysis": "entries",
    "packer_signals": "entries",
    "elf_jni": "entries",
}

#: The limitations of the static heuristics. They are part of every report so
#: that a consumer never has to read the adapter source to know what was and
#: was not established.
LIMITATIONS: dict[str, list[str]] = {
    "zip_inventory": [
        "Inventory and anomaly signals are metadata and naming observations; a "
        "signal is not a malware verdict.",
        "No entry is extracted, executed or followed outside the archive.",
    ],
    "nested_artifacts": [
        "Nested archives are located by entry name and metadata only; their "
        "content is not extracted or parsed.",
        "A nested archive whose name does not carry an archive extension is not "
        "reported by this mode.",
    ],
    "entropy_analysis": [
        "Entropy and decode-candidate detection are heuristics; high entropy has "
        "legitimate causes (compression, media, encryption) and is not a verdict.",
        "A decode candidate is a candidate only; the decoded text is not treated "
        "as executable content or as evidence of intent.",
    ],
    "packer_signals": [
        "Packer, obfuscation, anti-analysis and masquerade detection use naming "
        "patterns and a small signature table; a miss does not establish the "
        "absence of a packer and a hit does not establish malice.",
        "No entry is executed and no anti-analysis behaviour is exercised.",
    ],
    "elf_jni": [
        "ELF metadata is read from entry bytes without loading the library; JNI "
        "matches are string patterns, not a resolved symbol table or a call graph.",
        "A native library in the archive does not establish that it is loaded at " "run time.",
    ],
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run_mode(mode: str, input_path: Path) -> tuple[str, Any]:
    """Run one mode and return ``(result_key, payload)``.

    The adapters are imported only here so that a broken optional analysis
    cannot break the command-line parser. Each adapter's analysis method is a
    pure static read; no subprocess is started by this runner.
    """
    if mode == "zip_inventory":
        return "inventory", ZipInventoryAdapter().run_report(input_path)
    if mode == "nested_artifacts":
        return "nested", NestedArtifactsAdapter().run_report(input_path)
    if mode == "entropy_analysis":
        return "entries", EntropyAnalysisAdapter().run_report(input_path)
    if mode == "packer_signals":
        return "entries", PackerSignalsAdapter().run_report(input_path)
    if mode == "elf_jni":
        return "entries", ElfJniAdapter().run_report(input_path)
    raise ValueError(f"unknown mode: {mode}")


def analyse(input_path: Path, mode: str) -> dict[str, Any]:
    """Produce one Phase 07 report."""
    payload = input_path.read_bytes()
    report: dict[str, Any] = {
        "engine": mode,
        "engine_version": ENGINE_VERSION,
        "report_format": REPORT_FORMATS[mode],
        "report_schema_version": "1.0",
        "input_sha256": _sha256(payload),
        "input_size_bytes": len(payload),
        "complete": True,
        "skipped_reasons": [],
        "limitations": list(LIMITATIONS[mode]),
    }
    result_key, result = _run_mode(mode, input_path)
    report[result_key] = result
    return report


def write_report(report: dict[str, Any], output: Path | None) -> None:
    data = json.dumps(report, sort_keys=True, indent=2).encode("utf-8")
    if output is None:
        sys.stdout.buffer.write(data + b"\n")
    else:
        output.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe, read-only Phase 07 archive analysis",
    )
    parser.add_argument("--mode", required=True, choices=sorted(REPORT_FORMATS))
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=None)
    arguments = parser.parse_args(argv)

    if not arguments.input.is_file():
        print(f"input is not a file: {arguments.input}", file=sys.stderr)
        return 2

    try:
        report = analyse(arguments.input, arguments.mode)
    except (OSError, ValueError, KeyError, InvalidOutputError, UnsupportedInputError) as exc:
        # A malformed archive is an engine failure; the supervisor records it
        # as `tool_failure` and no partial report is invented.
        print(f"analysis failed: {exc}", file=sys.stderr)
        return 1

    write_report(report, arguments.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
