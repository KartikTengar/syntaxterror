"""The dynamic-trace engine program.

This program exists to run the Phase 08 dynamic-evidence pipeline as a
real engine: it is started as a real subprocess, under the real supervisor,
with the real resource limits, timeout and output bounds. It reads a
versioned dynamic trace (JSONL/NDJSON), imports it immutably, and replays
it deterministically.

It never executes the content of the trace: it only reprocesses recorded
observations and applies the replay rule evaluators. The output is labelled
``engine: "dynamic_trace_replay"`` and carries the evidence vocabulary
(observed / imported / inferred / ai_interpretation) so that nothing in the
report can be mistaken for a static-analysis result.

Run it as a program::

    droidtrace-dynamic-trace <input-file>

It writes a JSON document to standard output and exits 0. Any failure is
reported on standard error with a non-zero exit code.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from droidtrace_evidence.version import NORMALIZER_VERSION

from droidtrace.dynamic_trace_schema import TraceEnvelope
from droidtrace.trace_importer import import_trace_file
from droidtrace.trace_replay import ReplayConfiguration, replay_trace_envelope

#: The engine label every report carries.
ENGINE_NAME = "dynamic_trace_replay"

#: The report schema version of this program's output.
REPORT_SCHEMA_VERSION = "1.0"

#: The deterministic default rule order of the replay.
DEFAULT_RULE_ORDER = (
    "identify_crashes",
    "identify_network",
    "identify_file_ops",
    "identify_ui_transitions",
    "identify_process_termination",
)


def run(path: Path) -> dict[str, object]:
    """Import and replay one trace file, returning the report document."""
    raw_bytes = path.read_bytes()
    imported = import_trace_file(raw_bytes)

    if imported.get("error"):
        return {
            "engine": ENGINE_NAME,
            "schema_version": REPORT_SCHEMA_VERSION,
            "error": imported["error"],
            "trace_sha256": imported["sha256"],
            "trace_size_bytes": imported["byte_count"],
            "source_format": imported["source_format"],
            "parser_version": imported["parser_version"],
            "effective_schema_version": imported["effective_schema_version"],
            "import_statistics": imported["statistics"],
            "manifest": imported["manifest"].model_dump(mode="json"),
            "outcome": "import_failed",
            "findings": [],
            "coverage": {},
        }

    envelope = TraceEnvelope(
        manifest=imported["manifest"],
        events=imported["events"],
        imported_record_count=imported["statistics"]["imported_record_count"],
        rejected_record_count=imported["statistics"]["rejected_record_count"],
    )

    replayed = replay_trace_envelope(
        envelope,
        ReplayConfiguration(
            schema_version="1.0",
            normalizer_version=NORMALIZER_VERSION,
            rule_order=DEFAULT_RULE_ORDER,
        ),
    )

    return {
        "engine": ENGINE_NAME,
        "schema_version": REPORT_SCHEMA_VERSION,
        "trace_sha256": imported["sha256"],
        "trace_size_bytes": imported["byte_count"],
        "source_format": imported["source_format"],
        "parser_version": imported["parser_version"],
        "effective_schema_version": imported["effective_schema_version"],
        "import_statistics": imported["statistics"],
        "manifest": imported["manifest"].model_dump(mode="json"),
        "outcome": replayed["outcome"].value,
        "replay_manifest": replayed["manifest"].model_dump(mode="json"),
        "findings": replayed["findings"],
        "coverage": replayed["coverage"],
        "diagnostics": list(replayed["diagnostics"]),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: droidtrace-dynamic-trace <input-file>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    if not path.is_file():
        print(f"input not found: {path.name}", file=sys.stderr)
        return 2
    try:
        document = run(path)
    except Exception as exc:  # noqa: BLE001 - a program reports its own failures
        print(f"dynamic trace pipeline failed: {exc}", file=sys.stderr)
        return 1
    json.dump(document, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
