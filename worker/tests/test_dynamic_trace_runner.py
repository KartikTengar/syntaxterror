"""Integration-flavoured tests for the Phase 08 dynamic-trace program.

The worker validates that every finding carries the orchestrator's normalizer
version.  The replay used to stamp ``1.0`` while the rest of the pipeline used
``1.0.0``, so an otherwise valid replay was rejected as invalid output.
"""

from __future__ import annotations

import json
from pathlib import Path

from droidtrace.engines.programs import dynamic_trace_runner
from droidtrace_evidence.version import NORMALIZER_VERSION


def _trace(tmp_path: Path) -> Path:
    records = [
        {
            "__trace_metadata__": {
                "schema_version": "1.0",
                "parser_version": "dynamic-trace-import-v1",
            }
        },
        {
            "event_id": "network-1",
            "sequence_number": 1,
            "event_type": "network_connection",
            "category": "network",
            "utc_timestamp": "2026-10-26T08:25:56.221Z",
            "evidence_type": "observed",
            "source_tool": "frida",
            "network_protocol": "tcp",
            "network_destination_ip": "127.0.0.1",
            "network_destination_port": 9,
        },
        {
            "event_id": "file-1",
            "sequence_number": 2,
            "event_type": "file_operation",
            "category": "file",
            "utc_timestamp": "2026-10-26T08:25:56.219Z",
            "evidence_type": "observed",
            "source_tool": "frida",
            "file_path": "/data/user/0/com.droidtrace.livetest/files/probe.txt",
            "file_operation": "open",
        },
    ]
    path = tmp_path / "trace.jsonl"
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
    return path


def test_runner_uses_the_pipeline_normalizer_version(tmp_path):
    report = dynamic_trace_runner.run(_trace(tmp_path))

    assert report["outcome"] == "succeeded_with_findings"
    assert report["import_statistics"]["imported_record_count"] == 2
    assert report["import_statistics"]["rejected_record_count"] == 0
    findings = report["findings"]
    assert len(findings) == 4  # two observations + one network + one file operation
    assert {finding["normalizer_version"] for finding in findings} == {NORMALIZER_VERSION}
    assert {finding["rule_id"] for finding in findings} >= {
        "dynamic_replay:network-1",
        "dynamic_replay:file-1",
    }
