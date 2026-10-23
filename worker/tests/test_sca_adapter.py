"""The software-composition-analysis adapter (Phase 06 Tier A/B).

The tests here pin the paths that were previously untested and crashed at
runtime: the raw report is constructed from the fields ``RawOutput`` actually
declares, the digest is the digest of the emitted bytes, the version is
reported with the execution-result signature the orchestrator calls with, and
an unsupported input produces an error marker — never a fabricated component
list.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from droidtrace.engines.adapters.sca_adapter import ScaAdapter
from droidtrace.engines.base import RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionResult

LOCKFILE_INPUT = {
    "org.apache.httpcomponents:httpcore": {"version": "4.4.15", "status": "direct"},
    "com.google.guava:guava": {"version": "31.1-jre", "status": "transitive"},
}


def _execution_result() -> ExecutionResult:
    """A minimal, honestly-filled execution result for in-process tiers."""
    return ExecutionResult(
        exit_code=None,
        stdout=b"",
        stderr=b"",
        duration_ms=0,
        started=True,
    )


def test_a_gradle_lockfile_becomes_a_report_with_accurate_components(
    tmp_path: Path,
) -> None:
    lockfile = tmp_path / "modules-2.lockfile"
    lockfile.write_text(json.dumps(LOCKFILE_INPUT), encoding="utf-8")

    adapter = ScaAdapter()
    request = adapter.build_request(
        "gradle_lockfile",
        artifact_path=None,
        metadata={"path": str(lockfile)},
    )
    raw = adapter.collect_raw_output(request)

    assert isinstance(raw, RawOutput)
    assert raw.format == "droidtrace.sca.report/1.0"
    assert raw.schema_version == "1.0"
    # The digest the report advertises is the digest of the bytes it carries.
    assert raw.digest() == hashlib.sha256(raw.data).hexdigest()
    document = json.loads(raw.content.decode("utf-8"))
    components = document["tier_a_components"]
    assert sorted(item["name"] for item in components) == ["guava", "httpcore"]
    assert components[0]["confidence"] == "identified_exact"
    assert adapter.report_is_complete(raw)


def test_an_unsupported_input_is_refused_and_marks_the_report_as_incomplete(
    tmp_path: Path,
) -> None:
    adapter = ScaAdapter()
    with pytest.raises(UnsupportedInputError):
        adapter.build_request("not-a-lockfile-format")

    raw = adapter.collect_raw_output({"input_type": "not-a-lockfile-format", "metadata": {}})
    document = json.loads(raw.content.decode("utf-8"))
    # An error marker is not a component list, and the report says it is not
    # complete instead of pretending the tier produced nothing.
    assert "error" in document
    assert "tier_a_components" not in document
    assert not adapter.report_is_complete(raw)


def test_the_reported_version_comes_with_the_execution_result(tmp_path: Path) -> None:
    adapter = ScaAdapter(version="sca-1.2")
    assert adapter.tool_version(_execution_result(), scratch=tmp_path) == "sca-1.2"
    assert adapter.tool_files() == []


def test_the_declaration_is_consistent_with_the_in_process_tiers() -> None:
    capabilities = ScaAdapter().capabilities()
    assert isinstance(capabilities.known_limitations, tuple)
    for statement in capabilities.known_limitations:
        assert statement
    # The tiers parse in the worker's own process; a declaration that asked
    # the supervisor to start a nonexistent binary would be a lie.
    assert capabilities.invocation.method.value == "library"
    assert capabilities.invocation.in_process is True
    assert capabilities.invocation.executable is None
    assert capabilities.validate_self() == []
