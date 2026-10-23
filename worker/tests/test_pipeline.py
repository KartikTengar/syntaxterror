"""The integrated pipeline of the worker (Phase 04).

The tests here drive the whole path a task takes inside the worker: the
artifact is fetched, the real engine is started under the supervisor, its raw
report is preserved, and the report is normalized into findings of the
evidence contract.

The API is faked at the HTTP boundary — the real interface is covered by the
backend tests — but everything the worker does is exercised for real,
including the real engines.
"""

from __future__ import annotations

import hashlib
import json
import shlex
from pathlib import Path
from typing import Any

import pytest
from conftest import androguard_runner
from droidtrace.engines import registry
from droidtrace.engines.adapters.androguard import AndroguardAdapter
from droidtrace.orchestrator import main as orchestrator
from droidtrace_evidence.models import Finding

pytestmark = pytest.mark.integration


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.content = b""

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import httpx

            raise httpx.HTTPStatusError(
                "failed",
                request=httpx.Request("POST", "http://test"),
                response=httpx.Response(self.status_code),
            )


class _FakeClient:
    """Records the calls the worker makes to the API."""

    def __init__(self, content: bytes = b"artifact-bytes") -> None:
        self.base_url = "http://api/api/v1/internal/worker"
        self.calls: list[tuple[str, dict]] = []
        self.content = content
        self.uploaded_raw_output: bytes | None = None
        self.upload_params: dict[str, str] = {}
        self.raise_on_upload = False

    async def post(self, url: str, json: dict | None = None, **kwargs: Any) -> _FakeResponse:
        self.calls.append((url, json or {}))
        if url.endswith("/claim"):
            return _FakeResponse(
                200,
                {"engine_run_id": "x", "dispatch_token": "tok"},
            )
        if url.endswith("/heartbeat"):
            return _FakeResponse(
                200, {"lease_expires_at": "2030-01-01T00:00:00+00:00", "cancel_requested": False}
            )
        if url.endswith("/complete"):
            return _FakeResponse(200, {"status": "succeeded"})
        if "raw-output" in url:
            if self.raise_on_upload:
                raise RuntimeError("the artifact store is unreachable")
            self.uploaded_raw_output = kwargs.get("content")
            self.upload_params = {str(k): str(v) for k, v in (kwargs.get("params") or {}).items()}
            digest = hashlib.sha256(self.uploaded_raw_output or b"").hexdigest()
            return _FakeResponse(
                200,
                {
                    "object_id": "raw-object-id",
                    "sha256": digest,
                    "size_bytes": len(self.uploaded_raw_output or b""),
                },
            )
        return _FakeResponse(200, {})

    async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append((url, {}))
        response = _FakeResponse(200)
        response.content = self.content
        return response

    async def aclose(self) -> None:
        return None


def _ctx(client: _FakeClient) -> orchestrator.WorkerContext:
    return orchestrator.WorkerContext(
        worker_id="worker-test",
        redis=None,
        http=client,  # type: ignore[arg-type]
    )


def _claim(engine: str = "androguard", artifact: bytes = b"artifact-bytes") -> dict[str, Any]:
    return {
        "engine_run_id": "11111111-1111-1111-1111-111111111111",
        "dispatch_token": "dispatch-token",
        "lease_expires_at": "2030-01-01T00:00:00+00:00",
        "attempt_number": 1,
        "engine": engine,
        "engine_version": "1.0.0",
        "ruleset_version": "r1",
        "config_digest": "0" * 64,
        "artifact_id": "22222222-2222-2222-2222-222222222222",
        "artifact_object_id": "abcd",
        "artifact_sha256": "a" * 64,
        "artifact_size_bytes": len(artifact),
        "timeout_seconds": 120,
        "resource_limits": {},
        "priority": 10,
    }


def _register(name: str, executable: Path) -> None:
    """Register an engine with the given program."""
    from droidtrace.engines.adapters.generic import GenericAdapter

    registry.register(
        registry.EngineSpec(
            name=name,
            version="test",
            integration="integrated",
            executable=executable,
            adapter=GenericAdapter(executable, engine=name),
        )
    )


def _runner_script(tmp_path: Path) -> Path:
    """A wrapper that starts the real Androguard runner program."""
    script = tmp_path / "androguard-runner"
    command = " ".join(shlex.quote(part) for part in androguard_runner())
    script.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
    script.chmod(0o755)
    return script


# --- the whole path of a task ------------------------------------------------


async def test_a_real_engine_produces_findings_and_a_preserved_report(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """The real engine runs, its report is preserved and it is normalized."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                ruleset_version="androguard-3.3.5",
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")

        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))

        assert outcome.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert outcome.findings
        assert outcome.raw_output_object_id == "raw-object-id"
        assert (
            outcome.raw_output_sha256
            == hashlib.sha256(client.uploaded_raw_output or b"").hexdigest()
        )
        assert outcome.raw_output_format == "droidtrace.androguard.report/1.0"
        assert outcome.tool_version == "3.3.5"
        assert outcome.adapter_version is not None
        assert outcome.normalizer_version == "1.0.0"

        # The findings satisfy the contract.
        for payload in outcome.findings:
            finding = Finding.model_validate(payload)
            assert finding.engine == "androguard"
            assert finding.provenance.raw_output_object_id == "raw-object-id"
            assert finding.source_artifact.sha256 == "a" * 64

        # The summary and the findings agree.
        assert len(outcome.findings_summary) == len(outcome.findings)
    finally:
        if original is not None:
            registry.register(original)


async def test_the_report_is_stored_before_the_findings_are_normalized(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """The report is the evidence; the findings are a view of it."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))
        assert outcome.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert client.uploaded_raw_output is not None
        assert client.upload_params["raw_output_format"] == ("droidtrace.androguard.report/1.0")
        assert client.upload_params["raw_output_sha256"] == outcome.raw_output_sha256
        assert client.upload_params["engine_run_id"] == ("11111111-1111-1111-1111-111111111111")
    finally:
        if original is not None:
            registry.register(original)


async def test_a_failure_to_store_the_report_is_an_infrastructure_failure(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """Without the report there is no evidence, so there is no result."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        client.raise_on_upload = True
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))
        assert outcome.outcome == orchestrator.OUTCOME_INFRASTRUCTURE_FAILURE
        assert outcome.error_category == orchestrator.ERROR_CATEGORY_INFRASTRUCTURE
        assert outcome.findings == []
    finally:
        if original is not None:
            registry.register(original)


async def test_one_engine_failing_does_not_hide_the_other(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """A failing engine and a working engine are told apart."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    failing = tmp_path / "failing-engine"
    failing.write_text("#!/bin/sh\necho 'boom' >&2\nexit 3\n", encoding="utf-8")
    failing.chmod(0o755)

    original_good = registry.ENGINE_REGISTRY.get("androguard")
    original_bad = registry.ENGINE_REGISTRY.get("apkid")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        registry.register(
            registry.EngineSpec(
                name="apkid",
                version="2.1.3",
                integration="integrated",
                executable=failing,
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")

        good = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))
        bad = await orchestrator.execute_task(api, _ctx(client), _claim("apkid"))

        assert good.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert good.findings
        assert bad.outcome == orchestrator.OUTCOME_TOOL_FAILURE
        assert bad.exit_code == 3
        assert bad.findings == []
    finally:
        if original_good is not None:
            registry.register(original_good)
        if original_bad is not None:
            registry.register(original_bad)


async def test_an_unavailable_engine_is_reported_as_unavailable(
    tmp_path: Path, monkeypatch
) -> None:
    """An engine that is not installed says so; it does not fail silently."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    original = registry.ENGINE_REGISTRY.get("apkid")
    try:
        registry.register(
            registry.EngineSpec(
                name="apkid",
                version="2.1.3",
                integration="integrated",
                executable=tmp_path / "not-installed",
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("apkid"))
        assert outcome.outcome == orchestrator.OUTCOME_TOOL_UNAVAILABLE
        assert outcome.error_category == orchestrator.ERROR_CATEGORY_TOOL_MISSING
    finally:
        if original is not None:
            registry.register(original)


async def test_an_unsupported_input_is_distinguished_from_a_failure(
    tmp_path: Path, monkeypatch, not_an_apk: Path
) -> None:
    """An input the engine cannot read is not a crash."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        from droidtrace.engines.adapters.androguard import AndroguardAdapter

        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=not_an_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))
        assert outcome.outcome == orchestrator.OUTCOME_UNSUPPORTED_INPUT
        assert outcome.findings == []
        assert outcome.input_type == "unknown"
    finally:
        if original is not None:
            registry.register(original)


async def test_a_malformed_report_is_an_invalid_output(tmp_path: Path, monkeypatch) -> None:
    """A broken report is never presented as 'nothing was found'."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "broken-engine"
    script.write_text("#!/bin/sh\necho 'not json at all'\n", encoding="utf-8")
    script.chmod(0o755)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        _register("androguard", script)
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("androguard"))
        assert outcome.outcome == orchestrator.OUTCOME_INVALID_OUTPUT
        assert outcome.findings == []
        assert outcome.findings_summary == []
        # The report was still preserved: it is evidence, even when it cannot
        # be read.
        assert client.uploaded_raw_output is not None
    finally:
        if original is not None:
            registry.register(original)


async def test_the_real_apkid_produces_indicators(
    tmp_path: Path, monkeypatch, insecure_apk: Path, apkid_program: str
) -> None:
    """The real APKiD runs through the whole path of a task."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    original = registry.ENGINE_REGISTRY.get("apkid")
    try:
        from droidtrace.engines.adapters.apkid import ApkidAdapter

        executable = Path(apkid_program)
        registry.register(
            registry.EngineSpec(
                name="apkid",
                version="2.1.3",
                integration="integrated",
                executable=executable,
                adapter=ApkidAdapter(executable, version="2.1.3"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim("apkid"))
        assert outcome.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert outcome.raw_output_format == "apkid.json/1.0"
        assert outcome.findings
        assert outcome.findings[0]["engine"] == "apkid"
        # The indicator is a heuristic, never a verdict.
        assert outcome.findings[0]["evidence_classification"] == "heuristic"
    finally:
        if original is not None:
            registry.register(original)


async def test_the_scratch_directory_is_removed_after_a_real_run(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """The scratch data does not survive the task."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")
        claim = _claim("androguard")
        await orchestrator.execute_task(api, _ctx(client), claim)
        assert not (tmp_path / "scratch" / claim["engine_run_id"]).exists()
    finally:
        if original is not None:
            registry.register(original)


async def test_the_worker_reports_the_findings_of_a_claimed_task(
    tmp_path: Path, monkeypatch, insecure_apk: Path
) -> None:
    """The findings reach the API with the result of the task."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = _runner_script(tmp_path)
    original = registry.ENGINE_REGISTRY.get("androguard")
    try:
        registry.register(
            registry.EngineSpec(
                name="androguard",
                version="3.3.5",
                integration="integrated",
                executable=script,
                adapter=AndroguardAdapter(script, version="3.3.5"),
            )
        )
        client = _FakeClient(content=insecure_apk.read_bytes())
        api = orchestrator.WorkerApi(client, "worker-test")
        await orchestrator.run_claimed_task(api, _ctx(client), _claim("androguard"))

        completes = [payload for url, payload in client.calls if url.endswith("/complete")]
        assert len(completes) == 1
        payload = completes[0]
        assert payload["outcome"] == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert payload["findings"]
        assert payload["raw_output_sha256"]
        assert payload["raw_output_format"] == "droidtrace.androguard.report/1.0"
        assert payload["normalizer_version"] == "1.0.0"
        # The payload is JSON-serialisable.
        json.dumps(payload)
    finally:
        if original is not None:
            registry.register(original)
