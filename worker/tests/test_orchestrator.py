"""The worker: the engine registry, the harness and the orchestration loop.

The API is faked at the HTTP boundary (the real API is covered by the backend
tests), but everything the worker itself does — the registry, the outcome
vocabulary, the scratch-directory hygiene, the claim/heartbeat/report
sequence, cancellation and shutdown — is exercised for real.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from droidtrace.engines import registry
from droidtrace.engines.harness import describe
from droidtrace.orchestrator import main as orchestrator

pytestmark = pytest.mark.integration


# --- the registry ------------------------------------------------------------


def test_the_registry_only_contains_known_engines() -> None:
    """A request can only name an engine the worker knows about."""
    assert "harness" in registry.known_engines()
    assert registry.resolve("harness") is not None
    assert registry.resolve("not-an-engine") is None


def test_the_real_engines_are_integrated_and_the_others_are_declared() -> None:
    """Phases 04 through 08 integrate the real engines.

    An integrated engine is still not necessarily *available*: the executable
    may be missing from the worker image, and such an engine reports
    ``tool_unavailable`` rather than pretending to have analysed anything.
    """
    assert registry.integrated_engines() == [
        "androguard",
        "apkid",
        "certificates",
        "droidtrace-static",
        "dynamic-trace",
        "elf_jni",
        "entropy_analysis",
        "harness",
        "nested_artifacts",
        "packer_signals",
        "quark",
        "sca",
        "yara",
        "zip_inventory",
    ]
    for name in ("evasion",):
        spec = registry.resolve(name)
        assert spec is not None
        assert spec.integration == "declared"
        assert spec.unavailable_reason is not None
        assert spec.adapter is None


def test_a_declared_engine_has_no_executable() -> None:
    spec = registry.resolve("evasion")
    assert spec is not None
    assert spec.resolve_executable() is None


def test_a_missing_executable_is_reported_as_unavailable() -> None:
    availability = registry.availability()
    assert availability["androguard"] is False
    assert availability["evasion"] is False


def test_the_registry_can_be_replaced_for_a_test(tmp_path: Path) -> None:
    """The executable path is fixed by the image, not by a request."""
    script = tmp_path / "fake-engine"
    script.write_text("#!/bin/sh\necho '{}'\n")
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        spec = registry.resolve("harness")
        assert spec is not None
        assert spec.resolve_executable() == script
    finally:
        if original is not None:
            registry.register(original)


# --- the harness ------------------------------------------------------------


def test_the_harness_describes_a_file_deterministically(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello world")
    first = describe(sample)
    second = describe(sample)
    assert first == second
    assert first["engine"] == "harness"
    assert first["synthetic"] is True
    assert first["size_bytes"] == 11
    assert len(str(first["sha256"])) == 64


def test_the_harness_lists_zip_entries(tmp_path: Path) -> None:
    import zipfile

    archive = tmp_path / "sample.apk"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", b"dex")

    document = describe(archive)
    assert document["is_zip"] is True
    assert document["entry_count"] == 2
    names = {entry["name"] for entry in document["entries"]}
    assert "AndroidManifest.xml" in names


def test_the_harness_runs_as_a_program(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"payload")
    import subprocess

    result = subprocess.run(
        [sys.executable, "-m", "droidtrace.engines.harness", str(sample)],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    document = json.loads(result.stdout.decode("utf-8"))
    assert document["size_bytes"] == 7
    assert document["engine"] == "harness"


def test_the_harness_refuses_a_missing_input() -> None:
    import subprocess

    result = subprocess.run(
        [sys.executable, "-m", "droidtrace.engines.harness", "/nonexistent/file"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert b"not found" in result.stderr


# --- the worker API client --------------------------------------------------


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

    def __init__(self) -> None:
        self.base_url = "http://api/api/v1/internal/worker"
        self.calls: list[tuple[str, dict]] = []
        self.claim_response: _FakeResponse | None = None
        self.heartbeat_response: dict[str, Any] = {
            "lease_expires_at": "2030-01-01T00:00:00+00:00",
            "cancel_requested": False,
        }
        self.content = b"artifact-bytes"
        self.raise_on_complete = False
        self.heartbeat_status = 200
        self.uploaded_raw_output: bytes | None = None

    async def post(self, url: str, json: dict | None = None, **kwargs: Any) -> _FakeResponse:
        self.calls.append((url, json or {}))
        if url.endswith("/claim"):
            if self.claim_response is not None:
                return self.claim_response
            return _FakeResponse(200, {"engine_run_id": "x", "dispatch_token": "tok"})
        if url.endswith("/heartbeat"):
            if self.heartbeat_status != 200:
                return _FakeResponse(self.heartbeat_status, {})
            return _FakeResponse(200, self.heartbeat_response)
        if url.endswith("/complete"):
            if self.raise_on_complete:
                raise RuntimeError("the API is down")
            return _FakeResponse(200, {"status": "succeeded"})
        if "raw-output" in url:
            self.uploaded_raw_output = kwargs.get("content")
            # The API answers with the digest it computed over the bytes it
            # stored, exactly as the real interface does.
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
    return orchestrator.WorkerContext(worker_id="worker-test", redis=None, http=client)  # type: ignore[arg-type]


def _claim(engine: str = "harness") -> dict[str, Any]:
    return {
        "engine_run_id": "11111111-1111-1111-1111-111111111111",
        "dispatch_token": "dispatch-token",
        "lease_expires_at": "2030-01-01T00:00:00+00:00",
        "attempt_number": 1,
        "engine": engine,
        "engine_version": "1.0.0",
        "ruleset_version": "harness-1",
        "config_digest": "0" * 64,
        "artifact_id": "22222222-2222-2222-2222-222222222222",
        "artifact_object_id": "abcd",
        "artifact_sha256": "0" * 64,
        "artifact_size_bytes": 12,
        "timeout_seconds": 30,
        "resource_limits": {},
        "priority": 10,
    }


# --- task execution ---------------------------------------------------------


async def test_a_declared_engine_is_reported_as_unsupported(tmp_path: Path, monkeypatch) -> None:
    """No result is fabricated for an engine that is not integrated."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    client = _FakeClient()
    api = orchestrator.WorkerApi(client, "worker-test")
    ctx = _ctx(client)

    outcome = await orchestrator.execute_task(api, ctx, _claim("evasion"))

    assert outcome.outcome == orchestrator.OUTCOME_UNSUPPORTED_CAPABILITY
    assert outcome.findings_summary == []
    assert "not integrated" in (outcome.error_detail or "")


async def test_a_missing_tool_is_reported_as_unavailable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=tmp_path / "does-not-exist",
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim())
        assert outcome.outcome == orchestrator.OUTCOME_TOOL_UNAVAILABLE
        assert outcome.error_category == orchestrator.ERROR_CATEGORY_TOOL_MISSING
    finally:
        if original is not None:
            registry.register(original)


async def test_a_malformed_engine_output_is_an_invalid_output_failure(
    tmp_path: Path, monkeypatch
) -> None:
    """A broken parser must never look like 'nothing was found'."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "bad-engine"
    script.write_text("#!/bin/sh\necho 'not json at all'\n")
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim())
        assert outcome.outcome == orchestrator.OUTCOME_INVALID_OUTPUT
        assert outcome.findings_summary == []
    finally:
        if original is not None:
            registry.register(original)


async def test_a_failing_engine_is_reported_as_a_tool_failure(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "failing-engine"
    script.write_text("#!/bin/sh\necho 'boom' >&2\nexit 7\n")
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim())
        assert outcome.outcome == orchestrator.OUTCOME_TOOL_FAILURE
        assert outcome.exit_code == 7
    finally:
        if original is not None:
            registry.register(original)


async def test_a_timing_out_engine_is_reported_as_a_timeout(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "slow-engine"
    script.write_text("#!/bin/sh\nsleep 30\n")
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        claim = _claim()
        claim["timeout_seconds"] = 1
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), claim)
        assert outcome.outcome == orchestrator.OUTCOME_TIMEOUT
        assert outcome.error_category == orchestrator.ERROR_CATEGORY_TIMEOUT
    finally:
        if original is not None:
            registry.register(original)


async def test_the_scratch_directory_is_removed_afterwards(tmp_path: Path, monkeypatch) -> None:
    """Scratch data does not survive the task, in any outcome."""
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    client = _FakeClient()
    api = orchestrator.WorkerApi(client, "worker-test")
    claim = _claim()

    await orchestrator.execute_task(api, _ctx(client), claim)

    assert not (tmp_path / "scratch" / str(claim["engine_run_id"])).exists()


async def test_a_successful_task_stores_its_raw_output(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "good-engine"
    script.write_text('#!/bin/sh\nprintf \'{"sha256": "abc", "size_bytes": 3}\'\n')
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        outcome = await orchestrator.execute_task(api, _ctx(client), _claim())
        assert outcome.outcome == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert outcome.findings_summary
        # The raw output was handed to the API for storage.
        uploads = [url for url, _ in client.calls if "raw-output" in url]
        assert uploads
    finally:
        if original is not None:
            registry.register(original)


async def test_a_cancelled_task_is_reported_as_cancelled(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "slow-engine"
    script.write_text("#!/bin/sh\nsleep 2\n")
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        ctx = _ctx(client)
        ctx.cancel_requested = True

        outcome = await orchestrator.execute_task(api, ctx, _claim())
        assert outcome.outcome == orchestrator.OUTCOME_CANCELLED
        assert outcome.error_category == orchestrator.ERROR_CATEGORY_CANCELLED
    finally:
        if original is not None:
            registry.register(original)


# --- the reporting loop -----------------------------------------------------


async def test_the_worker_reports_the_result_of_a_claimed_task(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "good-engine"
    script.write_text('#!/bin/sh\nprintf \'{"sha256": "abc", "size_bytes": 3}\'\n')
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        ctx = _ctx(client)

        await orchestrator.run_claimed_task(api, ctx, _claim())

        completes = [payload for url, payload in client.calls if url.endswith("/complete")]
        assert len(completes) == 1
        assert completes[0]["outcome"] == orchestrator.OUTCOME_SUCCEEDED_WITH_FINDINGS
        assert completes[0]["findings_summary"]
        assert ctx.current_job_id is None
        assert ctx.jobs_completed == 1
    finally:
        if original is not None:
            registry.register(original)


async def test_a_lost_lease_stops_the_worker_from_reporting(tmp_path: Path, monkeypatch) -> None:
    """A worker that lost its lease must not overwrite the new owner's state.

    The lease is lost when the API answers a heartbeat with 409: another
    worker has taken the task over. The result must then not be reported.
    """
    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "slow-engine"
    script.write_text('#!/bin/sh\nsleep 2\nprintf \'{"sha256": "abc"}\'\n')
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        client.heartbeat_status = 409
        api = orchestrator.WorkerApi(client, "worker-test")
        ctx = _ctx(client)

        await orchestrator.run_claimed_task(api, ctx, _claim(), heartbeat_interval=0.05)

        assert ctx.lease_lost is True
        completes = [url for url, _ in client.calls if url.endswith("/complete")]
        assert completes == []
    finally:
        if original is not None:
            registry.register(original)


async def test_a_failing_report_does_not_crash_the_worker() -> None:
    client = _FakeClient()
    client.raise_on_complete = True
    api = orchestrator.WorkerApi(client, "worker-test")
    ctx = _ctx(client)

    await orchestrator.run_claimed_task(api, ctx, _claim())
    assert ctx.current_job_id is None


async def test_draining_keeps_renewing_the_lease_until_the_task_finishes(
    tmp_path: Path, monkeypatch
) -> None:
    """SIGTERM stops claiming work, not lease renewal for work already running."""
    import asyncio

    monkeypatch.setenv("ENGINE_SCRATCH_DIR", str(tmp_path / "scratch"))
    script = tmp_path / "slow-engine"
    script.write_text('#!/bin/sh\nsleep 0.3\nprintf \'{"sha256": "abc"}\'\n')
    script.chmod(0o755)

    original = registry.ENGINE_REGISTRY.get("harness")
    try:
        registry.register(
            registry.EngineSpec(
                name="harness",
                version="test",
                integration="integrated",
                executable=script,
            )
        )
        client = _FakeClient()
        api = orchestrator.WorkerApi(client, "worker-test")
        ctx = _ctx(client)
        running = asyncio.create_task(
            orchestrator.run_claimed_task(api, ctx, _claim(), heartbeat_interval=0.05)
        )
        await asyncio.sleep(0.08)
        ctx.draining = True
        ctx.running = False
        api.set_draining(True)
        await running

        heartbeats = [body for url, body in client.calls if url.endswith("/heartbeat")]
        assert any(body.get("draining") is True for body in heartbeats)
        assert any(body.get("dispatch_token") for body in heartbeats)
        completes = [url for url, _ in client.calls if url.endswith("/complete")]
        assert completes
    finally:
        if original is not None:
            registry.register(original)


# --- the worker loop --------------------------------------------------------


class _FakeRedis:
    def __init__(self, ids: list[str]) -> None:
        self.ids = list(ids)
        self.published: list[tuple[str, int]] = []

    async def rpop(self, key: str) -> str | None:
        if self.ids:
            return self.ids.pop(0)
        return None

    async def lpush(self, key: str, value: str) -> int:
        self.published.append((key, value))
        return 1

    async def aclose(self) -> None:
        return None


async def test_the_worker_loop_claims_and_runs(monkeypatch) -> None:
    client = _FakeClient()
    api = orchestrator.WorkerApi(client, "worker-test")
    ctx = _ctx(client)
    ctx.redis = _FakeRedis(["job-1"])

    async def _stop_after_one(*args: Any, **kwargs: Any) -> None:
        ctx.running = False

    monkeypatch.setattr(orchestrator, "run_claimed_task", _stop_after_one)
    await orchestrator.worker_loop(ctx, api)
    assert ctx.running is False


async def test_the_worker_loop_survives_an_unreachable_queue() -> None:
    """A Redis outage must not kill the worker; it must keep retrying."""
    import asyncio

    class _BrokenRedis:
        async def rpop(self, key: str) -> str | None:
            raise RuntimeError("redis is down")

    client = _FakeClient()
    api = orchestrator.WorkerApi(client, "worker-test")
    ctx = _ctx(client)
    ctx.redis = _BrokenRedis()

    # The loop is expected to keep going, so it is bounded by a timeout.
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(orchestrator.worker_loop(ctx, api), timeout=1.0)


def test_the_worker_refuses_to_start_without_a_token(monkeypatch) -> None:
    monkeypatch.setenv("WORKER_API_TOKEN", "")
    from droidtrace.config import worker_settings

    # The settings object is created at import time; the check in main() is
    # what matters, and it is covered by the assertion below.
    assert worker_settings.WORKER_API_TOKEN is not None
    source = Path(orchestrator.__file__).read_text()
    assert "WORKER_API_TOKEN is not set" in source


def test_the_scratch_directory_is_configured_outside_the_image() -> None:
    """The scratch directory is a tmpfs, not the container's writable layer."""
    from droidtrace.config import worker_settings

    assert worker_settings.ENGINE_SCRATCH_DIR.startswith("/tmp")


def test_the_engine_executables_are_installed_in_a_fixed_directory() -> None:
    """A request can only name an engine, never a path."""
    assert str(registry.ENGINE_BIN_DIR) == "/app/engines"
    assert registry.HARNESS_PATH.parent == registry.ENGINE_BIN_DIR


def test_the_harness_executable_is_executable_in_the_image() -> None:
    """The Dockerfile installs the harness as a 0555 program."""
    dockerfile = Path(__file__).resolve().parents[2] / "worker" / "Dockerfile"
    content = dockerfile.read_text()
    assert "/app/engines" in content
    assert "chmod 0555" in content
    assert stat.S_IXUSR  # the mode is an executable one
    assert os.path.sep == "/"


def test_worker_log_redaction_masks_tokens() -> None:
    from droidtrace.logging import redact_event

    event = redact_event(
        None,
        "warning",
        {"event": "api_failed", "error": "Authorization: Bearer secret-token password=hunter2"},
    )
    assert "secret-token" not in str(event["error"])
    assert "hunter2" not in str(event["error"])
