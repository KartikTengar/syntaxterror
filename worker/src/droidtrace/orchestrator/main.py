"""The analysis worker (Phase 03).

The worker is deliberately small and has no database credentials and no
object-store credentials. It:

1. takes an engine-run id from the dispatch queue (Redis);
2. **claims** it through the API's internal interface, which is atomic and
   issues a fencing token;
3. fetches the bytes of the artifact it was assigned;
4. runs the engine under :mod:`droidtrace.execution.supervisor` in its own
   scratch directory;
5. **renews its lease** while it works, and stops when the API says the
   task was cancelled;
6. stores the raw output as a derived artifact through the API;
7. reports the outcome.

Delivery is at-least-once. The worker never assumes it owns a task: every
update presents the fencing token it was given, so a worker whose lease
expired cannot overwrite the state of the task after another worker took it
over.

The worker is also the thing that must be *stoppable*. On SIGTERM it stops
claiming, lets the task in flight finish (or reports it as failed so that it
is retried), and exits.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import shutil
import signal
import socket
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any

import httpx
import redis.asyncio as redis
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import NormalizationContext, RawReportError
from droidtrace_evidence.version import NORMALIZER_VERSION

from droidtrace.config import worker_settings
from droidtrace.engines import registry
from droidtrace.engines.adapters.generic import GenericAdapter
from droidtrace.engines.adapters.yara import YaraAdapter, YaraPack
from droidtrace.engines.base import (
    EngineAdapter,
    InvalidOutputError,
    UnsupportedInputError,
)
from droidtrace.execution.supervisor import (
    ExecutionResult,
    ResourceLimits,
    ToolNotAvailableError,
    run_supervised,
)
from droidtrace.logging import get_logger, setup_logging

setup_logging()
logger = get_logger(__name__)

#: The outcome vocabulary, mirrored from the backend's contract. The worker
#: reports one of these; the API validates it.
OUTCOME_SUCCEEDED_WITH_FINDINGS = "succeeded_with_findings"
OUTCOME_SUCCEEDED_NO_FINDINGS = "succeeded_no_findings"
OUTCOME_PARTIAL = "partial"
OUTCOME_UNSUPPORTED_INPUT = "unsupported_input"
OUTCOME_UNSUPPORTED_CAPABILITY = "unsupported_capability"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_CANCELLED = "cancelled"
OUTCOME_TOOL_UNAVAILABLE = "tool_unavailable"
OUTCOME_TOOL_FAILURE = "tool_failure"
OUTCOME_INVALID_OUTPUT = "invalid_output"
OUTCOME_INFRASTRUCTURE_FAILURE = "infrastructure_failure"

ERROR_CATEGORY_NONE = "none"
ERROR_CATEGORY_TRANSIENT = "transient"
ERROR_CATEGORY_PERMANENT = "permanent"
ERROR_CATEGORY_TIMEOUT = "timeout"
ERROR_CATEGORY_CANCELLED = "cancelled"
ERROR_CATEGORY_TOOL_MISSING = "tool_missing"
ERROR_CATEGORY_INVALID_OUTPUT = "invalid_output"
ERROR_CATEGORY_INFRASTRUCTURE = "infrastructure"

PRIORITY_BANDS: tuple[int, ...] = (1, 5, 10)


class LeaseLostError(Exception):
    """The worker no longer owns the task it was working on."""


@dataclass
class WorkerContext:
    """Everything the worker needs to run."""

    worker_id: str
    redis: Any
    http: httpx.AsyncClient
    hostname: str = field(default_factory=socket.gethostname)
    running: bool = True
    draining: bool = False
    current_job_id: str | None = None
    jobs_completed: int = 0
    jobs_failed: int = 0
    dispatch_token: str | None = None
    cancel_requested: bool = False
    lease_lost: bool = False

    @property
    def api_base(self) -> str:
        return worker_settings.API_INTERNAL_URL.rstrip("/") + "/api/v1/internal/worker"


# --- API client -------------------------------------------------------------


class WorkerApi:
    """A thin client for the API's internal worker interface."""

    def __init__(self, client: httpx.AsyncClient, worker_id: str) -> None:
        self._client = client
        self._worker_id = worker_id
        self._worker_draining = False

    def set_draining(self, draining: bool) -> None:
        """Remember the worker's drain state for the next heartbeat."""
        self._worker_draining = draining

    def _url(self, path: str) -> str:
        """The absolute URL of an endpoint.

        httpx normalises ``base_url`` to end with a slash, so the path is
        appended without one to avoid a doubled separator.
        """
        return f"{str(self._client.base_url).rstrip('/')}/{path.lstrip('/')}"

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "X-Worker-Token": worker_settings.WORKER_API_TOKEN,
            "Content-Type": "application/json",
        }

    async def claim(self, engine_run_id: str) -> dict[str, Any] | None:
        """Claim a task. None when it is not claimable (someone else won)."""
        response = await self._client.post(
            self._url(f"engine-runs/{engine_run_id}/claim"),
            json={
                "worker_id": self._worker_id,
                "hostname": socket.gethostname(),
                "version": "3.0.0",
            },
            headers=self._headers,
        )
        if response.status_code == 409:
            return None
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
        return payload

    async def heartbeat(self, engine_run_id: str, dispatch_token: str) -> dict[str, Any]:
        response = await self._client.post(
            self._url(f"engine-runs/{engine_run_id}/heartbeat"),
            json={"worker_id": self._worker_id, "dispatch_token": dispatch_token},
            headers=self._headers,
        )
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
        return payload

    async def complete(
        self,
        engine_run_id: str,
        dispatch_token: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        response = await self._client.post(
            self._url(f"engine-runs/{engine_run_id}/complete"),
            json={"worker_id": self._worker_id, "dispatch_token": dispatch_token, **payload},
            headers=self._headers,
        )
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    async def heartbeat_worker(
        self,
        current_engine_run_id: str | None,
        jobs_completed: int = 0,
        jobs_failed: int = 0,
    ) -> None:
        response = await self._client.post(
            self._url("heartbeat"),
            json={
                "worker_id": self._worker_id,
                "hostname": socket.gethostname(),
                "version": "3.0.0",
                "current_engine_run_id": current_engine_run_id,
                "concurrency": worker_settings.WORKER_CONCURRENCY,
                "jobs_completed": jobs_completed,
                "jobs_failed": jobs_failed,
                "draining": self._worker_draining,
            },
            headers=self._headers,
        )
        response.raise_for_status()

    async def fetch_artifact(self, artifact_id: str) -> bytes:
        """Fetch the bytes of the artifact this task is about."""
        response = await self._client.get(
            self._url(f"artifacts/{artifact_id}/content"),
            headers={"X-Worker-Token": worker_settings.WORKER_API_TOKEN},
        )
        response.raise_for_status()
        return response.content

    async def fetch_yara_pack(self) -> dict[str, Any] | None:
        """Fetch the active YARA pack, or None when none is active."""
        response = await self._client.get(
            self._url("intel/yara-pack"),
            headers={"X-Worker-Token": worker_settings.WORKER_API_TOKEN},
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
        return payload

    async def upload_raw_output(
        self,
        parent_artifact_id: str,
        engine: str,
        engine_version: str,
        payload: bytes,
        *,
        engine_run_id: str | None = None,
        attempt_number: int = 1,
        raw_output_format: str | None = None,
        raw_output_sha256: str | None = None,
        adapter_version: str | None = None,
        tool_version: str | None = None,
        normalizer_version: str | None = None,
        ruleset_version: str | None = None,
    ) -> dict[str, Any]:
        """Store the raw output as a derived artifact of the input."""
        params: dict[str, str] = {
            "parent_artifact_id": parent_artifact_id,
            "engine": engine,
            "engine_version": engine_version,
            "attempt_number": str(attempt_number),
        }
        if engine_run_id:
            params["engine_run_id"] = engine_run_id
        if raw_output_format:
            params["raw_output_format"] = raw_output_format
        if raw_output_sha256:
            params["raw_output_sha256"] = raw_output_sha256
        if adapter_version:
            params["adapter_version"] = adapter_version
        if tool_version:
            params["tool_version"] = tool_version
        if normalizer_version:
            params["normalizer_version"] = normalizer_version
        if ruleset_version:
            params["ruleset_version"] = ruleset_version
        response = await self._client.post(
            self._url("artifacts/raw-output"),
            params=params,
            content=payload,
            headers={
                "X-Worker-Token": worker_settings.WORKER_API_TOKEN,
                "Content-Type": "application/octet-stream",
            },
        )
        response.raise_for_status()
        stored: dict[str, Any] = response.json()
        return stored


# --- lease maintenance ------------------------------------------------------


class LeaseKeeper:
    """Renews the lease of the task in flight and watches for cancellation."""

    def __init__(
        self, api: WorkerApi, ctx: WorkerContext, interval_seconds: float | None = None
    ) -> None:
        self._api = api
        self._ctx = ctx
        self._interval = interval_seconds
        self._task: asyncio.Task[None] | None = None

    async def _loop(self) -> None:
        interval = self._interval
        if interval is None:
            interval = max(1, worker_settings.JOB_HEARTBEAT_INTERVAL)
        # A SIGTERM puts the worker into draining, not into "stop renewing".
        # The task in flight still owns its lease while it finishes, otherwise
        # a graceful restart would let the lease expire underneath it and turn
        # one task into two.
        while self._ctx.current_job_id:
            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                raise
            touch_heartbeat_file()
            if not self._ctx.current_job_id or not self._ctx.dispatch_token:
                continue
            try:
                result = await self._api.heartbeat(
                    self._ctx.current_job_id, self._ctx.dispatch_token
                )
                try:
                    await self._api.heartbeat_worker(
                        self._ctx.current_job_id,
                        self._ctx.jobs_completed,
                        self._ctx.jobs_failed,
                    )
                except Exception as exc:  # noqa: BLE001 - task lease is the priority
                    logger.warning("worker_heartbeat_during_task_failed", error=str(exc))
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 409:
                    # The lease was lost: another worker owns the task now.
                    self._ctx.lease_lost = True
                    logger.warning("lease_lost", engine_run_id=self._ctx.current_job_id)
                    return
                logger.warning("heartbeat_failed", error=str(exc))
                continue
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                logger.warning("heartbeat_failed", error=str(exc))
                continue
            if result.get("cancel_requested"):
                self._ctx.cancel_requested = True
                logger.info("cancellation_requested", engine_run_id=self._ctx.current_job_id)
                return

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="droidtrace-lease-keeper")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            self._task = None


# --- task execution ---------------------------------------------------------


@dataclass
class TaskOutcome:
    """What the worker will report."""

    outcome: str
    error_category: str = ERROR_CATEGORY_NONE
    error_detail: str | None = None
    #: A short summary of every finding, for the task row.
    findings_summary: list[dict] = field(default_factory=list)
    #: The full normalized findings, in the evidence contract.
    findings: list[dict] = field(default_factory=list)
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None
    raw_output_format: str | None = None
    raw_output_size_bytes: int | None = None
    duration_ms: int | None = None
    exit_code: int | None = None
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    tool_version: str | None = None
    tool_digest: str | None = None
    ruleset_version: str | None = None
    ruleset_digest: str | None = None
    adapter_version: str | None = None
    normalizer_version: str | None = None
    coverage: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped_reasons: list[str] = field(default_factory=list)
    engine_metadata: dict[str, Any] = field(default_factory=dict)
    execution_config: dict[str, Any] = field(default_factory=dict)
    input_type: str | None = None


def _summary_of(finding: dict[str, Any]) -> dict[str, Any]:
    """The short form of a finding, for the task row."""
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "engine": finding.get("engine"),
        "issue_key": finding.get("issue_key"),
    }


def _detect_input_type(path: Path) -> str:
    """The kind of artifact the engine was given."""
    try:
        with path.open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return "unknown"
    if head == b"PK\x03\x04":
        return "apk"
    if head == b"dex\n":
        return "dex"
    return "unknown"


async def execute_task(
    api: WorkerApi,
    ctx: WorkerContext,
    claim: dict[str, Any],
) -> TaskOutcome:
    """Execute one claimed task and produce the outcome to report."""
    engine_name = claim["engine"]
    engine_version = claim["engine_version"]
    artifact_id = claim["artifact_id"]
    timeout = float(claim.get("timeout_seconds") or worker_settings.JOB_TIMEOUT_SECONDS)

    spec = registry.resolve(engine_name)
    if spec is None:
        return TaskOutcome(
            outcome=OUTCOME_UNSUPPORTED_CAPABILITY,
            error_category=ERROR_CATEGORY_PERMANENT,
            error_detail=f"Engine '{engine_name}' is not known to this worker.",
        )
    if not spec.is_integrated:
        return TaskOutcome(
            outcome=OUTCOME_UNSUPPORTED_CAPABILITY,
            error_category=ERROR_CATEGORY_PERMANENT,
            error_detail=spec.unavailable_reason
            or f"Engine '{engine_name}' is not integrated in this release.",
            tool_version=spec.version,
        )

    adapter = spec.adapter
    if adapter is None:
        # An integrated engine that has not declared an adapter of its own is
        # still run under the supervisor; its report is preserved, but the
        # report is not interpreted beyond being a JSON document.
        adapter = GenericAdapter(spec.executable or Path(), engine=engine_name)

    ruleset_version = spec.ruleset_version
    if engine_name == "yara":
        try:
            pack_payload = await api.fetch_yara_pack()
        except Exception as exc:  # noqa: BLE001 - reported as infrastructure failure
            return TaskOutcome(
                outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
                error_category=ERROR_CATEGORY_INFRASTRUCTURE,
                error_detail=f"the active YARA pack could not be fetched: {exc}",
                tool_version=spec.version,
            )
        if pack_payload is None:
            return TaskOutcome(
                outcome=OUTCOME_UNSUPPORTED_CAPABILITY,
                error_category=ERROR_CATEGORY_PERMANENT,
                error_detail=(
                    "No YARA rule pack is active. The artifact was not scanned and "
                    "this is not a no-findings result."
                ),
                tool_version=spec.version,
            )
        try:
            pack = YaraPack(
                pack_id=str(pack_payload["pack_id"]),
                name=str(pack_payload["name"]),
                version=str(pack_payload["version"]),
                source=str(pack_payload.get("source") or ""),
                license=str(pack_payload.get("license") or ""),
                rules_sha256=str(pack_payload["rules_sha256"]),
                rules_text=str(pack_payload["rules_text"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            return TaskOutcome(
                outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
                error_category=ERROR_CATEGORY_INFRASTRUCTURE,
                error_detail=f"the active YARA pack response is malformed: {exc}",
                tool_version=spec.version,
            )
        adapter = YaraAdapter(spec.executable or Path(), version=spec.version, pack=pack)
        ruleset_version = f"{pack.pack_id}:{pack.version}"[:128]

    executable = spec.resolve_executable()
    if executable is None:
        return TaskOutcome(
            outcome=OUTCOME_TOOL_UNAVAILABLE,
            error_category=ERROR_CATEGORY_TOOL_MISSING,
            error_detail=(
                f"The executable for engine '{engine_name}' is not present in this worker image."
            ),
            tool_version=spec.version,
        )

    scratch = Path(worker_settings.ENGINE_SCRATCH_DIR) / str(claim["engine_run_id"])
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        try:
            payload = await api.fetch_artifact(artifact_id)
        except Exception as exc:  # noqa: BLE001 - reported as an infrastructure failure
            return TaskOutcome(
                outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
                error_category=ERROR_CATEGORY_INFRASTRUCTURE,
                error_detail=f"the artifact could not be fetched: {exc}",
                tool_version=spec.version,
            )

        input_path = scratch / "input.bin"
        input_path.write_bytes(payload)
        input_type = _detect_input_type(input_path)

        limits = ResourceLimits(
            cpu_seconds=int(
                claim.get("resource_limits", {}).get("cpu_seconds", worker_settings.MAX_CPU_SECONDS)
            ),
            memory_mb=int(
                claim.get("resource_limits", {}).get("memory_mb", worker_settings.MAX_MEMORY_MB)
            ),
        )

        try:
            request = adapter.build_request(
                input_path=input_path,
                scratch=scratch,
                timeout_seconds=timeout,
                limits=limits,
                max_output_bytes=worker_settings.MAX_CAPTURE_BYTES,
            )
        except UnsupportedInputError as exc:
            return TaskOutcome(
                outcome=OUTCOME_UNSUPPORTED_INPUT,
                error_category=ERROR_CATEGORY_PERMANENT,
                error_detail=str(exc),
                tool_version=spec.version,
                input_type=input_type,
            )

        try:
            result = await run_supervised(request)
        except ToolNotAvailableError as exc:
            return TaskOutcome(
                outcome=OUTCOME_TOOL_UNAVAILABLE,
                error_category=ERROR_CATEGORY_TOOL_MISSING,
                error_detail=str(exc),
                tool_version=spec.version,
            )

        if ctx.cancel_requested:
            return TaskOutcome(
                outcome=OUTCOME_CANCELLED,
                error_category=ERROR_CATEGORY_CANCELLED,
                error_detail="The task was cancelled while it was running.",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                stdout_bytes=len(result.stdout),
                stderr_bytes=len(result.stderr),
                stdout_truncated=result.stdout_truncated,
                stderr_truncated=result.stderr_truncated,
                tool_version=spec.version,
                input_type=input_type,
            )

        if result.timed_out:
            return TaskOutcome(
                outcome=OUTCOME_TIMEOUT,
                error_category=ERROR_CATEGORY_TIMEOUT,
                error_detail=f"The engine exceeded its {int(timeout)}s limit and was killed.",
                duration_ms=result.duration_ms,
                stdout_bytes=len(result.stdout),
                stderr_bytes=len(result.stderr),
                stdout_truncated=result.stdout_truncated,
                stderr_truncated=result.stderr_truncated,
                tool_version=spec.version,
                input_type=input_type,
            )

        if result.error is not None or result.exit_code != 0:
            return TaskOutcome(
                outcome=OUTCOME_TOOL_FAILURE,
                error_category=ERROR_CATEGORY_PERMANENT,
                error_detail=(
                    f"The engine failed with exit code {result.exit_code}."
                    if result.error is None
                    else result.error
                ),
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                stdout_bytes=len(result.stdout),
                stderr_bytes=len(result.stderr),
                stdout_truncated=result.stdout_truncated,
                stderr_truncated=result.stderr_truncated,
                tool_version=spec.version,
                input_type=input_type,
            )

        # --- the raw report -------------------------------------------------
        try:
            raw_output = adapter.collect_raw_output(result, scratch=scratch)
        except Exception as exc:  # noqa: BLE001 - a failure to read the report
            raw_output = None
            collect_error: str | None = f"the raw report could not be read: {exc}"
        else:
            collect_error = None

        if raw_output is None:
            return TaskOutcome(
                outcome=OUTCOME_INVALID_OUTPUT,
                error_category=ERROR_CATEGORY_INVALID_OUTPUT,
                error_detail=collect_error
                or "The engine finished but produced no report that could be read.",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                stdout_bytes=len(result.stdout),
                stderr_bytes=len(result.stderr),
                tool_version=spec.version,
                input_type=input_type,
            )

        try:
            adapter.check_output_limit(raw_output)
        except InvalidOutputError as exc:
            return TaskOutcome(
                outcome=OUTCOME_INVALID_OUTPUT,
                error_category=ERROR_CATEGORY_INVALID_OUTPUT,
                error_detail=str(exc),
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                tool_version=spec.version,
                input_type=input_type,
            )

        raw_digest = hashlib.sha256(raw_output.data).hexdigest()

        # The raw report is stored *before* it is normalized: the report is
        # the evidence, and the findings are a view of it.
        raw_output_object_id = None
        try:
            stored = await api.upload_raw_output(
                artifact_id,
                engine_name,
                engine_version,
                raw_output.data,
                engine_run_id=str(claim.get("engine_run_id") or "") or None,
                attempt_number=int(claim.get("attempt_number") or 1),
                raw_output_format=raw_output.format,
                raw_output_sha256=raw_digest,
                adapter_version=adapter.adapter_version,
                tool_version=tool_version_of(adapter, result, scratch=scratch),
                normalizer_version=NORMALIZER_VERSION,
                ruleset_version=ruleset_version,
            )
            raw_output_object_id = stored["object_id"]
            stored_digest = stored.get("sha256")
            if stored_digest and stored_digest != raw_digest:
                return TaskOutcome(
                    outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
                    error_category=ERROR_CATEGORY_INFRASTRUCTURE,
                    error_detail=(
                        "the stored raw report does not have the digest the worker "
                        "computed; the evidence chain would be broken"
                    ),
                    duration_ms=result.duration_ms,
                    exit_code=result.exit_code,
                    tool_version=spec.version,
                    input_type=input_type,
                )
        except Exception as exc:  # noqa: BLE001 - the evidence is the failure
            return TaskOutcome(
                outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
                error_category=ERROR_CATEGORY_INFRASTRUCTURE,
                error_detail=f"the raw output could not be stored: {exc}",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                tool_version=spec.version,
                input_type=input_type,
            )

        # --- the normalization ----------------------------------------------
        context = NormalizationContext(
            engine=engine_name,
            engine_version=engine_version,
            subject_sha256=str(claim.get("artifact_sha256") or raw_digest),
            observed_at=datetime.now(UTC),
            artifact_id=str(artifact_id),
            artifact_size_bytes=int(claim.get("artifact_size_bytes") or len(payload)),
            adapter_version=adapter.adapter_version,
            tool_version=tool_version_of(adapter, result, scratch=scratch),
            tool_digest=adapter.tool_digest(),
            ruleset_version=ruleset_version,
            ruleset_digest=ruleset_digest_of(adapter),
            raw_output_format=raw_output.format,
            raw_output_sha256=raw_digest,
            raw_output_object_id=raw_output_object_id,
            analysis_run_id=str(claim.get("analysis_run_id") or "") or None,
            engine_run_id=str(claim.get("engine_run_id") or "") or None,
            attempt_number=int(claim.get("attempt_number") or 1),
        )
        try:
            normalized = normalize_by_format(raw_output.format, raw_output.data, context)
        except RawReportError as exc:
            # The report is preserved; it simply cannot be read. This is not
            # "no findings": it is a report that could not be understood.
            return TaskOutcome(
                outcome=OUTCOME_INVALID_OUTPUT,
                error_category=ERROR_CATEGORY_INVALID_OUTPUT,
                error_detail=str(exc),
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                raw_output_object_id=raw_output_object_id,
                raw_output_sha256=raw_digest,
                raw_output_format=raw_output.format,
                raw_output_size_bytes=len(raw_output.data),
                tool_version=context.tool_version,
                tool_digest=context.tool_digest,
                ruleset_version=ruleset_version,
                adapter_version=adapter.adapter_version,
                normalizer_version=NORMALIZER_VERSION,
                input_type=input_type,
            )

        findings = [finding.to_dict() for finding in normalized.findings]
        incomplete = bool(normalized.skipped_reasons) or _analysis_incomplete(normalized.coverage)
        if findings:
            outcome = OUTCOME_SUCCEEDED_WITH_FINDINGS
        else:
            outcome = OUTCOME_SUCCEEDED_NO_FINDINGS
        if incomplete:
            outcome = OUTCOME_PARTIAL

        return TaskOutcome(
            outcome=outcome,
            error_category=ERROR_CATEGORY_NONE,
            findings_summary=[_summary_of(finding) for finding in findings],
            findings=findings,
            raw_output_object_id=raw_output_object_id,
            raw_output_sha256=raw_digest,
            raw_output_format=raw_output.format,
            raw_output_size_bytes=len(raw_output.data),
            duration_ms=result.duration_ms,
            exit_code=result.exit_code,
            stdout_bytes=len(result.stdout),
            stderr_bytes=len(result.stderr),
            stdout_truncated=result.stdout_truncated,
            stderr_truncated=result.stderr_truncated,
            tool_version=context.tool_version,
            tool_digest=context.tool_digest,
            ruleset_version=ruleset_version,
            ruleset_digest=context.ruleset_digest,
            adapter_version=adapter.adapter_version,
            normalizer_version=NORMALIZER_VERSION,
            coverage=normalized.coverage,
            errors=list(normalized.diagnostics),
            skipped_reasons=list(normalized.skipped_reasons),
            engine_metadata=dict(normalized.engine_metadata),
            execution_config={
                "argv_template": list(request.argv[:1]) + ["<artifact>", "..."],
                "timeout_seconds": timeout,
                "resource_limits": limits.as_dict(),
                "max_output_bytes": worker_settings.MAX_CAPTURE_BYTES,
            },
            input_type=input_type,
        )
    finally:
        # The scratch directory is removed on success, on failure and on
        # timeout. The evidence (the raw output) has already been stored in
        # the artifact store.
        shutil.rmtree(scratch, ignore_errors=True)


def _analysis_incomplete(coverage: dict[str, float]) -> bool:
    """Whether the engine says that it did not analyse everything.

    A surface that was not analysed at all is a gap in the coverage, and a
    gap must never be presented as a clean result.
    """
    return any(value < 1.0 for value in coverage.values())


def tool_version_of(
    adapter: EngineAdapter,
    result: ExecutionResult,
    *,
    scratch: Path,
) -> str | None:
    """The version the engine reported, when it reported one."""
    version = adapter.tool_version(result, scratch=scratch)
    return str(version) if version else None


def ruleset_digest_of(adapter: EngineAdapter) -> str | None:
    """The digest of the rule set the engine used, when it can be computed."""
    reader = getattr(adapter, "rules_digest", None)
    if callable(reader):
        digest = reader()
        if digest:
            return str(digest)
    return None


async def run_claimed_task(
    api: WorkerApi,
    ctx: WorkerContext,
    claim: dict[str, Any],
    heartbeat_interval: float | None = None,
) -> None:
    """Execute a claimed task and report the outcome.

    ``heartbeat_interval`` overrides the configured lease-renewal interval.
    It exists so that the failure-injection tests can drive the lease keeper
    without waiting for the production interval.
    """
    engine_run_id = claim["engine_run_id"]
    ctx.current_job_id = engine_run_id
    ctx.dispatch_token = claim["dispatch_token"]
    ctx.cancel_requested = False
    ctx.lease_lost = False

    keeper = LeaseKeeper(api, ctx, heartbeat_interval)
    keeper.start()
    try:
        outcome = await execute_task(api, ctx, claim)
    except Exception as exc:  # noqa: BLE001 - never lose the task silently
        logger.error("task_execution_failed", engine_run_id=engine_run_id, error=str(exc))
        outcome = TaskOutcome(
            outcome=OUTCOME_INFRASTRUCTURE_FAILURE,
            error_category=ERROR_CATEGORY_TRANSIENT,
            error_detail=f"the worker failed to execute the task: {exc}",
        )
    finally:
        await keeper.stop()

    if ctx.lease_lost:
        # The API has taken the task over. Reporting now would be refused
        # anyway; staying quiet is the correct behaviour.
        logger.warning(
            "result_not_reported_lease_lost",
            engine_run_id=engine_run_id,
        )
        ctx.current_job_id = None
        ctx.dispatch_token = None
        return

    payload = {
        "outcome": outcome.outcome,
        "error_category": outcome.error_category,
        "error_detail": outcome.error_detail,
        "findings_summary": outcome.findings_summary,
        "findings": outcome.findings,
        "raw_output_object_id": outcome.raw_output_object_id,
        "raw_output_sha256": outcome.raw_output_sha256,
        "raw_output_format": outcome.raw_output_format,
        "raw_output_size_bytes": outcome.raw_output_size_bytes,
        "duration_ms": outcome.duration_ms,
        "exit_code": outcome.exit_code,
        "stdout_bytes": outcome.stdout_bytes,
        "stderr_bytes": outcome.stderr_bytes,
        "stdout_truncated": outcome.stdout_truncated,
        "stderr_truncated": outcome.stderr_truncated,
        "tool_version": outcome.tool_version,
        "tool_digest": outcome.tool_digest,
        "ruleset_version": outcome.ruleset_version,
        "ruleset_digest": outcome.ruleset_digest,
        "adapter_version": outcome.adapter_version,
        "normalizer_version": outcome.normalizer_version,
        "coverage": outcome.coverage,
        "errors": outcome.errors,
        "skipped_reasons": outcome.skipped_reasons,
        "engine_metadata": outcome.engine_metadata,
        "execution_config": outcome.execution_config,
        "input_type": outcome.input_type,
    }
    try:
        await api.complete(engine_run_id, claim["dispatch_token"], payload)
        if outcome.outcome in (OUTCOME_SUCCEEDED_WITH_FINDINGS, OUTCOME_SUCCEEDED_NO_FINDINGS):
            ctx.jobs_completed += 1
        else:
            ctx.jobs_failed += 1
        logger.info(
            "task_reported",
            engine_run_id=engine_run_id,
            outcome=outcome.outcome,
            duration_ms=outcome.duration_ms,
        )
    except httpx.HTTPStatusError as exc:
        logger.warning(
            "result_report_rejected",
            engine_run_id=engine_run_id,
            status_code=exc.response.status_code,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("result_report_failed", engine_run_id=engine_run_id, error=str(exc))

    ctx.current_job_id = None
    ctx.dispatch_token = None


def touch_heartbeat_file() -> None:
    """Record that this worker process is alive.

    The container healthcheck reads the age of this file. It is a *local*
    liveness probe: it says that the worker process is running, not that the
    API can see it. The distributed liveness that the API reports is the
    database heartbeat.
    """
    path = Path(worker_settings.WORKER_HEARTBEAT_FILE)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(time.time()))
    except OSError as exc:  # pragma: no cover - the tmpfs may be full
        logger.warning("heartbeat_file_write_failed", error=str(exc))


# --- the worker loop --------------------------------------------------------


async def pop_job_id(redis_client: Any) -> str | None:
    """Take an engine-run id from the dispatch queue."""
    for band in PRIORITY_BANDS:
        try:
            job_id = await redis_client.rpop(f"queue:jobs:{band}")
        except Exception as exc:  # noqa: BLE001 - the queue may be down
            logger.warning("queue_pop_failed", error=str(exc))
            await asyncio.sleep(1.0)
            return None
        if job_id:
            claimed: str | None = job_id
            return claimed
    return None


async def worker_loop(ctx: WorkerContext, api: WorkerApi) -> None:
    """Claim and execute tasks until the worker is asked to stop."""
    logger.info(
        "worker_started", worker_id=ctx.worker_id, concurrency=worker_settings.WORKER_CONCURRENCY
    )

    last_beat = 0.0
    beat_interval = max(1, worker_settings.JOB_HEARTBEAT_INTERVAL)

    while ctx.running:
        job_id = await pop_job_id(ctx.redis)
        if job_id is None:
            touch_heartbeat_file()
            # An idle worker is still a live worker: it keeps reporting its
            # liveness, so the API can tell "no work" from "no worker".
            now = time.monotonic()
            if now - last_beat >= beat_interval:
                last_beat = now
                try:
                    await api.heartbeat_worker(
                        ctx.current_job_id, ctx.jobs_completed, ctx.jobs_failed
                    )
                except Exception as exc:  # noqa: BLE001 - the API may be down
                    logger.warning("worker_heartbeat_failed", error=str(exc))
            await asyncio.sleep(worker_settings.QUEUE_POLL_INTERVAL)
            continue

        try:
            claim = await api.claim(job_id)
        except Exception as exc:  # noqa: BLE001 - the API may be down
            logger.warning("claim_failed", engine_run_id=job_id, error=str(exc))
            await asyncio.sleep(worker_settings.QUEUE_POLL_INTERVAL)
            continue

        if claim is None:
            logger.info("claim_rejected", engine_run_id=job_id)
            continue

        await run_claimed_task(api, ctx, claim)

    logger.info("worker_loop_stopped", worker_id=ctx.worker_id)


def create_worker() -> WorkerContext:
    """Build the worker context from the environment."""
    redis_client = redis.from_url(str(worker_settings.redis_url), decode_responses=True)
    http_client = httpx.AsyncClient(
        base_url=worker_settings.API_INTERNAL_URL.rstrip("/") + "/api/v1/internal/worker",
        timeout=httpx.Timeout(30.0, connect=5.0),
    )
    worker_id = worker_settings.WORKER_ID
    if not worker_id:
        worker_id = f"worker-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    return WorkerContext(worker_id=worker_id, redis=redis_client, http=http_client)


async def main() -> None:
    ctx = create_worker()

    if not worker_settings.WORKER_API_TOKEN:
        logger.error(
            "worker_token_missing",
            detail="WORKER_API_TOKEN is not set; the internal worker interface is closed.",
        )
        raise SystemExit(2)

    # The capability declarations are checked when the worker starts, so a
    # declaration that contradicts itself is a startup failure rather than an
    # analysis failure in the middle of a case.
    problems = registry.validate_capabilities()
    if problems:
        for problem in problems:
            logger.error("capability_declaration_invalid", detail=problem)
        raise SystemExit(2)

    api = WorkerApi(ctx.http, ctx.worker_id)

    def shutdown(signum: int, frame: FrameType | None) -> None:
        logger.info("shutdown_signal_received", signal=signum)
        ctx.draining = True
        ctx.running = False
        api.set_draining(True)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    touch_heartbeat_file()
    try:
        await api.heartbeat_worker(None, 0, 0)
    except Exception as exc:  # noqa: BLE001 - the worker may start before the API
        logger.warning("initial_heartbeat_failed", error=str(exc))

    try:
        await worker_loop(ctx, api)
    finally:
        with contextlib.suppress(Exception):
            await ctx.http.aclose()
        with contextlib.suppress(Exception):
            await ctx.redis.aclose()
        logger.info("worker_stopped", worker_id=ctx.worker_id)


__all__ = [
    "LeaseKeeper",
    "LeaseLostError",
    "TaskOutcome",
    "WorkerApi",
    "WorkerContext",
    "create_worker",
    "execute_task",
    "main",
    "pop_job_id",
    "run_claimed_task",
    "touch_heartbeat_file",
    "worker_loop",
]


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:  # pragma: no cover - interactive
        sys.exit(0)
