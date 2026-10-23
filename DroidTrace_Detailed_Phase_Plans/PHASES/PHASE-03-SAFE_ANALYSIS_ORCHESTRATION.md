# Phase 3: Safe Analysis Job Orchestration

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P03`
- **Status:** Complete — the acceptance gate is verified (see `docs/reports/PHASE-03-REPORT.md`). Hosted CI and the MinIO product image remain `UNVERIFIED` for environmental reasons.
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 5.2–5.4, 14, 16 (Phase 3), 23, 24, and 25.
- **Prerequisites:** Phase 2 accepted. Jobs must reference immutable artifacts and provenance records.

## 1. Target outcome

A resilient, isolated execution pipeline that records queued/running/partial/failed/succeeded states honestly and bounds untrusted-file processing.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 3 — Safe analysis job orchestration

**Goals**
- Define durable job state transitions, retry semantics, idempotency keys, timeout policy, cancellation, stale-job recovery and per-engine outcomes.
- Separate API processes from workers. Use a queue only where needed and document how jobs are retried safely.
- Run tools as non-root in restricted workers with no Docker socket, minimal capabilities, resource limits, bounded scratch space and no outbound network by default for static analysis.
- Prevent path traversal, shell injection, ZIP bombs, uncontrolled recursive unpacking and oversized tool outputs.

**Deliverables**
- `analysis_service.py`, worker task registry and explicit state machine.
- Failure-injection tests for worker crashes, engine timeouts, corrupted output and retry duplication.

**Exit gate**: Each job reaches a terminal state; retries cannot silently duplicate findings; failures cannot appear as clean scans; worker scratch is cleaned on success, failure and timeout.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define a versioned job state machine including accepted/queued, running, succeeded, partial, failed, cancelled, timed-out, and recovery-required states as appropriate. Document allowed transitions and terminal states.
2. Implement durable job creation, idempotency keys, per-engine status, cancellation signals, retries with backoff, lease/heartbeat or equivalent ownership, stale-job recovery, and duplicate-submission handling.
3. Separate FastAPI request handling from engine execution. API workers validate and enqueue; constrained analysis workers fetch internal artifact IDs and write outputs through approved service interfaces.
4. Run analysis tools as non-root with minimal capabilities, read-only access to originals, no Docker socket, restricted scratch, CPU/memory/PID/time bounds, output-size caps, and no outbound network by default for static analysis.
5. Construct subprocess argument arrays using fixed executable paths and validated arguments; never use `shell=True` with user-derived values. Avoid arbitrary command selection from the request body.
6. Validate output paths and parser output sizes. Set timeouts on every external process. Kill process groups safely on timeout/cancel and clean scratch directories in `finally`/worker teardown paths.
7. Implement retry rules by failure type. Do not retry deterministic parse failures endlessly; make retries idempotent and store attempt metadata. Never turn an engine crash or timeout into a zero-finding clean scan.
8. Add queue-depth, worker-heartbeat, duration and failure metrics or diagnostic equivalents. Redact artifact names/paths where sensitive.
9. Build fake/stub engine tasks for orchestration tests before integrating real engines. Add failure-injection hooks only in test configuration.
10. Document a local development worker profile and a stricter deployment profile; do not claim containers alone are a full sandbox.

## 4. Expected deliverables

- [x] `analysis_service` / job manager and worker task registry — `backend/src/droidtrace/services/analysis_service.py`, `worker/src/droidtrace/engines/registry.py`
- [x] State machine documentation and API status fields — `backend/src/droidtrace/services/job_state.py`, `backend/src/droidtrace/api/v1/analysis.py`
- [x] Resource-limit configuration — `backend/src/droidtrace/core/config.py`, `worker/src/droidtrace/config.py`, `worker/src/droidtrace/execution/supervisor.py`
- [x] Failure injection suite and worker isolation documentation — `backend/tests/test_analysis_lifecycle.py`, `backend/tests/test_reconciler.py`, `worker/tests/test_supervisor.py`, `worker/tests/test_orchestrator.py`, `docs/reports/PHASE-03-REPORT.md` §6.6
- [x] Stale job and cancellation recovery handling — `recover_stale_tasks()`, `finalise_cancelled_tasks()`, `cancel_job()`

## 5. Verification and acceptance checklist

- [x] Every job ends in an explicit terminal or recoverable state; no job silently hangs forever.
- [x] A crash/retry does not duplicate logical findings or corrupt state.
- [x] Timeout, cancel, malformed output, and worker loss are visible to API/UI consumers.
- [x] Worker runs non-root, lacks Docker socket access, and static analysis has no outbound network path by default.
- [x] Uploaded values cannot alter the shell or choose arbitrary executables.
- [x] Scratch data is removed after success/failure/timeout while retained evidence outputs remain.

## 6. Risks and non-negotiable guardrails

- Treat ZIP bombs and native parsers as hostile-input surfaces.
- Never execute APK code as part of static analysis.
- Do not report an engine error as “0 threats” or “clean”.

Common project-wide invariants also apply:

- Preserve raw evidence; normalization, display, AI narrative and scores never overwrite source data.
- Unknown, partial, skipped, failed and not-applicable states remain distinguishable.
- No uploaded APK is executed in the API process.
- No shell command uses user-derived interpolation; no automatic full-binary transfer to a third party.
- No detector is complete without positive, negative and edge-case tests and documented limitations.
- No UI control is treated as complete unless it performs a real action or is explicitly disabled with a reason.
- Do not claim tests passed unless the command actually ran successfully. Do not claim detection rates without a fit-for-purpose labelled corpus.

## 7. OpenCode prompt for this phase

Copy the prompt below into OpenCode. Keep the master dossier and project-root `AGENTS.md` available in the repository. The prompt instructs OpenCode to stop at this phase’s gate rather than generate all future phases at once.

> {p['prompt']}

## 8. Phase completion report template

When the work is finished, require OpenCode to report:

1. **Outcome:** pass, partial, blocked, or fail—with a brief evidence-based reason.
2. **Files changed:** source, tests, migrations, config and docs.
3. **Contracts changed:** schema/API/data model and backward-compatibility impact.
4. **Verification run:** exact commands and actual result; clearly label not-run tests.
5. **Security/forensics:** integrity, privacy, provenance, authorization and error-state implications.
6. **Known limitations:** unsupported inputs, remaining false-positive risks, unverified assumptions and operational constraints.
7. **Exit-gate table:** each checklist item marked pass/fail/blocked with evidence.
8. **Handoff:** next dependency and any follow-up work required before the next phase.

## 9. Decision rule

Do not mark this phase complete because code was generated or the UI looks finished. Mark it complete only when every required exit criterion has evidence. If a blocker depends on a real product decision, document it and ask one concise question; otherwise choose the safest reversible approach and record the ADR.
