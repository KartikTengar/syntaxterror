# ADR-019: YARA Packs Are Stored by the API and Compiled Only in the Worker

**Status:** Accepted
**Date:** 2026-10-23
**Deciders:** Architecture, security, worker/backend
**Technical Story:** Phase 14 — threat intelligence and data lifecycle

## Context

YARA rules are executable configuration: a malformed or hostile rule can consume the API process, an include can read files outside a scratch directory, and rule text can be privileged or licence-restricted. At the same time, an active rule pack must reach the isolated worker without giving the worker database or object-store credentials, and a scan must not be reported as "clean" when no pack exists.

The phase plan requires offline-capable licensed intelligence and a worker that does not execute uploaded APKs in the API. It does not require bundling third-party rules.

## Decision

- The API stores a versioned YARA pack as **text plus metadata only** (name, version, source, licence, SHA-256, creator, status). It never imports `yara`, compiles the rules or executes them.
- Rule text is bounded by `YARA_MAX_RULES_BYTES`, rejected if empty/NUL/non-text-shaped, and deduplicated by the SHA-256 of the exact UTF-8 bytes. Re-uploading the same text is idempotent and does not create a new pack.
- One pack is active at a time. Creation and activation are administrator-only and audited; activation deactivates the previous pack in the same transaction and is protected against a concurrent activation.
- The worker obtains the active pack through the authenticated internal endpoint `GET /api/v1/internal/worker/intel/yara-pack`, using its existing worker token. The API returns the exact rules text; it does not stream a database row or expose a caller-supplied URL.
- The worker writes the text to its per-task scratch directory, verifies the digest, and compiles it in the supervised YARA process with `includes=False`. The runner reports the pack identity/digest, input digest, loaded rule count, match metadata and bounded strings. The scratch directory is removed after the task.
- The adapter binds one pack per task. The scan's `ruleset_version` is `"<pack_id>:<version>"` (truncated to the contract limit). Reports produced from another pack or another artifact are refused by the normalizer.
- No active pack is an explicit `unsupported_capability` outcome with a sentence saying the artifact was not scanned; it is not an empty finding list and not a clean result. Fetch failure, digest mismatch or malformed rules are infrastructure/output failures, never a negative scan.
- YARA matches are observations with provenance. The normalizer does not assign malware identity, a "clean" verdict or a triage score change. The shared evidence contract carries the YARA normalizer version; API and worker copies remain generated from the same source.

## Alternatives Considered

- **Compile rules in the API.** Rejected: a parser/runtime bug in a network-facing process, and the API has no reason to run detection logic.
- **Bundle a default rule set in the image.** Rejected: licence and provenance are unresolved, and an image update would silently change results. Packs are explicit, versioned and admin-published.
- **Let the worker read the pack directly from PostgreSQL or the object store.** Rejected: the worker deliberately holds no database/object-store credentials. The internal token interface is the narrow channel.
- **Allow `include` directives.** Rejected: includes create an unintended file-read surface. The runner disables them.
- **Treat no active pack as a clean scan.** Rejected: an unperformed scan is not evidence of absence.
- **Run YARA in the API for immediate feedback.** Rejected for the same isolation reason and because API latency/CPU limits are not the worker's execution envelope.

## Consequences

### Positive

- Rule text never becomes code in the API process.
- A pack has an explicit identity, digest and audit trail; every scan can name the rules that produced it.
- The worker remains credential-minimal and read-only, and includes are impossible.
- The absence of a pack is visible in the outcome and does not become a false negative.

### Negative

- Every task copies the active rule text to the worker; there is no compiled-rule cache across tasks.
- A bad pack can still fail on the worker; the API validates shape, not YARA semantics.
- Activation is global, not per case or per engine profile.
- Rule-pack signatures are not verified. The phase records source/licence/digest metadata only.

### Risks

- A very large rule pack can slow compilation within the task timeout; the size limit and task/CPU limits bound it, but a performance benchmark is not yet recorded.
- A licence may restrict use or redistribution; the API surfaces the recorded licence but cannot enforce it.
- YARA `3.11.0` via `yara-python-dex` is pinned; a future version may change match metadata or compilation behaviour.

## Validation

- `worker/tests/test_yara.py` runs the real runner on a synthetic file, checks a no-match result is not a clean verdict, proves includes are disabled, refuses wrong pack/artifact digests, ignores malformed tags and binds one pack per task.
- `backend/tests/test_phase14_intel.py` covers admin-only, idempotent, versioned pack creation, single-active activation, invalid rule text, internal-token delivery and missing-token refusal.
- `worker/tests/test_orchestrator.py` covers no-active-pack (`unsupported_capability`) and an end-to-end active-pack scan.
- `backend/tests/test_api_contract.py` and the generated OpenAPI document include the pack and worker routes.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md`
- ADR-004 (worker isolation), ADR-011 (worker interface), ADR-012 (shared contract), ADR-018 (offline TI/providers)
- `docs/reports/PHASE-14-REPORT.md`
