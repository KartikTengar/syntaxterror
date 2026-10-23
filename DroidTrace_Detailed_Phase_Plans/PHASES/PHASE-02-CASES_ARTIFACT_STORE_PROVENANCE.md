# Phase 2: Case Model, Artifact Store and Provenance Foundation

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P02`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 7, 10, 12, 14, 16 (Phase 2), 24, and 25.
- **Prerequisites:** Phase 1 accepted. Use the architecture and threat model; DB migrations and persistence must be in place.

## 1. Target outcome

A durable case/artifact foundation that accepts files safely, verifies their identity, preserves originals, and records reproducible provenance.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 2 — Case model, artifact store and provenance foundation

**Goals**
- Implement cases, artifacts, analysis runs, engine runs, raw reports, events and report records.
- Use PostgreSQL for structured data; implement a pluggable `ArtifactStore` for local filesystem and future object-store backends.
- Stream uploads to staging, enforce request and byte limits, calculate SHA-256, validate archive structure, move bytes to an internal object key, then verify the stored object.
- Preserve originals separately from scratch/decompiled/repaired copies.
- Record engine versions, rule/config digests, start/end timestamps, statuses, raw output hashes and errors.
- Implement authorized deletion, retention metadata, backup and restore design.

**Deliverables**
- `artifact_service.py`, `provenance_service.py`, storage adapter, schemas and migrations.
- A detached artifact manifest and integrity-verification endpoint.

**Exit gate**: Upload survives a container restart; modifying a stored byte is detected; a restored database-plus-file backup reconstructs the test case and verifies every digest.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Design the data model before routes: Case, Artifact, AnalysisRun, EngineRun, Evidence/Finding placeholders as needed for referential integrity, AuditEvent, ReportRecord, and artifact-manifest records. Define enums and lifecycle transitions explicitly.
2. Create reversible database migrations and indexes for case ownership, artifact digest, run state, timestamps, and common investigation filters. Avoid storing large raw binary blobs in ordinary relational rows.
3. Implement an `ArtifactStore` abstraction with a local filesystem adapter and clear methods for stage, commit, open-read-only, delete/retention, metadata, and integrity verification. Keep a future object-store adapter possible without coupling business logic to paths.
4. Use streamed uploads with request-size and file-size limits, timeouts, extension/content checks, ZIP/APK structural validation, safe generated object keys, and staging storage that is not web-accessible. Never trust user filenames as storage paths.
5. Calculate SHA-256 while ingesting, verify the stored object after commit, and record bytes, MIME/type guess, filename metadata, digest, acquisition time, uploader/owner, source, and validation warnings. File-format detection is not proof that the sample is safe.
6. Keep original artifacts immutable. Decompile, repair, carve, unpack, transform, or normalize only into derived-artifact records with parent digest, transformation version/config, offsets if available, and their own digest.
7. Persist provenance for engine/tool versions, ruleset digest, configuration digest, job/run timestamps, status, raw-output digest, error category, and artifact identity. Use UTC timestamps and stable IDs.
8. Provide an authorized integrity check API and detached manifest with digest and manifest schema version. Integrity failures must be explicit and should quarantine/deny downstream use depending on severity.
9. Design authorized deletion, retention metadata, legal/hold exceptions if relevant, backup and restore. Ensure deletion accounts for artifact files, derived files, raw reports, database references, and audit semantics.
10. Add restart and restore tests using a tiny synthetic fixture; verify a container restart does not lose committed artifacts.

## 4. Expected deliverables

- [ ] Case/artifact/run/audit schema and migrations
- [ ] ArtifactStore interface and filesystem adapter
- [ ] Upload and validation service
- [ ] SHA-256 and detached manifest support
- [ ] Provenance service and integrity endpoint
- [ ] Retention/deletion and backup/restore design

## 5. Verification and acceptance checklist

- [ ] Stored SHA-256 matches independently recomputed digest.
- [ ] Byte tampering is detected and causes explicit integrity failure.
- [ ] Committed evidence persists after restart; staging residue is cleaned safely.
- [ ] Traversal paths, duplicate names, oversized files, malformed ZIPs, and upload interruptions are handled without writing outside storage.
- [ ] Original artifacts remain immutable; derived objects have parent/transform metadata.
- [ ] A backup-and-restore integration test reconstructs a case and verifies all manifest hashes.

## 6. Risks and non-negotiable guardrails

- Do not expose storage keys/absolute local paths through public APIs.
- Do not delete raw evidence just because parsing failed.
- Do not use guessed filenames as identity; use stable object IDs and digests.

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
