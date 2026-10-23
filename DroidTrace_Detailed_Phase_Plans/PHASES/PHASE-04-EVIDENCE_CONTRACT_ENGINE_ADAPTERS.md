# Phase 4: Normalized Evidence Contract and Static Engine Adapters

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P04`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 4–8, 16 (Phase 4), 23–25.
- **Prerequisites:** Phases 2 and 3 accepted. Evidence IDs and raw-report persistence must exist.

## 1. Target outcome

A versioned, loss-aware common finding contract plus reliable adapters for Androguard, Quark Engine, and APKiD.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 4 — Normalized evidence contract and adapters

**Goals**
- Finalize the Pydantic `Finding`, `Evidence`, `SourceLocation`, `EngineRun` and `FindingGroup` contracts before adding many detectors.
- Implement adapters for Androguard, Quark Engine and APKiD using tested CLI/API invocation methods.
- Store raw reports untouched and keep native scores/severity separate from normalized fields.
- Handle missing fields, unknown engine versions, malformed JSON, empty reports and partial engine failures.
- Build stable finding identity and duplicate grouping without deleting original observations.

**Deliverables**
- `adapters/androguard_adapter.py`, `quark_adapter.py`, `apkid_adapter.py`
- `finding_normalizer.py`, `finding_deduplicator.py` and fixture corpus.

**Exit gate**: Each adapter's output validates against the shared schema; every finding can be traced to a source report and artifact hash; duplicate and partial-failure tests pass.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Finalize typed contracts such as `Finding`, `Evidence`, `SourceLocation`, `EngineRun`, `FindingGroup`, `ArtifactReference`, and raw report metadata. Add schema versions and explicit optional/unknown values instead of fabricated defaults.
2. Preserve the native engine result and raw report unchanged. The normalized representation is an additional view, never a destructive replacement of source output.
3. Declare normalized severity, confidence, detector/rule ID, engine name/version, artifact SHA-256, source location, evidence excerpts/structured observations, timestamps, rule references, caveats, and provenance links. Keep engine-native scores separately.
4. Build one adapter at a time using the exact pinned CLI/API interface established through a small compatibility probe and golden fixture. Isolate engine environments or containers where dependencies conflict.
5. Handle missing fields, tool-version changes, malformed JSON, empty results, stderr-only errors, engine timeout, partial output, and unsupported file type explicitly.
6. Implement deterministic normalization and stable identity rules. Group duplicate observations for UI/score convenience while retaining each original observation and its source engine/rule.
7. Add rule/adapter version metadata and a raw-output digest. Every normalized finding should link to the artifact and engine run that produced it.
8. Use fixture files captured from pinned versions; do not create a fake fixture that pretends to be upstream output. Where no real sample exists, label the fixture synthetic.
9. Provide adapter contract tests and a “golden report” regression harness. Record when tool upgrades require expected-output review.
10. Keep the UI independent from engine-specific JSON details by consuming only the normalized API contract.

## 4. Expected deliverables

- [ ] Versioned evidence/finding schemas and data dictionary
- [ ] Androguard, Quark Engine, and APKiD adapters
- [ ] Finding normalizer and duplicate grouping service
- [ ] Raw-output retention and adapter golden fixtures
- [ ] Adapter compatibility matrix and error taxonomy

## 5. Verification and acceptance checklist

- [ ] Each adapter output validates against schema and points to artifact digest and raw report.
- [ ] Duplicate grouping does not delete the underlying observations.
- [ ] Unknown/missing native fields stay unknown rather than being guessed.
- [ ] Engine failure, empty valid report, unsupported format, and parse error are distinguishable.
- [ ] A dependency/CLI update fails loudly if fixture semantics changed.

## 6. Risks and non-negotiable guardrails

- Engine scores/severities are not automatically comparable; preserve their source context.
- Do not infer the presence of a vulnerability only because an engine label exists.
- Do not over-couple DroidTrace models to a moving upstream Python API; prefer narrow, pinned adapters.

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
