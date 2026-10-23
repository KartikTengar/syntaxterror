# Phase 10: Explainable Triage Score, Opacity and Coverage

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P10`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Feature 3, Sections 7, 9, 16 (Phase 10), 22–25.
- **Prerequisites:** Phases 4–5 accepted; stable finding groups, evidence references and module coverage records exist.

## 1. Target outcome

A deterministic, versioned triage priority with explainable contributions, separated from opacity and analysis completeness.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 10 — Scoring, opacity and coverage semantics

**Goals**
- Separate triage priority, analysis opacity and analysis coverage/completeness.
- Version severity weights, group caps, confidence fallback, corroboration rules and any suppression/allowlist policies.
- Prevent duplicate findings or duplicate underlying evidence from inflating scores.
- Keep native engine scores visible as source-provided information without blending them blindly into the DroidTrace score.
- Evaluate thresholds on a labelled validation corpus and document how the score should and should not be interpreted.

**Deliverables**
- `scoring_service.py`, `opacity_service.py`, configuration schema and score explanation model.

**Exit gate**: Scores are deterministic for a fixed input/config; every contribution is traceable; a duplicate does not inflate the score; all categories have documented semantics; no unvalidated claim of probabilistic calibration is made.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define the three distinct outputs: triage priority, analysis opacity and analysis coverage/completeness. Specify their ranges, directionality, valid input, missing-data handling, and user interpretation.
2. Create a versioned scoring configuration with rule/severity weights, confidence handling, evidence corroboration, group caps, allowlist/suppression policy, and any context adjustment. Include configuration digest in each analysis run.
3. Calculate score contributions from grouped evidence, not raw duplicate observations. Preserve per-finding contribution and any cap/suppression explanation.
4. Keep upstream engine-native scores distinct; do not directly average/combine unlike scales unless the normalization has been explicitly justified and evaluated.
5. Model opacity separately from maliciousness: detectable indicators of packing, heavy obfuscation, unavailable bytecode, unreadable archives, missing splits, or instrumentation limits may affect opacity, but should not automatically raise the maliciousness claim.
6. Model coverage as an observed matrix of intended modules versus attempted/succeeded/partial/failed/not-applicable, artifact regions covered, versions/configuration and reasons for gaps.
7. Provide score explanation API and UI payload: total/priority band, contributing grouped findings, rule IDs, weight/config version, caps, confidence notes, and limitations.
8. Create deterministic property tests: same inputs/config produce same score; duplicate observation has no effect; removal/addition explains deltas; unknown evidence does not get an arbitrary positive or negative default.
9. Evaluate provisional thresholds on a labelled validation corpus when available; document that the score is not a malware probability unless a separate calibration study genuinely supports that claim.
10. Ensure AI models and reports cannot mutate or recompute the canonical score outside this deterministic service.

## 4. Expected deliverables

- [x] Scoring service and versioned configuration schema
- [x] Opacity service and coverage matrix
- [x] Score-contribution API/data model
- [x] Deterministic/property/regression tests
- [x] Analyst explanation and limitation documentation

## 5. Verification and acceptance checklist

- [x] Fixed inputs/config produce deterministic score and explanation.
- [x] Duplicate underlying evidence does not inflate score.
- [x] Opacity, score and coverage are separate, independently interpretable values.
- [x] Every contribution traces to evidence/rule/version/config.
- [x] No label says “probability of malware” or implies calibrated prediction without supporting data.
- [x] Failed/skipped engines are represented as coverage gaps, not a score of zero or a clean state.

## 6. Risks and non-negotiable guardrails

- An arbitrary weighted sum can look more scientifically calibrated than it is.
- Suppression/allowlist must be audited and reversible; it must not erase source findings.
- Incomplete analysis can change score interpretation; surface that prominently.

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
