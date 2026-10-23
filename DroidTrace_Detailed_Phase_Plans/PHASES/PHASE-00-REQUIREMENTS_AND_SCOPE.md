# Phase 0: Authoritative Requirements and Product Scope

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P00`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 1–4, 16 (Phase 0), 17, and official references in Section 19.
- **Prerequisites:** None. This is the entry gate for all implementation work.

## 1. Target outcome

A verified, testable statement of what DroidTrace must do, what it will not do, who it serves, and how every requirement will be demonstrated.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 0 — Authoritative requirement discovery and product scope

**Goals**
- Retrieve the full official PS-02 text, not only a summary card.
- Build a traceability table mapping each explicit requirement to a subsystem, evidence shown in the UI, acceptance test and known limitation.
- Recheck all statements attributed to the official event, including team rules, submission requirements and evaluation criteria, if participation remains relevant.
- Establish product users, local-versus-hosted deployment mode, sensitivity of APKs, intended use and non-goals.
- Create a decision log that distinguishes authoritative facts, researched claims, hypotheses and chosen implementation decisions.

**Deliverables**
- `docs/requirements/PS02_TRACEABILITY.md`
- `docs/architecture/PRODUCT_SCOPE.md`
- `docs/decisions/` architecture decision records (ADRs)
- Initial data-classification and privacy policy.

**Exit gate**: Every official requirement has an owner, planned implementation, acceptance evidence or an explicit open question.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Inspect the current repository and attached project artefacts before writing documents; record branch, Git status, existing apps, tests, schemas, README, OpenCode instructions, and any unfinished work. Do not assume a blank repository.
2. Retrieve and preserve the full authoritative PS-02 challenge text from the official challenge source if accessible. Separate exact requirements from the dossier’s interpretations and from proposed differentiators. If the official source is unavailable, mark the field unresolved and do not invent wording.
3. Build `docs/requirements/PS02_TRACEABILITY.md` with one row per requirement: exact source phrase, source URL/snapshot date, interpretation, planned capability, UI evidence, API/backend location, automated acceptance test, demo step, status, and unresolved question.
4. Write `docs/architecture/PRODUCT_SCOPE.md`: intended analyst personas, local versus hosted deployments, supported evidence types, expected workflow, security and privacy boundaries, explicit non-goals, and assumptions that require confirmation.
5. Create a decision log / ADRs for monorepo choice, storage, job queue, engine isolation, authentication model, external network policy, and whether the first deployment is local-only or hosted. Each ADR includes context, options, decision, tradeoffs, security impact, and revisit trigger.
6. Define evidence classes: raw artifact, tool-native output, normalized finding, derived artifact, observed runtime event, inference, score, AI-generated narrative, and analyst disposition. Document what each class can and cannot prove.
7. Define nonfunctional requirements: integrity, reproducibility, bounded processing, privacy, retention/deletion, auditability, offline operation, accessibility, diagnosability, and honest partial-failure behavior.
8. Create a glossary and list of unresolved research questions. Mark claims about engine versions, licences, standards mappings, competition rules, and detection accuracy as verified, pending verification, or proposed.
9. Create a small phase/requirement review with a stakeholder-readable demo story, but do not build demo-only shortcuts or fabricated production metrics.

## 4. Expected deliverables

- [ ] `docs/requirements/PS02_TRACEABILITY.md`
- [ ] `docs/architecture/PRODUCT_SCOPE.md`
- [ ] `docs/decisions/ADR-*.md`
- [ ] `docs/DATA_CLASSIFICATION_AND_PRIVACY.md`
- [ ] `docs/GLOSSARY.md` and a list of unresolved questions
- [ ] Updated `docs/FEATURE_STATUS.md` with no feature falsely marked complete

## 5. Verification and acceptance checklist

- [ ] Every official requirement is quoted/paraphrased with its source and status; missing source material is explicitly unresolved.
- [ ] No feature is described as “required by PS-02” unless the traceability record supports that claim.
- [ ] Each requirement maps to implementation location, acceptance evidence, and demo evidence—or an explicit owner/open question.
- [ ] Product scope states that engine failure, incomplete coverage, unknown versions, and absent evidence are not clean results.
- [ ] No calendar-based phase deadline or feature cut list is introduced.

## 6. Risks and non-negotiable guardrails

- Do not infer undocumented challenge judging criteria or submission rules.
- Do not promise malware detection accuracy without a labelled representative corpus.
- Do not lock architecture to assumptions that can be resolved by inspecting the existing repository.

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
