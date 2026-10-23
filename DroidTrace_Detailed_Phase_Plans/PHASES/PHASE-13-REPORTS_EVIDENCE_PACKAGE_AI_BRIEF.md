# Phase 13: Reports, Evidence Package and AI-Assisted Investigation Brief

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P13`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Feature 5 and 11, Features 41–42; Sections 7–10, 13, 16 (Phase 13), 22–25, Appendix A.
- **Prerequisites:** Phases 2–5 and 10–12 accepted; graph/comparison data is consumed only if available. AI is optional and must never be a core scan dependency.

## 1. Target outcome

Reproducible JSON/PDF and portable case exports, plus a strictly evidence-grounded AI narrative that cannot modify the canonical findings or score.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 13 — Reports, exports and AI-assisted brief

**Goals**
- Produce machine-readable JSON and PDF reports with evidence references, hashes, engine/rule versions, coverage limitations, graph relationships, scoring explanation and report digest.
- Add a portable case package with a manifest and checksum verification.
- Add optional AI report drafting only after normalized evidence and report schemas are stable.
- Build a bounded evidence-retrieval/context service that supplies persisted findings and, where available, backward slices of the call/reference graph around the relevant suspicious API or sink; do not send an entire decompiled APK by default.
- Validate model output against a schema, verify all cited finding IDs belong to the case, distinguish observed facts from inference, and drop claims that lack a valid evidence reference or fail the configured support check.
- Add optional second-pass claim verification, an explicit “insufficient evidence” result, and sampled human review to measure claim support by model/provider/prompt version. Treat any LLM verifier as fallible.
- Consider a tiered model policy: cheaper/default model for requested summaries and analyst-triggered escalation for deeper narratives. Never run AI by default for every upload unless separately configured.
- Test prompt injection via APK strings/resources and validate HTML/PDF sanitization.
- Consider STIX/YARA export only after the exported semantics have their own test suite.

**Deliverables**
- `report_service.py`, PDF templates, export manifests, `brief_service.py`, structured-output validation and export tests.

**Exit gate**: Reports can be regenerated from saved data; their checksums verify; every key factual claim links to existing evidence; AI generation cannot alter findings or scores.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define a report schema and stable JSON export before generating PDFs. Include case/artifact digests, acquisition/analysis timestamps, tools/ruleset versions, engine statuses, evidence/finding IDs, source locations, graph edges, score explanation, coverage/opacity limitations, and known gaps.
2. Generate PDFs only from the report schema, not directly from arbitrary ORM objects or unchecked Markdown/HTML. Escape HTML, disable unsafe template expressions, and prevent stored APK strings from injecting scripts or external resources.
3. Create a portable case bundle with a versioned manifest, content hashes, file inventory, schema version and a verifier. Consider BagIt-compatible layout only if implemented/tested consistently. Keep signing keys separate from application data and document unsigned versus signed integrity claims.
4. Implement deterministic regeneration from saved data and include a report digest so a changed report is detectable. Decide what is included/excluded under privacy and retention policy.
5. Build AI only after persisted normalized evidence and report contracts are stable. Retrieve only relevant case records/findings and supporting slices of call/reference graph; do not dump the full APK, all decompiled source, or unrestricted database context into a model by default.
6. Create structured model output with statements/claims, claim type (observed/inferred/recommendation), supporting evidence IDs, uncertainty, and “insufficient evidence” option. Validate schema and ensure each referenced evidence ID exists in this case and is authorized for the requesting user.
7. Use a support checker that drops or flags claims with invalid references or unsupported factual content. Optional second-pass model verification is fallible and must not be treated as ground truth.
8. Protect against prompt injection inside APK strings, manifests, comments, resources, tool output, and imported traces. Treat all retrieved artifact text as untrusted data, delimit it, and do not follow instructions discovered inside it.
9. Add tiered model usage only after safety and quality are measured: default concise brief, analyst-triggered deeper narrative, configurable model provider. External provider use must be explicit/configured and must disclose data transfer; local/offline mode should remain possible without AI.
10. Keep the AI service read-only. Enforce that it cannot create/edit findings, change rule severities, mutate scores, suppress evidence, or create external uploads. Store provider/model/prompt/schema version and evidence context IDs needed to reproduce the request where policy allows.
11. Create a human-reviewed claim support set and measure supported-claim rate by model/provider/prompt version. Do not copy study-specific hallucination statistics from the dossier as universal performance floors.
12. Test malicious strings, invalid evidence references, cross-case IDs, HTML/PDF injection, model errors, schema failure, unsupported claims, missing call graph, no AI configured, and rate-limit provider failure.

## 4. Expected deliverables

- [ ] Versioned JSON report schema and stable serializer
- [ ] PDF template/rendering service with sanitization
- [ ] Portable case manifest/export/verifier
- [ ] Evidence retrieval and optional backward-slice context service
- [ ] Read-only brief service and structured-output verifier
- [ ] Human-reviewed claim support benchmark and model-provider controls

## 5. Verification and acceptance checklist

- [ ] JSON/PDF can be regenerated from saved data and digest verified.
- [ ] Every key factual report claim resolves to stored evidence.
- [ ] AI claims cite evidence IDs in the same authorized case; invalid/unsupported claims are removed or clearly flagged.
- [ ] AI cannot alter canonical findings, score, rule configuration, or artifact storage.
- [ ] Prompt injection from artifacts is treated as untrusted data.
- [ ] No external AI transfer occurs unless enabled and disclosed; a disabled/failing AI service does not block core analysis.
- [ ] Human-reviewed support metric and known limitations are reported.

## 6. Risks and non-negotiable guardrails

- A verifier model can also hallucinate; never make it a sole correctness gate.
- Backward slicing is only meaningful if the call/reference graph exists and its coverage is recorded.
- PDF/HTML and model input pipelines are security boundaries.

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
