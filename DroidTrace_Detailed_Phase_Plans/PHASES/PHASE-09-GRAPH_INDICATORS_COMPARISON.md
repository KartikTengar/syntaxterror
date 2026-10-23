# Phase 9: Indicator Normalization, Investigation Graph and APK Comparison

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P09`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 2, 38–39; Sections 7–9, 16 (Phase 9), 22–25.
- **Prerequisites:** Phases 2–5 accepted; dynamic edges become available after Phase 8.

## 1. Target outcome

A provenance-aware graph and side-by-side comparison that distinguish exact observations from inferences and avoid false campaign attribution.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 9 — Indicator normalization, graph and comparison

**Goals**
- Normalize domains, URLs, IPs, hashes, certificates, package IDs and rule-family identifiers conservatively.
- Implement exact match relationships first. Store `observed` versus `inferred`, matching method, evidence references, source run and confidence semantics.
- Suppress misleading conclusions from common CDN, analytics, Android/Google infrastructure, debug certificates and shared SDKs.
- Build a side-by-side APK diff with permissions, components, signer, manifest settings, libraries/CVEs, IoCs, findings, opacity/coverage and score deltas.
- Investigate fuzzy DEX/opcode similarity only after exact matching has test coverage and a labelled evaluation corpus.

**Deliverables**
- `graph_service.py`, `indicator_normalizer.py`, comparison API and graph fixtures.

**Exit gate**: Every edge opens its supporting evidence; identical indicators create exact edges; common infrastructure never silently labels a malware family; comparison deltas are reproducible.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Normalize domains using conservative IDNA/lowercase/trailing-dot and public-suffix-aware rules where the chosen library supports them; preserve raw value and normalization method. Normalize IP literals, URLs, hashes, package IDs and certificate fingerprints without destroying source data.
2. Design graph node/edge contracts with edge type, relationship semantics, evidence references, matching method, exact/inferred flag, run/artifact/source IDs, timestamps, and optional confidence definition.
3. Implement exact edges first for shared hashes, exact IoCs, signer fingerprints, explicit package IDs and rule/evidence types where semantically valid. Only add fuzzy DEX/opcode/call-graph similarity in Phase 17 with a labelled corpus.
4. Suppress overconfident conclusions from common CDN, analytics/advertising SDKs, Google/Android infrastructure, debug certificates, popular libraries, and generic domains. Make “shared indicator” distinct from “same malware family”.
5. Create stable graph queries, pagination/limits, depth bounds, cycle handling and performance tests. Large cases should not allocate unbounded node/edge sets.
6. Implement comparison records for APK/AAB/split sets with manifest attributes, permissions, components, signers, library/SBOM evidence, findings, IoCs, coverage, opacity, scores and delta explanations.
7. Ensure edges and comparison differences deep-link to the supporting finding/evidence and artifact/run. If provenance is missing, do not invent a relation.
8. Provide a graph legend describing observed versus inferred edges, match method, and what conclusions are not supported.
9. Test same benign SDK/domain shared across two apps, exact known match, changed signer, added permission/component, partial analysis on one APK, and intentionally misleading common infrastructure.
10. Keep family attribution as a separate high-bar analytical conclusion and do not derive it from graph connectivity alone.

## 4. Expected deliverables

- [ ] Indicator normalizers with raw/normalized values
- [ ] Graph node/edge schema and query service
- [ ] Exact matching/correlation engine
- [ ] APK comparison API and deterministic delta model
- [ ] Graph/compare fixture suite and UI legend contract

## 5. Verification and acceptance checklist

- [ ] Every edge resolves to underlying evidence IDs and artifact hashes.
- [ ] Exact matching is deterministic, and normalization retains the original value.
- [ ] Common infrastructure does not imply malware-family attribution.
- [ ] Partial or failed runs are visible in comparison.
- [ ] Graph size and query cost are bounded.
- [ ] Comparison results reproduce from persisted analysis inputs/configuration.

## 6. Risks and non-negotiable guardrails

- A shared domain/certificate/library can be benign.
- Similarity methods need their own evaluation before they are promoted to evidence.
- Do not equate connected graph components with a malware campaign.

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
