# Phase 17: Advanced Research Extensions and Maturity Experiments

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P17`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 24–50 in Section 22, Sections 23–28, Appendix A, and the Phase 17 roadmap.
- **Prerequisites:** Only start an extension after its prerequisites and the cross-phase gates relevant to it are accepted. The phase is a portfolio of isolated experiments, not a single all-at-once implementation.

## 1. Target outcome

Additional high-effort capabilities shipped only when each has a testable hypothesis, evidence semantics, a bounded implementation, and a representative benchmark.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 17 — Advanced research extensions

Proceed one hypothesis at a time, and require an evaluation plan before building:
- Fuzzy DEX/opcode similarity with known benign and related-app corpora.
- Deeper native-code/ARM64 analysis.
- More advanced payload carving/string decoding.
- Controlled recursive deobfuscation or unpacking.
- Stronger signed case manifests or external trust anchors.
- Optional live sandbox orchestration.
- ATT&CK Mobile mapping and validated behavior-chain visualization.
- YARA/STIX interoperability, only with accurate semantics and testable outputs.
- Research-grade ML or calibrated scores, only if representative labelled data and evaluation methodology exist.
- Obfuscation-resilient third-party-library identification using class-dependency-graph, per-class dependency or opcode/call-chain similarity; this requires its own library/version corpus and benchmark.
- Backward-slicing/call-graph context extraction for AI claim generation and a human-reviewed hallucination/unsupported-claim regression programme.

**Exit gate**: Each extension has an explicit problem statement, literature/upstream review, benchmark data, false-positive analysis, resource limits and evidence semantics. Novelty alone is not enough.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Create a separate research card/spec for each extension: problem statement, user value, dependency graph, evidence produced, false-positive modes, resource budget, upstream/literature review, licences, dataset requirements, test plan and acceptance threshold.
2. Prioritize extensions by dependency and evidentiary value rather than novelty. Candidate streams include fuzzy DEX/opcode/call-graph similarity; deeper ELF/ARM64 analysis; stronger payload carving/recursive deobfuscation; sandbox orchestration; ATT&CK Mobile mapping; YARA/STIX interoperability; plugin/CLI integration; analysis workflow DAG/caching/replay; collaborative analyst feedback; richer search/pivots; and verifiable case bundles/trust anchors.
3. For obfuscation-resilient library detection, evaluate class-dependency graphs, per-class dependency fingerprints, opcode/call-chain features or other structural features against a labelled library/version corpus. Keep unsupported library versions unknown; report separate accuracy and coverage per obfuscation family.
4. For advanced AI, improve backward-slice selection and evidence retrieval, then benchmark the supported-claim rate on a human-reviewed set by model/provider/prompt/schema version. Do not use the same sample prompts to tune and claim generalization.
5. For sandbox orchestration, first document trust boundaries, reset/rollback, network policy, instrumentation coverage, host hardening and escape response. Keep it disabled by default until safety tests pass. Use an isolated lab profile and synthetic/authorized samples.
6. For ATT&CK Mobile mapping, map only behaviors actually supported by findings/traces and cite mapping rationale. Do not map every permission/API to a technique without context.
7. For YARA/STIX/plugin/CLI features, validate serialization and semantic meaning with known fixtures; never export a guess as a confirmed indicator or preserve fields that misrepresent source confidence.
8. For signed case packages, specify trust root, signing-key lifecycle, manifest canonicalization, algorithm agility, verifier behavior, time/revocation semantics if applicable, and unsigned-mode warnings. A digest-only package proves integrity relative to that digest, not authorship.
9. For caching/DAG orchestration, cache only when input digest, tool version, ruleset/config digest, environment version, and relevant external dataset snapshot match. A cache hit must be traceable and invalidated safely.
10. For analyst feedback/collaboration/tenant controls, enforce tenant boundaries at DB/storage/API and test cross-tenant search, graph, cache, AI retrieval, exports and audit. Treat analyst dispositions as annotations, not source evidence.
11. Advance one bounded extension at a time. Use feature flags and isolated modules; do not destabilize core analysis to accommodate a research prototype.
12. If an extension cannot get representative data or meaningful evaluation, keep it explicitly experimental, not a production detector.

## 4. Expected deliverables

- [ ] One research spec and ADR per advanced capability
- [ ] Isolated implementation branch/module and fixture set
- [ ] Benchmark protocol and raw results per extension
- [ ] Feature flag/disable path and documented resource limits
- [ ] Updated capability coverage ledger and known-limitations docs

## 5. Verification and acceptance checklist

- [ ] Every released research feature has a hypothesis, fixtures, test corpus, resource bounds and limitations.
- [ ] Fuzzy similarity has calibrated interpretation and does not imply a family without evidence.
- [ ] SCA version inference stays unknown where confidence is insufficient.
- [ ] AI supported-claim metric is human-reviewed and reproducible.
- [ ] Sandbox security boundaries are reviewed and tested before enabling detonation.
- [ ] Interop exports preserve source confidence and evidence context.
- [ ] Experimental feature can be disabled without breaking core cases.

## 6. Risks and non-negotiable guardrails

- Research extensions may introduce false confidence, expensive resource use or licensing obligations.
- A passing demo is not a valid accuracy benchmark.
- Do not build all advanced features in one mega-PR; use isolated, reviewable slices.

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
