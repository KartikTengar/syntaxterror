# Phase 15: Security Validation, Benchmarking and Quality Engineering

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P15`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 14–16 (Phase 15), 25, and feature-specific tests throughout the dossier.
- **Prerequisites:** Testing begins in Phase 1 and continues continuously; this phase formalizes cross-system validation after core flows exist.

## 1. Target outcome

A reproducible evaluation programme that tests correctness, robustness, security, false positives, performance and known limitations without unsupported accuracy claims.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 15 — Security validation, benchmark and quality engineering

**Goals**
- Maintain a deterministic test corpus with known benign examples, MASTG demonstrations, malformed APKs, archive bombs/limits, nested artifacts, obfuscation/entropy examples, certificates, library versions and dynamic traces.
- Test unit, integration, contract, end-to-end, regression, adversarial-input and failure-recovery paths.
- Measure detection precision/recall only on a properly labelled corpus; measure coverage and tool agreement separately from ground truth.
- Fuzz parsers and normalization boundaries where practical; add resource-exhaustion and abuse tests.
- Review threat model, API authorization, secrets, logging redaction and dependency supply chain.

**Deliverables**
- Benchmark protocol, dataset/sample manifest, regression suite, coverage report and security review checklist.

**Exit gate**: Results are reproducible; known limitations are documented; regressions fail CI; performance/resource assumptions are measured on a named test environment.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Create a corpus manifest that records source, licence/access conditions, digest, class/label provenance, collection date, fixture purpose, whether synthetic, and permitted use. Keep sensitive samples outside version control.
2. Include positive, negative and edge controls: benign APKs, deliberately constructed rule hits, MASTG demo apps, malformed archives, split packages, certificates, common third-party libraries, obfuscation/entropy examples, dynamic traces, prompt-injection strings and partial/failing engine outputs.
3. Build unit, adapter/golden, database/API integration, end-to-end workflow, regression, authorization, resource-exhaustion, concurrency, backup/restore and frontend interaction test suites.
4. Fuzz parser boundaries and normalization surfaces with strict runtime/resource budgets. Minimize crashes to reproducible synthetic fixtures where possible.
5. Use differential tests across supported tool versions only where output semantics can be compared meaningfully; raw output differences are not automatically detector regressions.
6. Measure precision/recall only with trustworthy labelled ground truth and clear dataset split/contamination controls. Separately report tool success rates, analysis coverage, engine agreement, evidence traceability, false-positive examples, runtime and resource use.
7. Run security tests for zip-slip/bombs, path traversal, shell injection, malicious Markdown/HTML, XSS, SQL boundaries, IDOR, auth, untrusted model context, secrets in logs, external-transfer consent and race/retry behavior.
8. Create reproducible benchmark hardware/software manifest and raw-result store. Avoid using one APK or a tiny curated set to claim broad detection performance.
9. Review the threat model after test outcomes; add residual-risk entries and owners. Make any rule threshold changes data-driven and versioned.
10. Add CI thresholds for deterministic suites and regression checks; avoid flaky environment-dependent performance gates unless hardware is pinned.
11. Create a clean-room demo rehearsal that includes benign sample, intentionally suspicious test fixture, partial engine failure, integrity verification and exported report—without claiming all real-world malware will be detected.

## 4. Expected deliverables

- [ ] Corpus manifest and licence/safety notes
- [ ] Test strategy and benchmark protocol
- [ ] Security regression/fuzz harnesses
- [ ] Reproducible raw benchmark results and summaries
- [ ] Updated threat model and residual risk register
- [ ] Demo scenario and known-limitations page

## 5. Verification and acceptance checklist

- [ ] CI catches known regressions and fixtures are reproducible.
- [ ] Metrics report dataset scope and hardware; claims are appropriately bounded.
- [ ] Security tests cover uploads, subprocesses, auth, exports, LLM boundary, external network and resource exhaustion.
- [ ] False-positive and engine-failure paths are tested, not just positive findings.
- [ ] No “100% detection”, “100% coverage”, or ungrounded accuracy promise.

## 6. Risks and non-negotiable guardrails

- Public malware datasets can have access, licence and safe-handling limitations.
- Curated samples may be biased or contaminated between tuning and evaluation.
- Benchmark performance does not prove real-world coverage beyond the tested corpus.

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
