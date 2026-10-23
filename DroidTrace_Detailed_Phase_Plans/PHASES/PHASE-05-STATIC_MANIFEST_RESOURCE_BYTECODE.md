# Phase 5: Static Manifest, Resource, Bytecode and Rule Analysis

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P05`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 1, 9, 23, 28–29, 34–35 in Sections 4/22; Sections 7, 16 (Phase 5).
- **Prerequisites:** Phases 2–4 accepted. Rule contract and engine execution are stable.

## 1. Target outcome

A versioned static analysis layer for manifest, resources, selected bytecode patterns and indicators with defensible evidence and false-positive notes.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 5 — Static manifest, resource and bytecode analysis

**Goals**
- Cover package metadata, versioning, target/min SDK, requested permissions, components, exported state, intent filters, `debuggable`, backup policy, cleartext/network security configuration, manifest flags, resources and strings.
- Add selected code-pattern checks for dynamic code loading, reflection, sensitive APIs and suspicious combinations of behaviors.
- Extract normalized domains, IPs, URLs, package names, certificate fingerprints, class/method references and resource locations.
- Use rule IDs, versioned severity policies, evidence requirements, false-positive notes and benign fixtures.
- Map rules to OWASP MASVS/MASTG only when the mapping is justified.

**Deliverables**
- `manifest_analyzer.py`, `resource_analyzer.py`, `ioc_extractor.py`, versioned rule catalogue and rule tests.

**Exit gate**: All rule outputs identify the exact source location or explicitly state why one is unavailable; benign controls and deliberately constructed tests behave as expected.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Implement manifest extraction for package, version, min/target SDK, requested permissions, application flags, activities/services/receivers/providers, exported state, intent filters, deep links, backup/debug settings, cleartext policy, and network security configuration references.
2. Parse resource XML and strings without executing the app. Extract URLs/domains/IP-like strings, package identifiers, class/method references, certificate fingerprints where available, and resource locations with safe canonicalization.
3. Add targeted bytecode/API pattern checks for dynamic code loading, reflection, sensitive API use, WebView/security settings, exported component risks, task-hijacking/StrandHogg-like indicators, and legacy target SDK warnings where evidence supports the rule.
4. Create a versioned detector catalogue: rule ID, title, rationale, severity basis, evidence fields, minimum required observation, false-positive notes, references, test fixtures, and mappings to MASVS/MASTG only when justified.
5. Keep permissions and isolated API calls as observations; do not mark a sample malicious from a permission list alone. Support compound rules when multiple independent signals are required.
6. Add static extraction coverage reporting: which files/splits/components were parsed, unsupported formats, decoder failures and modules not run.
7. Provide positive, negative, and edge-case fixtures for each detector. Include benign APKs that use popular SDKs, analytics, ads, and common intents to calibrate false-positive behavior.
8. Ensure any extracted string is treated as untrusted content and cannot inject into HTML, shell commands, SQL, Markdown reports, or AI prompts.
9. Keep all parsers bounded and never import/execute extracted APK code in the API process. Preserve original artifacts.
10. Expose rule results as normalized findings with exact source location when available; when location is not available, document the reason and provide the most precise supported evidence.

## 4. Expected deliverables

- [ ] Manifest/resource/IOC analyzer modules
- [ ] Versioned rule catalogue and MASVS/MASTG mapping evidence
- [ ] Rule unit/fixture suites, positive and negative controls
- [ ] Coverage/completeness entries for static parsing
- [ ] Analysis docs covering known false positives

## 5. Verification and acceptance checklist

- [ ] Every rule emits reproducible evidence and a version.
- [ ] Benign controls do not trip unsupported conclusions; test failures expose false-positive regressions.
- [ ] All extracted strings and paths remain inert data.
- [ ] Source locations are present or absence is explicit.
- [ ] Unsupported/failed parsing reduces visible coverage rather than implying safety.

## 6. Risks and non-negotiable guardrails

- Treat target SDK age and risky configuration as risk context, not automatic malware evidence.
- Avoid universal detection claims from heuristic rules.
- Never silently map a rule to OWASP controls without a rationale.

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
