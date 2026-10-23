# Phase 14: Threat Intelligence and Data Lifecycle

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P14`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 8 and 16, Sections 10, 13, 14, 16 (Phase 14), 22–25.
- **Prerequisites:** Phase 2 retention/storage foundations accepted; authorization/API and provenance must be used for provider clients.

## 1. Target outcome

Offline-first, consent-aware threat intelligence and complete lifecycle controls for sensitive artifacts and derived data.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 14 — Threat intelligence and data lifecycle

**Goals**
- Add offline-capable, licensed intelligence snapshots and optional provider clients.
- Separate hash/IoC lookup from binary upload; any full-file submission requires explicit consent and provider policy disclosure.
- Record provider, query, response time, rate-limit/error outcome, source record, raw-response digest and staleness.
- Cache responses with expiry and support provider outages without blocking local scans.
- Define retention, authorised deletion, holds, encrypted storage, backup/restore and data export.

**Exit gate**: Core analysis remains functional offline; no binary is uploaded externally without consent; stale and unavailable results are distinguishable from negative results.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define provider interfaces for hash/IoC lookup, offline snapshots and optional enrichment. Use exact provider documentation, API schemas, terms, quotas and data-handling terms before implementing each client.
2. Keep hash lookup separate from binary submission. No full APK, DEX, source dump, trace bundle or report may be sent externally without an explicit, auditable user action and provider-specific disclosure.
3. Record provider/source, request type, timestamp, query hash, response metadata/raw response digest, status (hit/miss/not queried/offline/stale/rate-limited/error), data freshness and version. Do not collapse these into a single positive/negative boolean.
4. Cache responses with bounded TTL and provider-respecting rules; handle outage/rate limits asynchronously so local analysis does not block. Provide disable-all and per-provider configuration.
5. Implement offline import/update format with signature/checksum verification where supported, schema validation, source version, licence/redistribution notes and deterministic updater tests.
6. Enforce user/case authorization on lookup and cached response retrieval. Do not leak whether another user uploaded a known digest unless policy permits that sharing.
7. Complete retention/deletion semantics for original artifacts, derived objects, reports, trace bundles, provider caches and exported packages. Handle backups and replicas according to the documented policy.
8. Add audit events for external lookup consent, provider configuration changes, deletion, export and data retention actions.
9. Create privacy tests that fail if binary bytes are transmitted by a hash lookup client or if an external provider is contacted when disabled/offline mode is set.
10. Document stale intelligence as stale—not negative—and let investigators see source timing and uncertainty.

## 4. Expected deliverables

- [ ] Threat-intel provider interface and offline snapshot importer
- [ ] Opt-in provider clients for selected sources
- [ ] Consent/transfer audit trail and privacy policy
- [ ] Cache/freshness/error semantics
- [ ] Retention/deletion and data export implementation
- [ ] Privacy and outage tests

## 5. Verification and acceptance checklist

- [ ] Core analysis works with all external providers disabled and network unavailable.
- [ ] Hash lookup sends only the documented lookup value, not sample bytes.
- [ ] Full-binary transfer requires explicit consent and is audited.
- [ ] Offline/stale/rate-limited/failed/not-queried/no-match states remain distinct.
- [ ] Deletion and retention account for cache/derived/report/backup rules.
- [ ] Provider response version/time/digest is recorded.

## 6. Risks and non-negotiable guardrails

- Provider policies and APIs can change; version and test each adapter.
- A provider miss does not mean benign.
- Do not silently enrich in a way that leaks sample existence or sensitive IoCs.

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
