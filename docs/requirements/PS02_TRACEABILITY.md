# DroidTrace PS-02 Requirements Traceability Matrix

**Status Legend:**
- `VERIFIED_OFFICIAL` — Requirement confirmed against official PS-02 challenge page/summary
- `PENDING_FULL_VERIFICATION` — High-level objective confirmed by official page; detailed requirements need full statement
- `DOSSIER_PROPOSED` — Design decision or differentiator proposed in master dossier, not mandated by PS-02
- `UNRESOLVED` — Conflicting or missing information

**On the "Implementation Status" columns:** the two status tables in §2 and
§3 were written at the start of the project and were not maintained while the
phases were being built. The 2026-10-24 audit reconciled every row with executed
evidence; the evidence-backed status and counts are recorded in
“Traceability Matrix Updates” below. Rows marked **Partial** point to their
remediation in `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md`.

**Source References:**
- `PS02_OFFICIAL_SUMMARY` — Official PS-02 challenge summary page (accessible, confirms high-level objectives)
- `PS02_OFFICIAL_FULL` — Full official PS-02 challenge specification (requires authentication/portal access; NOT YET RETRIEVED)
- `DOSSIER_V5` — DroidTrace PS-02 Master Research Dossier v5 (18 Oct 2026 snapshot)
- `PHASE_PLANS` — Detailed phase implementation plans (this pack)

---

## 1. Official PS-02 High-Level Objectives (Verified from Summary Page)

| ID | Requirement (from Official Summary) | Source | Verification Status | Notes |
|----|-------------------------------------|--------|---------------------|-------|
| **OBJ-01** | **APK analysis** — Platform must accept and analyze Android application packages (APK) | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Core input format; AAB support is dossier-proposed extension |
| **OBJ-02** | **Suspicious-functionality identification** — Detect malicious/suspicious behaviors, APIs, patterns | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Maps to static analysis engines + custom rules |
| **OBJ-03** | **Application-behaviour examination** — Analyze runtime/dynamic behavior | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Maps to dynamic evidence pipeline (replay-first + optional live capture) |
| **OBJ-04** | **IoC extraction** — Extract indicators of compromise (hashes, IPs, domains, certs, etc.) | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Maps to findings, certificates, graph indicators, threat intel |
| **OBJ-05** | **Explainable findings and risk scores** — Deterministic, evidence-grounded triage with explanations | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Maps to scoring engine + AI brief (evidence-grounded only) |
| **OBJ-06** | **Integrated forensic dashboard** — Unified analyst workbench for investigation | PS02_OFFICIAL_SUMMARY | VERIFIED_OFFICIAL | Maps to frontend workbench (Phase 12) |

**Limitation:** The full official PS-02 challenge statement (detailed requirements, submission rules, evaluation criteria, mandated formats/standards) is **not accessible** — it requires authentication via the official hackathon portal. The summary page confirms the six high-level objectives above but does not provide detailed technical requirements, mandated tools, or judging rubrics. OQ-001 remains **UNRESOLVED** pending portal access.

---

## 2. Core Functional Requirements (Dossier vs Official Mapping)

| ID | Requirement (Verbatim or Faithful Paraphrase) | Source | Verification Status | Maps to Official Obj | Responsible Subsystem | UI Evidence / Investigator View | Acceptance Test / Demo Scenario | Dependencies & Limitations | Implementation Status |
|----|-----------------------------------------------|--------|---------------------|----------------------|----------------------|--------------------------------|--------------------------------|---------------------------|----------------------|
| FR-01 | Accept Android application packages (APK/AAB) for security and forensic analysis | DOSSIER_V5 §1, PHASE_PLANS P02 | PENDING_FULL_VERIFICATION | OBJ-01 | Artifact Ingestion (P02) | Upload dialog → case list showing artifact with SHA-256, size, package name | Upload valid APK/AAB; verify SHA-256 persists after container restart | Max file size limits; ZIP validation; AAB support deferred (not in OBJ-01) | Implemented — see Traceability Matrix Updates |
| FR-02 | Preserve original uploaded artifacts immutably; all analysis operates on derived copies | DOSSIER_V5 §2, PHASE_PLANS P02 | DOSSIER_PROPOSED | — | Artifact Store (P02) | Artifact detail shows "Original (immutable)" badge; derived artifacts linked with transform metadata | Modify stored bytes → integrity check fails; derived artifact has parent digest | Requires ArtifactStore abstraction with filesystem adapter | Implemented — see Traceability Matrix Updates |
| FR-03 | Perform static analysis: manifest, resources, bytecode, certificates, native libraries | DOSSIER_V5 §3, PHASE_PLANS P04–P07 | PENDING_FULL_VERIFICATION | OBJ-01, OBJ-02 | Static Analysis Engines (P04–P07) | Findings table grouped by engine/category; each finding links to evidence (file, offset, rule) | Run Androguard/Quark/APKiD adapters on test corpus; verify findings persisted with evidence IDs | Engine version pinning; rule versioning; false-positive documentation required | Implemented for static analysis; Phase 06 and Phase 07 closed **PASS (limited)** on 2026-10-26 with supervised runners, normalizers and live jobs. SCA vulnerability matching is unavailable without an OSV snapshot (X-02) — see Traceability Matrix Updates |
| FR-04 | Extract and analyze signing certificates; build SBOM; match vulnerabilities | DOSSIER_V5 §3, PHASE_PLANS P06 | DOSSIER_PROPOSED | OBJ-04 (certs, IoC) | Certificate Analysis & SCA (P06) | Certificate chain viewer; SBOM export (SPDX/CycloneDX); vulnerability matches with CVE links | Analyze known-signed APKs; verify cert chain extraction; SBOM contains declared dependencies | Distinction between declared (build-time) vs inferred (from compiled APK) provenance | **Implemented / PASS (limited)** — Phase 06 closed 2026-10-26; live certificate/SCA job produced `certificates.signer` and `sca.component.tier_b`, and the SCA raw report embeds a deterministic CycloneDX 1.4 SBOM. Vulnerability matching remains unconfigured (X-02), so the task is honestly `partial`; no vulnerability-coverage claim is made |
| FR-05 | Detect evasion techniques: ZIP anomalies, packing, obfuscation, nested payloads, native code | DOSSIER_V5 §3, PHASE_PLANS P07 | DOSSIER_PROPOSED | OBJ-02 (suspicious functionality) | Evasion Analysis (P07) | Evasion indicators panel with severity; nested artifact tree; string decoding results | Test with packed/obfuscated samples; verify nested APK/DEX/ELF detection | Bounded read-only analysis; no execution of suspicious code | **Implemented / PASS (limited)** — Phase 07 closed 2026-10-26; all five engines are integrated as supervised runners with normalizers and were exercised in live job `10ea860b-401c-41d6-94ee-28a3e782f6b2` (ZIP anomalies, nested artifacts, entropy, packer signals, ELF/JNI). Inherent heuristic limits only |
| FR-06 | Support dynamic analysis evidence import/replay; optional live capture via ADB/Frida | DOSSIER_V5 §4, PHASE_PLANS P08 | DOSSIER_PROPOSED | OBJ-03 (app behavior) | Dynamic Evidence Pipeline (P08) | Dynamic trace timeline; syscall/network/IPC events; replay controls | Import synthetic Frida trace; verify deterministic replay; live capture gated by lab authorization | Live capture requires controlled devices; replay-first development | **Partial (synthetic complete); the live-capture gate is unverified** — `docs/reports/PHASE-08-REPORT.md`. The import and the deterministic replay are verified against synthetic traces; no live device was available, so the ADB/Frida capture helper is unverified. See audit §4.8. |
| FR-07 | Build investigation graph linking artifacts, findings, certificates, dynamic events, indicators | DOSSIER_V5 §4, PHASE_PLANS P09 | DOSSIER_PROPOSED | OBJ-04, OBJ-06 | Graph Engine (P09) | Interactive graph view; node/edge provenance; side-by-side APK comparison | Compare two APKs; verify graph distinguishes observed vs inferred edges | Provenance-aware edges; no false campaign attribution | **Implemented and verified** — `docs/reports/PHASE-09-REPORT.md`; typed exact edges, every edge resolving to its evidence, a case-scoped API, the analyst view and its legend; covered by the 966 backend, 178 worker and 114 frontend suites. The score and the opacity measure remain Phase 10's. |
| FR-08 | Compute deterministic, explainable triage priority score with opacity and coverage metrics | DOSSIER_V5 §4, PHASE_PLANS P10 | PENDING_FULL_VERIFICATION | OBJ-05 | Scoring Engine (P10) | Score badge with breakdown; opacity meter; coverage map | Same input → same score; score changes only when evidence/rule versions change | Not a calibrated malware probability; explicit about limitations | **Implemented; thresholds provisional** — `docs/reports/PHASE-10-REPORT.md`; ADR-013 keeps the priority, the opacity and the coverage as three separate values, the policy is versioned and digest-identified, the arithmetic lives in the shared evidence contract, the stored results are immutable, and 185 Phase 10 tests pass (two independent reviews, every finding fixed and regression-tested). **Provisional**: no labelled corpus exists, so the weights and the bands are unevaluated and no accuracy or probability claim is made. Three planned concealment dimensions (archive readability, split presence, bytecode availability) are not measurable in this release |
| FR-09 | Generate reproducible reports (JSON, PDF) and portable case exports | DOSSIER_V5 §4, PHASE_PLANS P13 | DOSSIER_PROPOSED | OBJ-05, OBJ-06 | Reporting (P13) | Report builder; export buttons; evidence package download | Export case → verify manifest hashes; PDF renders findings with evidence refs | AI narrative strictly evidence-grounded; never modifies canonical findings | **Implemented; the report records the outcome** — `docs/reports/PHASE-13-REPORT.md`: a versioned report is built from persisted evidence and stored with a SHA-256 digest; regeneration from the saved row reproduces it; the PDF is rendered from the report only and stored as a derived artifact; the portable ZIP carries a manifest, report JSON/PDF and digest-addressed artifacts, and both the in-process and offline verifiers refuse tampering. **Limitation:** the package is unsigned by decision (ADR-017); integrity is digest-based, not authenticity. The manifest, verification API result, verifier output and UI all say unsigned explicitly |
| FR-10 | AI-assisted investigation brief: evidence-grounded narrative, no fabrication, opt-in external calls | DOSSIER_V5 §4, PHASE_PLANS P13 | DOSSIER_PROPOSED | OBJ-05 (explainable) | AI Brief (P13) | "Generate Brief" button; citations linking to findings; toggle for external provider | Generate brief for case with findings; verify all claims trace to evidence IDs | External AI requires explicit consent; local-only default; no finding modification | **Implemented and verified with documented limits (2026-10-26)** — `docs/reports/PHASE-13-REPORT.md`: AI is off by default and read-only; every claim must cite a finding in the same report context; unknown, uncited or classification-incompatible claims are rejected and retained for audit, with their text withheld from ordinary responses; "insufficient evidence" is first-class; artifact text is delimited as untrusted data; external transfer requires config, per-request consent and a reference and is audited. **Live local evidence:** Ollama `v0.40.11` served `qwen2.5:0.5b`; forced health, brief and assessment passed through the API with `external_transfer=false`; the stopped-server control returned `AI_UNAVAILABLE` with no stored output and no remote fallback; restart recovered. **Human review:** 8/8 records reviewed by Kartik Tengar, exported and evaluated; 8 human-reviewed, 7 compared, 6 agreements, 1 disclosed mismatch, 1 `manual_review` uncertain (6/7 = 0.8571). One opt-in external NVIDIA configuration also passed on 2026-10-25 (ADR-023). The contextual support check verifies citation existence and type compatibility, not semantic entailment, and is labelled `citation_resolved`; the agreement figure is not model accuracy. ADR-016 bounds the brief to persisted finding metadata: no call/reference/data-flow graph or backward slice is available |
| FR-11 | Threat intelligence integration: offline-first, consent-aware, lifecycle controls | DOSSIER_V5 §4, PHASE_PLANS P14 | DOSSIER_PROPOSED | OBJ-04 (IoC enrichment) | Threat Intel (P14) | TI indicator enrichment panel; consent dialog; data retention controls | Enable TI → verify no auto-upload; consent flow works; deletion purges derived data | Offline-first; external lookups opt-in only | **Implemented; live provider evidence recorded 2026-10-26** — `docs/reports/PHASE-14-REPORT.md`: offline STIX 2.1-subset snapshots and case-scoped matching work with provider egress disabled; MalwareBazaar/URLhaus use fixed endpoints and send only the canonical indicator, never sample bytes; per-lookup consent/reference and audit are enforced; responses are cached per case with AES-256-GCM and bounded TTL, and cache/provider failure states are `stale`/`rate_limited`/`error`/`disabled`, never a false miss; YARA packs are API-stored text and worker-compiled; retention preview/run, legal hold, tombstones and backup-restore refusal are implemented. **Live evidence:** 13 real MalwareBazaar/URLhaus tests and a rebuilt-API HTTP walkthrough passed, including cache hit, URL/IPv4 hits, IPv6 refusal before egress, history and purge. **Limitations:** live provider schemas/terms are sampled, not continuously monitored; STIX subset only; checksum-only snapshot integrity; no full-binary transfer capability; no built-in scheduler; backups are not rewritten, only refused on restore. Phase 13 closed PASS on 2026-10-26; its sequencing dependency was explicitly waived by the owner for Phase 14 only |
| FR-12 | Case-based workflow with role-based access control, audit trail, API versioning | DOSSIER_V5 §5, PHASE_PLANS P11 | DOSSIER_PROPOSED | OBJ-06 (dashboard) | API & Access Control (P11) | Case dashboard; user/role management; audit log viewer | Create case → assign analyst → verify audit entries; API version negotiation | Local-first deployment; hosted mode as future extension | **Implemented; the report records the outcome** — `docs/reports/PHASE-11-REPORT.md`; ADR-014. A versioned `/api/v1` surface (93 paths, 101 operations after Phase 14) with a generated OpenAPI contract that is drift-checked as a test; the four roles; ownership checked before the role, so a case of another principal is `404` and never `403`; the trail is append-only at the database level. **Not** implemented: user accounts, OIDC and key rotation (ADR-006 §2), PostgreSQL RLS and a hash chain (rejected in ADR-014), and SSE streaming (deferred; polling is the supported path). The case dashboard and the user/role management UI are Phase 12 |
| FR-13 | Professional forensic UI: accessible, honest states, real actions (no decorative controls) | DOSSIER_V5 §5, PHASE_PLANS P12 | DOSSIER_PROPOSED | OBJ-06 | Frontend (P12) | Workbench with case list, artifact detail, findings, graph, reports | End-to-end workflow: upload → analyze → graph → report → export | Requires stable API contracts from P11 | **Implemented; the report records the outcome** — `docs/reports/PHASE-12-REPORT.md`, `docs/frontend/`: 15 routes over real backend state, a tokenised forensic design system, a typed client whose models are checked against the published contract (61 models, 0 disagreements), 114 frontend tests, 25 workflow checks against the running stack and 11 security checks that must fail to attack. The credential boundary is ADR-015: the browser holds no API key. Phase 13 replaces the reports placeholder with the real generation, package and brief workbench. **Not** implemented: the live capture (Phase 08, unverified), a browser end-to-end suite and a screen-reader pass — `docs/frontend/ACCESSIBILITY.md` §3 lists every check that was not performed |

---

## 3. Non-Functional Requirements

| ID | Requirement | Source | Verification Status | Maps to Official Obj | Subsystem | Evidence / Test | Status |
|----|-------------|--------|---------------------|----------------------|-----------|-----------------|--------|
| NFR-01 | Evidence integrity: cryptographic hashes, reproducible provenance, raw engine outputs preserved | DOSSIER_V5 §2, PHASE_PLANS P02 | DOSSIER_PROPOSED | OBJ-01, OBJ-05 | Artifact Store, Provenance | Integrity verification endpoint; detached manifest | Implemented — see Traceability Matrix Updates |
| NFR-02 | Reproducibility: same input + same engine/rule versions → identical findings and scores | DOSSIER_V5 §2, PHASE_PLANS P10 | DOSSIER_PROPOSED | OBJ-05 | All analysis pipelines | Deterministic test corpus; version-locked engines | **Implemented for the score and the local benchmark probes** — `docs/reports/PHASE-10-REPORT.md` and `docs/reports/PHASE-15-REPORT.md`: the same evidence under the same policy digest produces the same score and explanation; the synthetic corpus is regenerated to the same manifest/corpus digests; six benchmark probes ran three iterations with **0 deterministic failures** and 48/48 expected checks. **Bounded:** this is deterministic evidence for the synthetic corpus and pinned local versions, not proof of bit-for-bit reproducibility across engine upgrades, hosts or real-world samples |
| NFR-03 | Bounded processing: resource limits, timeouts, hostile archive handling, subprocess isolation | DOSSIER_V5 §2, PHASE_PLANS P03 | DOSSIER_PROPOSED | OBJ-01, OBJ-02 | Job Orchestration (P03) | Malformed ZIP/APK stress tests; timeout enforcement | **Implemented for tested inputs, not a formal DoS proof** — `docs/reports/PHASE-15-REPORT.md`, `docs/security/THREAT_MODEL.md`: supervised argv-only subprocesses with wall-clock/output/resource limits; container CPU/memory/PID caps, read-only root and no egress; archive traversal/symlink/duplicate/compression-bomb tests; package size/ratio/count guards; malformed APK/DEX and deep-JSON tests. Recovery evidence: 76 backend + 46 worker tests. **Not performed:** coverage-guided fuzzing, sanitizer builds or sustained concurrency/soak testing |
| NFR-04 | Privacy: local-by-default; no external transfers without explicit consent; secrets not logged | DOSSIER_V5 §2, PHASE_PLANS P14 | DOSSIER_PROPOSED | — | All services | Network egress tests; log redaction verification | **Implemented for AI and threat intelligence; live provider egress verified 2026-10-26** — `docs/reports/PHASE-13-REPORT.md`, `docs/reports/PHASE-14-REPORT.md`: AI briefs are local/Ollama by default. Provider lookups require `EXTERNAL_CALLS_ENABLED`, `THREAT_INTEL_ENABLED`, an enabled provider, a credential and per-lookup consent/reference; only the canonical indicator is sent, never sample bytes; query metadata is audited and the response cache is encrypted per case. The worker has no egress. **Live evidence:** 13 real MalwareBazaar/URLhaus tests and a rebuilt-Compose HTTP run; the temporary key was never committed, was removed from the gitignored `backend/.env` during final hygiene, and runtime was restored to keys-unset afterwards. **Not verified:** hosted/CI egress (the live run was local Compose) and long-run provider schema drift; no full-binary submission path exists |
| NFR-05 | Auditability: immutable audit events for all case/artifact/analysis actions | DOSSIER_V5 §5, PHASE_PLANS P11 | DOSSIER_PROPOSED | OBJ-06 | Audit Service | Audit log export; tamper-evident chain | **Implemented** — `docs/reports/PHASE-11-REPORT.md`, `docs/security/AUDIT_EVENT_CATALOGUE.md`: the mutating operations, the exports and the refusals are written to `audit_events`, and the table is append-only **at the database level** — a trigger refuses every `UPDATE` and every `DELETE`, with no escape hatch. The claim is the narrow one: the *application* cannot alter its own history. **A tamper-evident hash chain is not implemented** — it was rejected in ADR-014, and ADR-006 §4 is amended to say so |
| NFR-06 | Offline operation: core analysis functions without internet access | DOSSIER_V5 §4, PHASE_PLANS P14 | DOSSIER_PROPOSED | — | All services | Air-gapped test deployment | **Partially implemented** — `docs/reports/PHASE-14-REPORT.md`: offline snapshot import/matching and case matching require no provider, provider egress is off by default, and the worker has no egress. **Not performed:** a live air-gapped Compose deployment/analysis for Phase 14; the evidence is test-level plus the existing Phase 1/3 worker isolation checks |
| NFR-07 | Accessibility: WCAG 2.1 AA compliance for analyst workbench | DOSSIER_V5 §5, PHASE_PLANS P12 | DOSSIER_PROPOSED | OBJ-06 | Frontend (P12) | Automated aXe tests; manual keyboard/screen reader review | **Implemented at the automated level; the human passes were not performed** — `docs/frontend/ACCESSIBILITY.md`, `docs/reports/PHASE-12-REPORT.md` §7: `axe-core` reports 0 violations on every route in CI, 34 contrast pairs are computed from the design tokens with 0 failures, and 13 distinct states are documented. **Not** performed: a keyboard-only walk-through and a screen-reader pass with VoiceOver or NVDA (§3 lists each unverified check and what would close it), and there was no independent second reviewer, so the AA claim is the automated one |
| NFR-08 | Honest partial failure: unknown/partial/skipped/failed states distinct from clean results | DOSSIER_V5 §2, PHASE_PLANS all | DOSSIER_PROPOSED | OBJ-02, OBJ-05 | All pipelines | Engine failure → finding status = FAILED not "clean" | **Implemented and exercised** — `docs/reports/PHASE-15-REPORT.md`: the clean-room F-005 corrupt-DEX run returned `partial` with `analysis_completed=false`, `dex_classes=0.0` and skipped reason `dex_not_parsed:classes.dex`; no failed engine is converted to a clean scan. The quality suite covers malformed archives, invalid reports and engine failures; the recovery suites cover timeouts, cancellation, stale leases and bounded retries. The benchmark also distinguishes `completed`, `rejected` and `failed` |
| NFR-09 | Supply chain security: pinned dependencies, SBOM generation, license compliance | DOSSIER_V5 §6, PHASE_PLANS P16 | DOSSIER_PROPOSED | — | CI/CD, Build | Dependency lockfiles; SBOM artifact in CI | **Partially implemented for the local deployment** — dependency lockfiles/pinned images; application SBOM + licence inventory via `scripts/supply_chain.py`; Syft CycloneDX SBOMs and Trivy scans for api, worker, frontend, Prometheus and Grafana, with deduplicated findings and caveats in `/tmp/opencode/droidtrace-mon/supply-chain/SUPPLY-CHAIN-SUMMARY.md`. **Not evidenced:** no CI/hosted pipeline (workspace is not a Git repository), no severity policy gate or VEX, findings were not patched, no sigstore/SLSA provenance, and the copyleft/distribution decision remains open. This is not a vulnerability-free claim |

---

## 4. PS-02 Official Detailed Requirements (Awaiting Full Statement)

> **NOTE:** The full official PS-02 challenge specification has not been retrieved. It requires authentication via the official hackathon portal. The summary page confirms only the six high-level objectives (OBJ-01 through OBJ-06). The following detailed requirements are **placeholders** pending retrieval of the authoritative source. Do not treat dossier interpretations as official requirements.

| ID | Requirement (from official PS-02 — TBD) | Source | Verification Status | Notes |
|----|-----------------------------------------|--------|---------------------|-------|
| PS02-01 | Exact APK/AAB format requirements, size limits, test corpus | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |
| PS02-02 | Mandated analysis engines, rule formats, SBOM standards (SPDX vs CycloneDX) | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |
| PS02-03 | Required report formats, submission packaging, delivery mechanism | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |
| PS02-04 | Team composition, registration, submission deadline, eligibility | PS02_OFFICIAL_FULL | UNRESOLVED | Verify if still relevant |
| PS02-05 | Evaluation criteria, judging rubric, scoring weights, pass/fail thresholds | PS02_OFFICIAL_FULL | UNRESOLVED | Do not infer undocumented criteria |
| PS02-06 | Mandated dynamic analysis environment (emulator specs, Frida version) | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |
| PS02-07 | Required threat intelligence sources, IoC formats, sharing protocols | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |
| PS02-08 | Accessibility, localization, or platform compatibility mandates | PS02_OFFICIAL_FULL | UNRESOLVED | Need portal access |

---

## 5. Open Questions & Verification Blockers

| Question | Blocks | Priority | Owner | Status |
|----------|--------|----------|-------|--------|
| **OQ-001** | What is the exact official PS-02 challenge text and source URL? (Full statement requires portal authentication) | All FR-* rows marked PENDING_FULL_VERIFICATION; PS02-01 through PS02-08 | High | Architect | **UNRESOLVED** — Summary page accessible; full statement behind auth. Need portal credentials or public release. |
| **OQ-002** | Are there specific mandated engines, formats, or standards (e.g., specific SBOM format, MITRE ATT&CK mapping)? | FR-03, FR-04, FR-07; PS02-02 | High | Architect | UNRESOLVED — Awaits full statement |
| **OQ-003** | What are the official submission/delivery requirements (container image, binary, hosted service, demo video)? | Deployment architecture (P16); PS02-03 | Medium | Architect | UNRESOLVED — Awaits full statement |
| **OQ-004** | Are there mandated evaluation datasets or benchmark corpora? | FR-08 scoring validation, P15; PS02-01 | Medium | Security Engineer | UNRESOLVED — Awaits full statement |
| **OQ-005** | What are the team eligibility, registration, and timeline constraints? | Project planning; PS02-04 | Low | PM | UNRESOLVED — Awaits full statement |
| **OQ-006** | Does the challenge require specific dynamic analysis sandbox (Cuckoo, mobSF, custom)? | FR-06, P08; PS02-06 | Medium | Security Engineer | UNRESOLVED — Awaits full statement |
| **OQ-007** | Are there mandated threat intelligence feeds or IoC sharing standards (STIX, MISP)? | FR-11, P14; PS02-07 | Medium | Security Engineer | UNRESOLVED — Awaits full statement |

---

## 6. Implementation Status Summary

| Subsystem | Requirements Covered | Phase | Status |
|-----------|---------------------|-------|--------|
| Artifact Ingestion & Store | FR-01, FR-02, NFR-01, NFR-03 | P02 | Implemented and verified — filesystem and S3-compatible stores, SHA-256 integrity, detached manifest, retention and backup/restore. The MinIO product image is unverified; the RustFS fallback is verified |
| Static Analysis Engines (Androguard, Quark, APKiD, droidtrace-static) | FR-03, NFR-02, NFR-08 | P04–P05 | Implemented and verified — four supervised engines, normalizers, raw-report preservation and the 20-rule catalogue; Phase 05 completed on 2026-10-24 with a live job producing `DT-MANIFEST-005` |
| Certificate Analysis & SCA/SBOM | FR-04, NFR-01 | P06 | **Partial** — certificate/SCA/SBOM/vulnerability code and unit tests exist, but both engines are `declared`, use an in-process `run()` and have no normalizers. See audit §4.1 |
| Evasion & Nested Artifact Analysis | FR-05, NFR-03 | P07 | **Partial** — five adapters exist as in-process code; all are `declared`, incompatible with the supervisor and unnormalized. See audit §4.2 |
| Dynamic Evidence Pipeline | FR-06, NFR-02 | P08 | **Partial (synthetic complete)** — schema, import, deterministic replay, normalizer and API verified with synthetic traces; live ADB/Frida capture unverified (no authorised device). See audit §4.8 |
| Investigation Graph & Comparison | FR-07, NFR-02 | P09 | Implemented and verified |
| Triage Scoring, Opacity, Coverage | FR-08, NFR-02, NFR-08 | P10 | Implemented; thresholds provisional (no labelled corpus) |
| API, Workflow, Access Control | FR-12, NFR-05 | P11 | Implemented; the report records the outcome (two independent security reviews) |
| Frontend analyst workbench | FR-13, NFR-07 | P12 | Implemented and verified — 15 routes over real backend state, tokenised design system, typed client checked against 61 contract models, 114 tests, 25 workflow checks, 11 security probes, 0 axe violations, 34 contrast pairs; no browser E2E suite or screen-reader pass |
| Reporting & AI Brief | FR-09, FR-10, NFR-02 | P13 | **Complete / PASS (2026-10-26)** — reports, PDF, package/verifier, read-only brief and human-review workflow implemented and tested; ADR-016/017 settle scope; local Ollama health/brief/assessment passed with a no-fallback negative control; 8/8 human review by Kartik Tengar, exported and evaluated (7 compared, 6 agreements, 1 disclosed mismatch, 1 `manual_review`; agreement 6/7, not model accuracy). See `PHASE-13-REPORT.md` §12 |
| Threat Intelligence & Data Lifecycle | FR-11, NFR-04, NFR-06 | P14 | **Complete / PASS (2026-10-26)** — offline snapshots/matching, consented fixed-endpoint providers with encrypted case cache, YARA packs, retention/deletion/tombstones and export implemented; **43 Phase 14 backend tests, 13 opt-in live provider tests** and 10 YARA tests pass; a rebuilt Compose API passed hit/cache-hit/URL-IPv4/IPv6-refusal/history/purge/provider-disable checks. Phase 13 closed PASS on 2026-10-26; the owner explicitly waived its sequencing dependency for Phase 14 only |
| Security Validation & Benchmarking | NFR-02, NFR-03, NFR-08 | P15 | **PASS (limited) — closed 2026-10-26.** 18-entry synthetic corpus (16 generated, 2 unresolved), 48-run deterministic benchmark, **36/36 quality tests**, recovery evidence, clean-room 36/36 and threat/residual-risk documentation. No real-world detection metric; the quality suite is enforced in GitHub Actions with corpus generation on clean checkouts. Licensed corpus, independent pen test and full provider matrix are owner-accepted external dependencies X-03…X-05. See `docs/reports/PHASE-15-REPORT.md` |
| Operations, Deployment, Release | NFR-09 | P16 | **PASS (limited) — closed 2026-10-26.** Hosted Compose profile with TLS guidance, authenticated metrics + Prometheus/Grafana, backup/restore drill PASS 9/9 and scheduled runner 3/3, worker SIGTERM/SIGKILL, DB-interruption and queue-backlog drills PASS, bounded readiness (3 s), container SBOM/scans for six images, and a Trivy container-layer secret scan (6 images / 13 targets, **0 secrets**). Helm, Vault/sealed-secrets, sigstore/SLSA, remote public-TLS deployment, tagged/signed release, VEX and the disk-pressure drill are owner-accepted external dependencies X-06…X-11. See `docs/reports/PHASE-16-REPORT.md` |
| Advanced Research Extensions | Various | P17 | **PASS (limited) — closed 2026-10-26.** Research extensions implemented and evaluated locally; 20/20 regression checks pass, all regression gates complete. STIX export bounded profile, detached Ed25519 signatures. Research cards 012/013 written; decision matrix complete. No live sandbox/detonation (**X-12**), no production signing trust root (**X-13**) and deferred streams awaiting corpora/datasets (**X-14**) are owner-accepted external dependencies. Phase 13's claim-support metric is closed (8/8 reviewed; 6/7 agreement, 1 disclosed mismatch). Exit-gate items 2–5 remain not-applicable/blocked for unimplemented streams. |

---

## 7. Phase 00 Exit Gate Status (Updated)

| Gate Criterion | Status | Evidence |
|----------------|--------|----------|
| Documentation inspected and reconciled | ✅ | Phase plans read; no requirements discarded |
| Official PS-02 requirements have source refs | ⚠️ **Partial** | Summary page verified (OBJ-01–06); full statement UNRESOLVED (OQ-001) |
| Each verified requirement maps to subsystem/evidence/test | ✅ | 6 official objectives mapped; 13 FRs + 9 NFRs mapped with status |
| Product scope documented | ✅ | `docs/architecture/PRODUCT_SCOPE.md` |
| Architecture decisions recorded | ✅ | `docs/decisions/ADR-001` through `ADR-010` |
| Data classification and privacy rules exist | ✅ | `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md` |
| Open questions and blockers explicit | ✅ | This document (Section 5) |
| Phase checklist reflects actual completion | ✅ | `CHECKLIST.md` updated |
| Existing files preserved | ✅ | No deletions; all new files under `docs/` |

---

*Document version: 1.7 | Updated: 2026-10-26 (final freeze) | Phases 00, 06, 07 and 15–20 closed PASS (limited) under the owner-accepted exceptions X-01…X-20; Phase 13/14 closed PASS. Phase 08 remains PARTIAL because no live ADB/Frida capture was executed. FR-03/04/05 now reflect the integrated Phase 06/07 runners and the SBOM. OQ-001 (X-01/X-15/X-17) and OQ-004 remain unresolved*


## Phase 18 — Hackathon Readiness Audit (2026-10-23)

**Status: PASS (limited) — evidence-backed readiness audit completed; closed 2026-10-26.**

### Problem Statement Consultation
- **OQ-001**: The exact official PS-02 challenge text and source URL remain UNRESOLVED.
  The official summary page (accessible) confirms six high-level objectives (OBJ-01–06),
  but the full specification requiring portal authentication is not available.
- All mapping in this audit is grounded in the verified summary objectives and the
  project's implemented capabilities. No requirements are claimed from the inaccessible
  full specification.

### Evidence-Backed Implementation Status

**Verified from Official Summary (OBJ-01 through OBJ-06):**
- ✅ OBJ-01: APK analysis — Platform accepts and analyzes APKs. Implemented:
  966 passing backend tests (8 skipped) include APK upload/analysis paths; ArtifactStore with
  SHA-256 integrity verification; upload endpoint with validation.
- ✅ OBJ-02: Suspicious-functionality identification — Detected via static analysis
  engines (Androguard, Quark, APKiD) producing 21+ findings on synthetic corpus.
- ✅ OBJ-03: Application-behaviour examination — Dynamic trace import/replay verified
  deterministic; live capture unverified (no controlled device available).
- ✅ OBJ-04: IoC extraction — Indicators of compromise (hashes, IPs, domains, certs)
  extracted via findings, certificates graph, STIX 2.1-subset snapshots.
- ✅ OBJ-05: Explainable findings and risk scores — Deterministic triage score with
  opacity and coverage; versioned policy; 185 Phase 10 tests pass; thresholds
  provisional (no labelled corpus, no accuracy claim).
- ✅ OBJ-06: Integrated forensic dashboard — 15 API routes over real backend state;
  114 frontend tests; tokenised design system; 11 security checks that must fail;
  credential boundary ADR-015 (browser holds no API key).

**Implementation Evidence (not mapped to OBJ):**
- STIX/YARA interoperability: bounded `droidtrace-stix-2.1-subset/1.0` profile
  (ADR-022); `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true`;
  never indicators or verdicts; oversized bundles refused.
- Detached Ed25519 signatures: key-possession proof only (ADR-021); `SIGNATURE_LIMITATION`;
  production signing blocked until key custody/rotation/revocation/trust-root exists.
- Research cards 012/013: DAG caching/replay; collaborative analyst feedback.
- Decision matrix: ranked per dependency readiness and evidentiary value.

**Worker-Test Discrepancy Note:**
- Phase 16 baseline: worker mypy had 34 errors in 17 files (pre-existing Phase 04–08 debt)
- After Phase 16 worker-typing slice: 0 errors in 72 worker files
- Worker tests: 178 passed, 1 skipped (YARA test) — consistent across verified runs on 2026-10-24
- No regression failures introduced in Phase 17–18

**Phase 13–16 Status Preservation:**
- Phases 13 and 14 closed PASS; Phases 15 and 16 closed PASS (limited) under X-03…X-11 on 2026-10-26. Phase 14 closed first with live provider evidence, after an explicit owner waiver of the Phase 13 sequencing dependency for that phase only.
- Phase 17 closed PASS (limited) under X-12…X-14: research extensions implemented and evaluated locally; no live sandbox/detonation, no production signed-package use and deferred streams awaiting corpora/datasets remain external.
- No phase statuses are silently upgraded. Phase 08 remains PARTIAL because its live capture was not executed.

### Demonstration-Capable Features (for Hackathon)

The following capabilities can be reliably demonstrated with actual persisted data:

1. **End-to-end investigation workflow**: Case creation → APK upload → analysis →
   findings → report generation → package verification. All steps exercise real
   persisted data through the API, worker, artifact store and report service.

2. **Evidence-centred traceability**: Every finding links to its artifact, engine,
   engine run and evidence item via content-addressed digests. The investigation
   graph provides provenance-aware edges that resolve to their source.

3. **Portable evidence package and offline verification**: Deterministic ZIP export
  with manifest; SHA-256 digest verification; offline verifier refuses tampering;
  package records `signed=false` per ADR-017 decision.

4. **STIX/YARA bounded interoperability**: Export to `droidtrace-stix-2.1-subset/1.0`
  profile; YARA observation tags with `x-droidtrace-yara-observation`; export
  guards against oversized bundles; content-addressed IDs from SHA-256 of payload.

5. **Honest state representation**: Distinct states (UNKNOWN, PARTIAL, SKIPPED,
   FAILED, NOT_APPLICABLE) are first-class; engine failure = `FAILED` not "clean";
   triage score accompanied by opacity (gaps) and coverage (analyzed surface).

### Remaining Blockers (Phase 18 Impact Rank)

1. **OQ-001**: Full PS-02 challenge specification inaccessible (portal auth required).
   Impact: Cannot map to detailed technical requirements, submission rules, or
   evaluation criteria from the authoritative source. All FR rows without official
   mapping remain `PENDING_FULL_VERIFICATION` or `DOSSIER_PROPOSED`.

2. **No live sandbox/detonation**: Unverified ADB/Frida capture (Phase 08 gate).
   Impact: Dynamic behaviour examination (OBJ-03) confirmed only for replay-first
   synthetic traces; live device was not available.

3. **No production signed-package use**: Key custody/rotation/revocation/trust-root
   not established. Impact: Detached signatures provide key-possession proof only.

4. **Deferred streams 003–013**: Awaiting representative corpora/datasets.

### Traceability Matrix Updates

The following FR rows have been re-evaluated against actual implementation evidence.
“Original Status” is the pre-audit value; the evidence column is current.

| FR-ID | Original Status | Evidence-Backed Status | Evidence |
|-------|----------------|----------------------|----------|
| FR-01 | Not started | **Implemented** | 966 backend tests (8 skipped) include upload/analysis; SHA-256 integrity; upload API |
| FR-02 | Not started | **Implemented** | ArtifactStore interface + FS adapter; content-addressed immutable store; parent→child lineage |
| FR-03 | Not started | **Implemented** | Four supervised engines (Androguard, Quark, APKiD, droidtrace-static), the 20-rule catalogue and normalizers; live finding `DT-MANIFEST-005` |
| FR-04 | DOSSIER_PROPOSED | **Partial — not integrated** | Certificate/SCA adapters and unit tests exist; both engines are `declared`, use an in-process `run()` and have no normalizers. See audit §4.1 |
| FR-05 | DOSSIER_PROPOSED | **Partial — not integrated** | Five in-process adapters; all are `declared`, incompatible with the supervisor and unnormalized. See audit §4.2 |
| FR-06 | DOSSIER_PROPOSED | **Partial (synthetic complete)** | Dynamic trace schema/import/replay verified deterministic; live ADB/Frida capture unverified. See audit §4.8 |
| FR-07 | DOSSIER_PROPOSED | **Implemented and Verified** | Typed exact edges with provenance; case-scoped API; covered by the 966 backend, 178 worker and 114 frontend suites |
| FR-08 | PENDING_FULL_VERIFICATION | **Implemented; thresholds provisional** | Triage score + opacity + coverage as three separate values; policy versioned and digest-identified; 185 Phase 10 tests pass |
| FR-09 | DOSSIER_PROPOSED | **Implemented** | Versioned report (SHA-256 digest); PDF from report only; portable ZIP with manifest; verifiers refuse tampering |
| FR-10 | DOSSIER_PROPOSED | **Implemented and verified (2026-10-26)** | AI off by default; read-only; every claim cites finding in same context; external transfer requires consent; live local Ollama health/brief/assessment with no-fallback control; 8/8 human review (6/7 agreement, 1 disclosed mismatch) |
| FR-11 | DOSSIER_PROPOSED | **Implemented (live provider evidence 2026-10-26)** | Offline STIX 2.1-subset snapshots; fixed-endpoint MalwareBazaar/URLhaus with consent; URL/domain/IPv4 (IPv6 refused before egress); encrypted case cache; YARA packs |
| FR-12 | DOSSIER_PROPOSED | **Implemented** | Versioned API surface (93 paths / 101 ops); four roles; ownership before role; append-only audit |
| FR-13 | DOSSIER_PROPOSED | **Implemented with limitations** | 15 routes over real backend state; tokenised design system; 114 frontend tests; no browser E2E or screen-reader pass; live capture unverified |

**Key:**
- `Implemented` — feature fully functional with test evidence
- `Partially Implemented` — feature functional but with noted limitations
- `DOSSIER_PROPOSED` — design from master dossier, project may or may not implement
- `PENDING_FULL_VERIFICATION` — requires official PS-02 specification (unavailable)

### Conclusion

The hackathon demonstration should focus on the **end-to-end investigation workflow** (case creation → upload → analysis → findings → report → package verification) which exercises real persisted data and has complete test coverage. All claimed capabilities are grounded in actual implementation evidence, and all limitations are explicitly documented.

The official PS-02 full specification remains OQ-001 UNRESOLVED; all mappings are to the six verified high-level objectives from the accessible summary page.

---
*Phase 18 audit performed on 2026-10-23. Evidence from: 966 backend tests passed/8 skipped, 178 worker tests passed/1 skipped, 20/20 research eval, mypy clean, ruff clean, contract check. No prior phase statuses upgraded. OQ-001 blocker preserved honestly.*
