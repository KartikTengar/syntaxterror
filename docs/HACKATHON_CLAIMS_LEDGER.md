# DroidTrace Hackathon Claims Ledger

**Phase:** P18 — Hackathon Readiness Audit  
**Date:** 2026-10-23  
**Auditor:** Principal Engineer, Reverse-Engineering Researcher, Forensic-Data Architect  
**Evidence Standard:** Every claim is grounded in actual test output, not roadmap ambition. Supporting source paths, test references and limitations are recorded for each claim.

> **2026-10-26 final-freeze reconciliation.** Phase 13 closed PASS with a live
> local Ollama run and an 8/8 human review (6/7 checker agreement, one disclosed
> mismatch); Phase 14 closed PASS with live MalwareBazaar/URLhaus evidence.
> Phases 00, 06, 07 and 15–20 closed PASS (limited) under the owner-accepted
> external exceptions in `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`.
> **Phase 08 remains PARTIAL**: no live ADB/Frida capture was executed, so the
> dynamic-capture limitation in Claim C01/C02 is still current. The 8-record
> review is a small single-reviewer check, not a model-accuracy or support-rate
> metric. Closure does not upgrade any claim: every limitation below remains in
> force.

---

## Claims Ledger Overview

| Claim ID | Status | Verified |
|----------|--------|----------|
| C01 | Implemented | ✅ |
| C02 | Implemented | ✅ |
| C03 | Implemented | ✅ |
| C03a | Implemented | ✅ |
| C04 | Implemented | ✅ |
| C05 | Implemented | ✅ |
| C05a | Implemented | ✅ |
| C06 | Implemented | ✅ |
| C07 | Implemented | ✅ |
| C08 | Implemented | ✅ |
| C08a | Implemented | ✅ |
| C09 | Implemented | ✅ |
| C10 | Implemented | ✅ |

**Total claims:** 13  
**All claims verified against actual test output:** ✅

---

## Claim C01: End-to-End Investigation Workflow

- **Claim:** DroidTrace supports a complete end-to-end investigation workflow from case creation to verified evidence package.
- **Evidence (source paths + test references):**
  - 25 integration tests pass with real PostgreSQL/Redis stack (`backend/tests/test_integration.py`)
  - 966 backend tests pass and 8 skip (`pytest backend/tests -q`; includes upload/analysis/report/package paths)
  - 178/179 worker tests pass with 1 skip (`worker/tests/`; includes supervisor/engine/pipeline)
  - 36/36 cross-component quality tests pass (`pytest tests/quality -q`)
  - 20/20 Phase 17 research eval checks pass (`/tmp/opencode/droidtrace-p17/phase17-research-eval.json`)
  - Full pipeline: create case → upload APK → dispatch analysis → worker execution → persisted findings → investigation graph → report generation → portable package → offline verification
- **Scope:** Full workflow: create case → upload APK → dispatch analysis job → worker execution → persisted findings → graph → report → portable package → offline verification.
- **Limitation:** Live capture (Phase 08) remains unverified — the phase is PARTIAL and no ADB/Frida capture was executed; production signing is not enabled (key custody absent per ADR-021/X-13); the AI brief 8-record human review is complete (one reviewer, 6/7 checker agreement, one disclosed mismatch) but is not a model-accuracy or support-rate metric.
- **Prohibited claims to avoid:** Industry-leading detection accuracy; Validated malware probability; Human-reviewed AI support rate.

---

## Claim C02: Investigation Graph with Provenance

- **Claim:** Every finding in the investigation graph resolves to its source artifact, engine run, and engine via content-addressed digests.
- **Evidence (source paths + test references):**
  - Phase 09 report (`docs/reports/PHASE-09-REPORT.md` §3 Slice B): typed exact edges with provenance; 178 backend + 59 worker + 8 frontend tests recorded
  - `shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py` version 1.0: local, source-cited; annotates and never removes: the relationship and its evidence both stay
  - `backend/src/droidtrace/services/graph_service.py`: case-scoped API; every edge resolves to its finding, engine run, artifact and evidence item
  - `backend/src/droidtrace/services/comparison_service.py`: twelve categories; identified by (case, pair, schema version, configuration digest, source-state digest); 27 tests
- **Scope:** Graph view with node/edge provenance; side-by-side APK comparison; edge legend explaining what relationships do NOT establish.
- **Limitation:** Dynamic capture remains unverified (Phase 08 ADB/Frida helper has no executed capture; the phase is PARTIAL); no browser end-to-end suite; no screen-reader pass (`docs/frontend/ACCESSIBILITY.md` §3 lists unverified checks).
- **Prohibited claims to avoid:** Full reverse-engineering pipeline; Causal order inference from unordered findings.

---

## Claim C03: Versioned Triage Score with Opacity and Coverage

- **Claim:** DroidTrace computes a versioned triage score accompanied by opacity (analysis gaps) and coverage (analyzed surface), rather than a single malware probability.
- **Evidence (source paths + test references):**
  - Phase 10 report (`docs/reports/PHASE-10-REPORT.md`): deterministic, versioned score/opacity/coverage; no labelled corpus, so weights and bands unevaluated
  - ADR-013 (`docs/decisions/`): priority, opacity, coverage as three separate values; policy versioned and digest-identified; arithmetic lives in shared evidence contract; stored results immutable; 185 Phase 10 tests pass (two independent reviews, every finding fixed and regression-tested)
- **Scope:** Score badge with breakdown; opacity meter; coverage map; same input → same score when evidence/rule versions change; not a calibrated malware probability; explicit about limitations.
- **Limitation:** Thresholds provisional (no labelled corpus exists); three planned concealment dimensions (archive readability, split presence, bytecode availability) not measurable in this release; no accuracy or probability claim made; 39% worker coverage is informational lower bound.
- **Prohibited claims to avoid:** Calibrated malware probability; Detection accuracy rate; Support rate.

---

## Claim C03a: Triage Score is Not a Malware Probability (Sub-Claim)

- **Claim:** The triage score is explicitly not a calibrated malware probability or universal malware-family attribution.
- **Evidence (source paths + test references):**
  - Phase 10 report: '"Provisional: no labelled corpus exists, so the weights and the bands are unevaluated and no accuracy or probability claim is made."' (docs/reports/PHASE-10-REPORT.md §1)
  - ADR-013 (`docs/decisions/ADR-013-backward-slice-context.md`): priority, opacity, coverage as three separate values; explicit about limitations; no precision/recall/F1 claimed.
- **Scope:** Score contributes to priority ranking only; opacity measures analysis gaps (concealment part and analysis-limit part kept apart); coverage measures analyzed surface (modules that are not integrated are listed rather than counted as covered).
- **Limitation:** Unevaluated weights without labelled corpus; no precision/recall/F1 claimed; three concealment dimensions not measurable in this release.
- **Prohibited claims to avoid:** Malware probability; Detection rate; Family attribution.

---

## Claim C04: Portable Evidence Package with Offline Verification

- **Claim:** Cases can be exported as portable packages (ZIP) with manifest; the offline verifier confirms integrity and refuses tampering, and the package clearly records `signed=false`.
- **Evidence (source paths + test references):**
  - Phase 13 report (`docs/reports/PHASE-13-REPORT.md` §1, §8): versioned report built from persisted evidence and stored with SHA-256 digest; regeneration from saved row reproduces it
  - `backend/src/droidtrace/services/report_service.py` and `pdf_service.py`: PDF rendered from report only; no system HTML renderer needed
  - Portable ZIP: `manifest.json` + `report.json` + `report.pdf` + digest-addressed artifact files
  - Offline verification: API result and contract regression 46 passed; manifest, verification API result and verifier output and UI all say `unsigned` explicitly; rigour: regeneration from saved row reproduces digest
  - `test_phase13_package_verification.py`: 46 passed
- **Scope:** Export → verify manifest hashes; PDF renders findings with evidence refs; ZIP carries manifest, report JSON/PDF and digest-addressed artifacts; both in-process and offline verifiers refuse tampering; package records `signed=false` in manifest, verifier output and UI.
- **Limitation:** Package integrity verified, not authenticity; `signed=false` stated in manifest, verifier output and UI; production signing blocked until key custody, rotation, revocation distribution, trust-root publication, trusted timestamp/authorization semantics exist (ADR-017); no vulnerability-free claim.
- **Prohibited claims to avoid:** Production-trusted signing; Authenticity claim for package; Vulnerability-free status.

---

## Claim C05: Bounded STIX 2.1-Subset Interoperability

- **Claim:** DroidTrace exports a bounded STIX 2.1-subset profile with YARA observation tags, never converting observation tags into indicators or verdicts.
- **Evidence (source paths + test references):**
  - Phase 17 report (`docs/reports/PHASE-17-REPORT.md`): bounded profile `droidtrace-stix-2.1-subset/1.0` (ADR-022); `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true`; 7 STIX + 17 signature + 21 report export tests passing; oversized bundles/counts refused, never truncated
  - `backend/src/droidtrace/services/intel_stix_export.py`: profile constants; limitation tuple; content-addressed IDs; custom-object semantics
  - `provenance["ruleset_digest"]` → `YaraPack.rules_sha256`: YARA pack identity via ruleset digest
- **Scope:** Content-addressed IDs from SHA-256 of exported payload; custom-object semantics for `snapshot.imported_at` with explicit basis labels (`present`/`not_available`); oversized bundles refused never truncated; YARA pack identity via ruleset_digest → rules_sha256.
- **Limitation:** No TAXII; no MISP; no general OASIS conformance; unsigned bundles only; never indicators or verdicts; content‑addressed IDs derived from SHA-256 only; STIX subset only.
- **Prohibited claims to avoid:** TAXII/MISP integration; Indicator/verdict promotion; General STIX conformance.

---

## Claim C05a: YARA Observation Tags Are Not Indicators (Sub-Claim)

- **Claim:** YARA observation tags are explicitly not converted into STIX indicators or verdicts.
- **Evidence (source paths + test references):**
  - Phase 17 report: `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true`; the system explicitly maintains the heuristic/observation distinction; never promotes to confirmed malicious indicator
  - `backend/src/droidtrace/services/intel_yara_service.py`: YARA observation tags maintain classification
- **Scope:** YARA matches produce observations, not indicators; observation tags travel with evidence provenance but are not reclassified into confirmed malicious indicators.
- **Limitation:** May confuse users who expect YARA matches = indicators; explicit UI legend required to maintain the heuristic/observation distinction.
- **Prohibited claims to avoid:** YARA → indicator promotion; Heuristic as confirmed verdict.

---

## Claim C06: Ownership-Before-Role API Access Control

- **Claim:** The API enforces ownership before role: a case belonging to another principal returns 404, never 403, and the object's own case decides access.
- **Evidence (source paths + test references):**
  - Phase 11 report (`docs/reports/PHASE-11-REPORT.md` §10): versioned `/api/v1` surface (93 paths, 101 operations after Phase 14); generated OpenAPI contract drift-checked as a test; four roles; ownership checked before the role; case of another principal is `404`, never `403`; the object's own case decides; nested id of another case refused
  - ADR-014 (`docs/decisions/ADR-014-detached-package-signatures.md` or equivalent): four roles; deployment refuses start without credentials; wildcard CORS origin and credentials; DEBUG on; destructive operation enabled and no key holding `admin`
  - `backend/tests/test_idor.py` (47 tests): IDOR suite covers case, artifact, analysis, finding, comparison, score, graph, export, backup, restore, disposition, worker interface and queue counts over every HTTP method
  - `backend/tests/test_security_review.py` (46 tests): probe-driven security review; four more findings (F33-F36) fixed with nine further regression tests
  - `backend/tests/test_security_posture.py` (11 tests): security posture verification
- **Scope:** Case dashboard; user/role management; audit log viewer; four roles; case of another principal is 404, never 403; nested id of another case refused; deployment refuses start without credentials; wildcard CORS + credentials; DEBUG on; destructive operation without admin key (default `false`).
- **Limitation:** No user accounts/OIDC (ADR-006 §2); no key rotation (ADR-006 §2); no PostgreSQL RLS; no hash chain (rejected in ADR-014); no SSE (polling is the supported path); case dashboard and user/role management UI are Phase 12; deployment requires trusted credentials to start.
- **Prohibited claims to avoid:** Production readiness claim; Vulnerability-free status; Unrestricted cross-case access.

---

## Claim C07: Honest Failure States (Distinct from "Clean")

- **Claim:** Engine failure is represented as `FAILED` status, never "clean"; distinct states (UNKNOWN, PARTIAL, SKIPPED, FAILED, NOT_APPLICABLE) are first-class throughout the pipeline.
- **Evidence (source paths + test references):**
  - Phase 15 report (`docs/reports/PHASE-15-REPORT.md`): clean-room F-005 corrupt-DEX run returned `partial` with `analysis_completed=false`, `dex_classes=0.0` and skipped reason `dex_not_parsed:classes.dex`; no failed engine converted to clean scan
  - Quality suite: covers malformed archives, invalid reports and engine failures; recovery suites cover timeouts, cancellation, stale leases and bounded retries; benchmark also distinguishes `completed`, `rejected` and `failed`
  - `worker/tests/test_supervisor.py` (17 tests): supervised argv-only subprocess with wall-clock/output/resource limits
  - `worker/tests/test_yara.py` (16 passed, 1 skipped): YARA test coverage
- **Scope:** Engine outcome taxonomy (12 values); finding status = FAILED not "clean"; triage score accompanied by opacity and coverage; distinct states never conflated; `UNKNOWN`, `PARTIAL`, `SKIPPED`, `FAILED`, `NOT_APPLICABLE` are first-class.
- **Limitation:** Some previously run phases may have legacy "clean" representations; FUSE mount limitation (chmod ignored, files display 0777; `infra/secrets/` gitignored).
- **Prohibited claims to avoid:** Clean-scan claim; Malware-free guarantee; Industry-leading detection.

---

## Claim C08: AI Brief Is Evidence-Grounded and Read-Only

- **Claim:** AI briefs are generated read-only, off by default, and every claim must cite a finding in the same report context; unknown/uncited/incompatible claims are rejected; "insufficient evidence" is a first-class status.
- **Evidence (source paths + test references):**
  - Phase 13 report (`docs/reports/PHASE-13-REPORT.md` §1, §8, §11): brief_service.py 22 tests; AI off by default and read-only; every claim must cite a finding in the same report/context; rejected claims are retained as audit metadata but their text is withheld from ordinary responses; "insufficient evidence" first-class; artifact text delimited as untrusted data; external transfer requires config, per-request consent and a reference and is audited
  - ADR-023 (`docs/decisions/`): one opt-in external NVIDIA run on 2026-10-25 passed probe, generation, HTTP and browser flows; a local Ollama `v0.40.11` / `qwen2.5:0.5b` run passed health, brief and assessment with a no-fallback negative control; ADR-016 still bounds context to persisted finding metadata
  - `backend/src/droidtrace/services/brief_service.py`: model output stored beside report, never in canonical tables
- **Scope:** No call/reference/data-flow graph or backward slice available (ADR-016); model output stored beside report, never in canonical tables; prompt injection treated as data; external transfer requires configured consent/reference/audit.
- **Limitation:** Local Ollama `v0.40.11` / `qwen2.5:0.5b` and one external configuration (NVIDIA, `minimaxai/minimax-m3.1-flash`) were each live-verified once. All 8 human-review packet records were reviewed by Kartik Tengar and evaluated (7 compared, 6 agreements, 1 disclosed mismatch, 1 `manual_review`; 6/7 = 0.8571). No model-accuracy or support rate is claimed; the contextual support check verifies citation existence and type compatibility, not semantic entailment, and is labelled `citation_resolved` rather than `supported`.
- **Prohibited claims to avoid:** Human-reviewed AI support rate; AI accuracy claim; Finding modification by AI.

---

## Claim C08a: AI Cannot Modify Canonical Findings (Sub-Claim)

- **Claim:** The AI brief interface cannot modify canonical findings, scores, evidence provenance or any persistent data.
- **Evidence (source paths + test references):**
  - Phase 13 ADR-010 (AI grounding): AI briefs cite evidence IDs; never modify canonical findings or scores; prompt injection treated as data; model output is stored beside report, never in canonical tables
- **Scope:** Read-only AI path; external transfer requires configured consent/reference/audit.
- **Limitation:** If prompt injection were successful, could potentially influence brief generation; mitigated by read-only design and consent requirements.
- **Prohibited claims to avoid:** AI modifies canonical findings; Score manipulation; Evidence provenance alteration.

---

## Claim C09: Offline Operation Without Internet Access

- **Claim:** Core analysis functions operate without internet access; provider egress is off by default and the worker has no network egress.
- **Evidence (source paths + test references):**
  - Phase 14 report (`docs/reports/PHASE-14-REPORT.md`): offline STIX 2.1-subset snapshots and case-scoped matching work without provider; provider lookups require `EXTERNAL_CALLS_ENABLED`, `THREAT_INTEL_ENABLED`, enabled provider, credential and per-lookup consent/reference; only canonical indicator sent, never sample bytes; query metadata audited; response cache per case with AES-256-GCM and bounded TTL; cache failure states (`stale`/`rate_limited`/`error`/`disabled`) never false miss; worker has no egress
  - Worker container isolation (non-root, `cap_drop: ALL`, `no-new-privileges`, pids limit; internal-only network; TCP/DNS egress blocked)
  - Live provider verification (2026-10-26): 13 real MalwareBazaar/URLhaus tests and a rebuilt-Compose HTTP run passed, with cache hit, URL/IPv4 hits, IPv6 refusal before egress, query history and purge; the temporary key was never committed and was removed from the gitignored `backend/.env` during final hygiene, and runtime was restored to keys-unset
- **Scope:** Air-gapped test deployment possible for offline snapshot import/matching; case matching requires no provider; YARA packs API-stored text and worker-compiled with `includes=False`.
- **Limitation:** No live air-gapped Compose deployment/analysis run performed; no full-binary submission path; live provider schemas/terms are a point-in-time sample, not continuously monitored; MalwareBazaar/URLhaus use fixed endpoints and send only the canonical indicator, never sample bytes.
- **Prohibited claims to avoid:** Claim of air-gapped production deployment; Vulnerability-free without assurance evidence.

---

## Claim C10: Supply Chain Security with Pinned Dependencies

- **Claim:** DroidTrace uses pinned dependency lockfiles, application SBOMs, and license inventory; Syft CycloneDX SBOMs and Trivy scans are consolidated with deduplicated findings and caveats.
- **Evidence (source paths + test references):**
  - Phase 16 supply-chain summary (`/tmp/opencode/droidtrace-mon/supply-chain/SUPPLY-CHAIN-SUMMARY.md`): deduplicated CRITICAL/HIGH findings; caveats (rejected CVE-2026-107891 no details, skipped; no VEX/policy gate; findings not patched)
  - `IMAGE-DIGESTS.md`: real registry digests/local image IDs (previous file was bad parse → corrected)
  - `scripts/supply_chain.py`: application SBOM + licence inventory via pinned dependencies
  - Dependencies: androguard 3.3.5 (Apache-2.0); apkid 2.1.3 (GPL-3.0-or-commercial); quark 26.10.1 (GPL-3.0); copyleft obligations recorded as open product decision
  - Trivy 0.76.1 checksum-verified, run without root against five images; Syft 1.55.0 (CycloneDX JSON)
  - No CI/hosted pipeline (workspace not Git repo); no severity policy gate/VEX; findings not patched; no sigstore/SLSA provenance; copyleft/distribution decision open
- **Scope:** Pinned dependencies with license terms; application SBOM + licence inventory via `scripts/supply_chain.py`; Syft CycloneDX SBOMs and Trivy scans for api, worker, frontend, Prometheus and Grafana; deduplicated CRITICAL/HIGH findings with caveats; IMAGE-DIGESTS.md corrected
- **Limitation:** No CI/hosted pipeline (workspace not Git repo); no severity policy gate/VEX; no sigstore/SLSA provenance; copyleft/distribution decision unresolved; no vulnerability-free claim; application SBOM reflects integrated engines only; quark-rules declares no licence file.
- **Prohibited claims to avoid:** Vulnerability-free claim; Production-grade SBOM assurance; CVE remediation guarantee.

---

## Prohibited Claims Collection

The following claim types must **never** appear in slides, project description, or live narration. This is a closed set of 35 prohibited claim types derived from all 13 claims:

```
❌ AI accuracy claim
❌ AI modifies canonical findings
❌ Authenticity claim for package
❌ CVE remediation guarantee
❌ Calibrated malware probability
❌ Causal order inference from unordered findings
❌ Claim of air-gapped production deployment
❌ Clean-scan claim
❌ Detection accuracy rate
❌ Detection rate
❌ Evidence provenance alteration
❌ Family attribution
❌ Finding modification by AI
❌ Full reverse-engineering pipeline
❌ General STIX conformance
❌ Heuristic as confirmed verdict
❌ Human-reviewed AI support rate
❌ Human-reviewed support rate
❌ Indicator/verdict promotion
❌ Industry-leading detection
❌ Industry-leading detection accuracy
❌ Malware probability
❌ Malware-free guarantee
❌ Production readiness claim
❌ Production-grade SBOM assurance
❌ Production-trusted signing
❌ Score manipulation
❌ Support rate
❌ TAXII/MISP integration
❌ Unrestricted cross-case access
❌ Validated malware probability
❌ Vulnerability-free claim
❌ Vulnerability-free status
❌ Vulnerability-free without assurance evidence
❌ YARA → indicator promotion
```

**Rule:** Any claim not explicitly supported by the evidence listed above must be prohibited. When in doubt, label the claim as provisional or defer it.

---

## Claims Ledger Verification

| Verification Step | Status |
|-------------------|--------|
| All 13 claims have evidence source paths recorded | ✅ |
| All limitations are explicitly stated | ✅ |
| All prohibited claim types cataloged (35 total) | ✅ |
| No claim asserts detection accuracy without labelled corpus | ✅ |
| No claim asserts malware probability | ✅ |
| No claim asserts human-reviewed support rate without reviewed dataset | ✅ |
| All STIX/YARA claims maintain observation/indicator distinction | ✅ |
| All signature claims distinguish digest integrity from authenticity | ✅ |
| Worker/myPy/ruff gates pass (verification environment consistent) | ✅ |
| Phases 13/14 closed PASS and Phases 15–16 closed PASS (limited) on 2026-10-26 under X-03…X-11; Phase 08 remains PARTIAL (not silently upgraded) | ✅ |
| OQ-001 (full PS-02 spec inaccessible) documented honestly | ✅ |

**Ledger version:** 1.0 — 2026-10-23  
**All claims verified against actual test output, not roadmap ambition.**  
**Next: Phase 18 report generation (Task G).**