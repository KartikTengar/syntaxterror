# DroidTrace Residual Risk Register

- **Version:** 1.2
- **Date:** 2026-10-23 (final-freeze reconciliation 2026-10-26)
- **Phase:** 15
- **Owner of the register:** Security lead
- **Review cadence:** At every phase gate and before any external release
- **Related:** [Threat model](THREAT_MODEL.md), [Phase 15 report](../reports/PHASE-15-REPORT.md)

This register lists risks that remain after the implemented controls. A risk is
not closed by documentation alone. Status values are:

- **Open** — accepted for now, no adequate treatment available in this phase.
- **Mitigated** — a control exists and has executed evidence, but the risk is not
  eliminated.
- **Blocked** — closure depends on an external decision, environment or gate.
- **Accepted** — a deliberate product/architecture decision with a recorded ADR.

Severity is the residual risk after existing controls, not the raw threat.

| ID | Residual risk | Severity | Owner | Status | Treatment / next action | Evidence or gap |
|---|---|---|---|---|---|---|
| R-01 | **Hosted CI exists, but negative-run and branch-protection proof is limited.** GitHub Actions now runs the six-job workflow, but no deliberately failing hosted run or protected-branch enforcement record proves that every regression is caught. | Medium (process) | Project owner | Mitigated (partial) | Keep the hosted workflow and local mutation test; add a throwaway failing-run proof and protected-branch enforcement before claiming comprehensive CI regression enforcement. | `.github/workflows/ci.yml`; hosted runs; local mutation test |
| R-02 | **Worker strict mypy was red when this register was written.** The Phase 16/17 remediation cleared the 34 errors; worker mypy now reports 0 issues in 72 files using the locked `uv` environment. | Medium | Worker lead | Mitigated | Keep the worker type gate in CI; re-check after worker dependency or adapter changes. | `worker` mypy: 0 issues in 72 files |
| R-03 | **Worker coverage is a lower bound.** The worker coverage run reports 39% because the worker suite does not execute the static detectors/programs or several adapters; the worker configuration explicitly sets `fail_under=0` and calls the number informational. | Medium | Worker lead | Accepted | Add focused worker-level coverage for static/dynamic adapters if worker coverage becomes a gate. The backend gate is 80% and currently passes at 89%. | `worker/coverage.rcfile`; 165 passed, 1 skipped |
| R-04 | **No real-world labelled corpus, so no precision, recall, accuracy or calibration claim is possible.** The corpus is synthetic and labels are synthetic expectations, not human-reviewed ground truth. | High (evaluation) | Security lead | Accepted | Keep `accuracy_claimed=false` and `real_malware_claimed=false`. Acquire a licensed, human-reviewed corpus before any detection metric. | `tests/quality/corpus-manifest.json`; benchmark protocol |
| R-05 | **External corpus gaps remain.** MASTG and DroidBench entries are unresolved; no bytes, licence review or split assignment exist. They contribute to no denominator. | Medium | Security lead | Blocked | Obtain written licence/access approval, immutable hashes, safety handling and a held-out split; update the manifest and re-run the benchmark. | F-900, F-901 unresolved |
| R-06 | **Live provider and external AI evidence is point-in-time only.** Phase 14 live MalwareBazaar/URLhaus and Phase 13 local Ollama plus one opt-in NVIDIA run passed, but provider schema/terms/rate limits, other models and long-run behaviour remain unverified. | Medium | Integration lead | Mitigated (point-in-time) | Re-run the consented live smoke tests after provider, model or network-policy changes; record request/response metadata without secrets. | Phase 13 §12; Phase 14 §4.3; ADR-023 |
| R-07 | **`droidtrace-static` integration was initially missing from the live catalogue.** The engine, adapter and normalizer now exist, and the engine was registered and run live (finding `DT-MANIFEST-005`). Earlier clean-room runs used only `harness`, `androguard` and `apkid`; those historical runs must not be described as exercising every static rule. | Medium (capability) | Worker lead | Mitigated | Keep the static engine in the live catalogue and in the image smoke test; re-run the clean-room demo after adapter changes. | `ANALYSIS_ENGINE_CATALOGUE`; live static run; Phase 20 reconciliation |
| R-08 | **Evidence packages are unsigned.** SHA-256 proves integrity relative to a recorded digest, not who produced or approved the package. A party that can replace both the package and its expected digest can forge a "verified" result. | High (authenticity) | Security lead | Accepted | Keep the unsigned notice on every surface. Introduce a scoped signing key/trust anchor, rotation and verification policy before claiming authenticity (ADR-017). | `signed=false`, `signature_verified=false`; clean-room package |
| R-09 | **Fuzzing is structure-aware and deterministic, not coverage-guided.** There is no libFuzzer/AFL run, no sanitizer build and no corpus-minimisation loop. | Medium | Quality lead | Open | Add a continuously run, crash-deduplicating fuzz job with sanitizer builds when the build environment supports it. Keep the current tests as regressions. | `tests/quality/test_phase15_fuzz.py`; 8 tests |
| R-10 | **STIX/YARA coverage is intentionally partial.** STIX supports a strict subset of patterns; YARA rule semantics are compiled and validated only in the worker; snapshot signatures are not verified. | Medium | Intel lead | Accepted | Document unsupported patterns; add signature verification only with a defined trust model; keep skipped counts visible. | `intel_stix.py`; Phase 14 report |
| R-11 | **API keys are the entire identity model.** No user accounts, OIDC, key rotation UI, PostgreSQL RLS or tamper-evident hash chain exist. A leaked key is a full identity for its capability set. | High (access control) | Security lead | Accepted | Treat key distribution/rotation as deployment controls. Record the limitation in every release; revisit with ADR-006/ADR-014. | Auth policy; ADR-014 |
| R-12 | **No generic log-redaction filter.** Headers and API keys are not deliberately logged, and the worker token was absent from clean-room logs, but a future code path could log a secret-bearing object. | Medium | Backend lead | Open | Add a field-based structured-log redaction filter and a secret-scanning regression test. Do not log raw request headers. | `core/logging.py`; logging tests |
| R-13 | **No browser E2E or live Compose rebuild for Phase 15.** The frontend suite, contract check, contrast check, type/lint and production build pass; no browser walked the full clean-room flow. | Medium | Frontend lead | Blocked | Run Playwright against a rebuilt Compose stack and record the scenario; keep the clean-room API/worker flow as separate evidence. | 106 Vitest tests; no browser E2E |
| R-14 | **Performance evidence is descriptive, not a throughput or soak test.** The benchmark is three iterations on one named host, with no concurrent jobs, sustained load, CPU pinning or memory-pressure run. | Medium | Performance lead | Accepted | Keep performance out of CI gates until hardware is pinned. Add a concurrency/soak benchmark before making operational capacity claims. | 48 probe runs; child max RSS 61,572 KB |
| R-15 | **Resource bounds are not a formal denial-of-service proof.** Archive/report/PDF limits exist, but adversarial inputs outside the tested shapes and sustained abuse are not covered. | Medium | Quality lead | Open | Extend the adversarial corpus, add load tests, and verify all limits are enforced at the outermost boundary. | Compression-bomb and package-ratio tests |
| R-16 | **PDF/report/package generation has bounded but not exhaustive input coverage.** Very large or unusual cases are truncated with stated limits; the report service location fix covers structured locations but not every future evidence shape. | Low | Backend lead | Mitigated | Keep schema validation and package guards; add regression fixtures when a new evidence location type is introduced. | Report regression; 57 selected backend tests |
| R-17 | **Indicator canonicalisation cannot guarantee semantic equivalence.** URL/domain/hash normalization is deterministic for documented forms, but alternative encodings, IDN edge cases and provider-specific canonicalisation can differ. | Low | Intel lead | Accepted | Report canonical form and attributes; do not treat a normalized indicator as a malware verdict. | Normalizer tests |
| R-18 | **Corpus metadata contains a minor inconsistency.** `probe_versions` lists `nested.discovery` even though the benchmark has no active nested-discovery probe; the current evidence was generated with that manifest. | Low | Quality lead | Open | Remove or implement the probe in the next corpus revision, then regenerate the manifest, benchmark and clean-room evidence as one versioned change. | `corpus.py`; benchmark `PROBES` |
| R-19 | **No external penetration test or independent security review.** This review is internal and test-assisted. | Medium | Security lead | Blocked | Commission an independent review before a production/hosted release, scoped to uploads, worker isolation, auth, exports and external-call consent. | This document; no external reviewer |
| R-20 | **Phase 15 closed PASS (limited) on 2026-10-26.** Phase 13 and Phase 14 both closed PASS the same day, so the predecessor gate is satisfied. Phase 15's own closure decision is recorded against its documented limits; the unexecuted evidence (licensed corpus, external pen test, full provider matrix) remains an external limitation, not a hidden pass. | Low (programme) | Project owner | Accepted | Keep X-03…X-05 visible; do not report a detection metric until a licensed corpus exists. | `PHASE-15-REPORT.md` §1/§8; `CLOSURE-EXCEPTIONS-2026-10-26.md` |

## Risk acceptance summary

The project can demonstrate strong **local integrity and failure-honesty**
controls, but it cannot yet demonstrate:

- independent security assurance;
- real-world detection accuracy;
- package authenticity;
- negative-run CI and protected-branch proof;
- live-provider/model behaviour beyond point-in-time evidence;
- browser E2E, sustained load/soak and coverage-guided fuzzing.

Those gaps are not hidden behind a "clean" result. They are recorded here and
in the Phase 15 report's known-limitations section. The final-freeze owner
exceptions (X-01…X-20) are recorded in
[`../reports/CLOSURE-EXCEPTIONS-2026-10-26.md`](../reports/CLOSURE-EXCEPTIONS-2026-10-26.md).

**One phase gate is deliberately not covered by an exception:** Phase 08's live
ADB/Frida capture. It remains PARTIAL unless the capture is actually executed;
no residual-risk acceptance converts it to green.
