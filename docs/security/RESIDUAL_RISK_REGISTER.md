# DroidTrace Residual Risk Register

- **Version:** 1.0
- **Date:** 2026-10-23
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
| R-01 | **No hosted CI or Git repository evidence.** The repository has CI configuration and local regression commands, but no remote, commit history, hosted run or branch protection to prove that a regression fails CI. | High (process) | Project owner | Blocked | Create a Git remote and run the existing `.github/workflows/ci.yml` pipeline on a protected branch; record the run URL and commit in the Phase 15 ledger. Do not claim hosted-CI evidence before then. | `not-a-git-repository`; local `npm run ci` components executed individually |
| R-02 | **Worker strict mypy is red.** `npm run typecheck:python` fails with 34 errors in 17 worker source files. Backend mypy passes. The errors are outside the Phase 15 test implementation and include missing third-party stubs, unsupported type assumptions and adapter signature mismatches. | Medium | Worker lead | Open | Fix as a separately scoped worker typing task; do not mix fixes into unrelated phases. Until then, report the exact count and do not claim a green full type gate. | `worker/src/droidtrace/static/*`, adapters, `trace_importer.py` |
| R-03 | **Worker coverage is a lower bound.** The worker coverage run reports 39% because the worker suite does not execute the static detectors/programs or several adapters; the worker configuration explicitly sets `fail_under=0` and calls the number informational. | Medium | Worker lead | Accepted | Add focused worker-level coverage for static/dynamic adapters if worker coverage becomes a gate. The backend gate is 80% and currently passes at 89%. | `worker/coverage.rcfile`; 165 passed, 1 skipped |
| R-04 | **No real-world labelled corpus, so no precision, recall, accuracy or calibration claim is possible.** The corpus is synthetic and labels are synthetic expectations, not human-reviewed ground truth. | High (evaluation) | Security lead | Accepted | Keep `accuracy_claimed=false` and `real_malware_claimed=false`. Acquire a licensed, human-reviewed corpus before any detection metric. | `tests/quality/corpus-manifest.json`; benchmark protocol |
| R-05 | **External corpus gaps remain.** MASTG and DroidBench entries are unresolved; no bytes, licence review or split assignment exist. They contribute to no denominator. | Medium | Security lead | Blocked | Obtain written licence/access approval, immutable hashes, safety handling and a held-out split; update the manifest and re-run the benchmark. | F-900, F-901 unresolved |
| R-06 | **Live provider, external AI and live egress are unverified.** No credentials or approved egress were available. Provider schema/terms/rate limits and real model behaviour remain untested. | Medium | Integration lead | Blocked | Run a consented live smoke test in an approved environment with a non-sensitive synthetic indicator; record request/response metadata without secrets. | fake transports only; no live call |
| R-07 | **`droidtrace-static` is declared but not integrated in the live worker registry.** The static engine and adapter exist and are exercised directly by the benchmark/harness, but the clean-room live flow used only `harness`, `androguard` and `apkid`. | High (capability) | Worker lead | Open | Register and validate the static engine in the worker catalogue, then re-run the clean-room demo and update coverage/traceability evidence. Do not describe the live demo as exercising every static rule. | Clean-room task list; `ANALYSIS_ENGINE_CATALOGUE` |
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
| R-20 | **Phase 13 remains PARTIAL.** Phase 14 closed PASS on 2026-10-26 with live provider evidence, after an explicit owner waiver of the Phase 13 sequencing dependency for that phase only. Phase 15 cannot close the project's predecessor gate by itself. | High (programme) | Project owner | Blocked | Complete the eight human claim reviews for Phase 13, or record an explicit waiver for Phase 15. Phase 14's live-provider gate is closed; do not treat its waiver as covering later phases. Then re-run the Phase 15 gate. | Phase 13/14 reports |

## Risk acceptance summary

The project can demonstrate strong **local integrity and failure-honesty**
controls, but it cannot yet demonstrate:

- hosted-CI regression enforcement;
- independent security assurance;
- real-world detection accuracy;
- live-provider or live-model behaviour;
- package authenticity;
- full worker type safety.

Those gaps are not hidden behind a "clean" result. They are recorded here and
in the Phase 15 report's known-limitations section.
