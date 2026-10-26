# DroidTrace Threat Model and Security Review

- **Version:** 1.1
- **Date:** 2026-10-23 (reconciled 2026-10-26)
- **Phase:** 15 update (reviewed after the Phase 15 adversarial, recovery and clean-room tests)
- **Status:** Reviewed; residual risks are tracked in the [residual risk register](RESIDUAL_RISK_REGISTER.md)
- **Related:** [Data classification](DATA_CLASSIFICATION_AND_PRIVACY.md), [audit catalogue](AUDIT_EVENT_CATALOGUE.md), [ADR-007](../decisions/ADR-007-external-network-policy.md), [ADR-014](../decisions/ADR-014-authorization-model.md), [ADR-017](../decisions/ADR-017-package-signing.md)

---

## 1. Scope and method

This review covers the local-first DroidTrace deployment implemented through
Phase 15: the Next.js frontend, FastAPI API, PostgreSQL, Redis, artifact store,
analysis worker, offline threat-intelligence path, YARA pack path, reports and
portable evidence packages.

The review used:

1. design inspection of the trust boundaries and data flows;
2. the existing authorization, IDOR, security-posture and audit suites;
3. Phase 15 structure-aware fuzz tests, package-guard tests and adversarial
   archive/XML/STIX/YARA tests;
4. the failure-recovery and idempotency suites;
5. a clean-room workflow rehearsal against a real API and worker with a fresh
   database, Redis namespace and regenerated corpus.

It is **not** an external penetration test. It does not prove the absence of
vulnerabilities, and no hosted-CI or live-provider evidence is claimed.

### 1.1 Deployment assumptions

- The default deployment is a single analyst workstation. PostgreSQL, Redis,
  the API, the worker and the artifact store are local services.
- The worker is on an internal-only Docker network. It has no Docker socket, no
  database or object-store credentials, a read-only root filesystem, a
  `noexec` temporary mount, all capabilities dropped and a PID/CPU/memory cap.
- The browser never receives an API key. Next.js proxies requests server-side;
  the browser holds an HttpOnly session cookie (ADR-015).
- External threat-intelligence and AI providers are disabled by default. Any
  external call requires deployment switches, provider enablement, a
  credential and per-request consent (where the feature supports consent).
- The host, Docker daemon, database superuser and deployment secrets are
  trusted. Compromise of the host is outside the software boundary.
- There are no end-user accounts in this release. An API key is the identity;
  the four capability roles are `admin`, `analyst`, `viewer` and `automation`.
  Case ownership is checked before role checks.

## 2. Assets

| Asset | Class | Why it matters |
|---|---|---|
| Original APK and derived artifacts | C3 | Direct forensic evidence; tampering or disclosure destroys trust |
| Raw engine outputs and dynamic traces | C3 | Reproducibility and provenance; may contain sensitive strings or paths |
| Findings, graph, scores, coverage and opacity | C2 | Analytical conclusions; integrity and honest uncertainty matter |
| Reports and evidence packages | C2/C3 | Portable case output; integrity is SHA-256 based, authenticity is not provided |
| Case metadata and audit events | C2 | Investigation context and accountability |
| API keys, worker token, database/Redis/object-store credentials | C4 | Full access to cases or infrastructure |
| Provider cache and query history | C2/C4 | Can reveal investigative interest; cache is encrypted at rest |
| YARA rule packs and offline STIX snapshots | C2 | Detection logic and indicator data |
| Corpus and benchmark raw results | C1/C2 | Evaluation integrity; false claims would mislead users |

## 3. Trust boundaries

| Boundary | Untrusted or less-trusted side | Controls |
|---|---|---|
| Browser → Next.js | Analyst browser, session cookie | HttpOnly cookie, CSRF-resistant same-origin proxy, no browser-held API key |
| Next.js/API client → FastAPI | Network client | API-key identity, role/ownership checks, request validation |
| API → artifact store | Uploaded bytes | Content-addressed storage, SHA-256 verification, size and type checks, no execution |
| API → worker | Job dispatch through Redis and the internal API | Worker token, one-way dispatch, lease/fencing tokens, no DB/store credentials in worker |
| Worker → engine process | Malicious archive/APK content | Supervised argv-only subprocess, fixed executable, process group, wall-clock limit, bounded output, sanitised environment, scratch cleanup |
| Worker → archive members | Untrusted ZIP/XML/DEX content | Read-only bounded parsing, no extraction to host, path normalisation, traversal rejection |
| API → external TI/AI provider | Third-party service | Off by default; fixed endpoints; indicator-only bodies; consent; bounded timeout/response; encrypted cache |
| API → report package consumer | Downloaded ZIP | Manifest and digest verification before/after write; traversal/symlink/duplicate/ratio checks; unsigned by design |
| Host → Docker daemon | Host administrator | Trusted; not available to workers |

## 4. Threat actors

| Actor | Capability assumed |
|---|---|
| Remote unauthenticated client | Can reach an exposed API/frontend port and send arbitrary HTTP requests |
| Authenticated low-privilege caller | Has a valid API key with `viewer`, `analyst` or `automation` capabilities |
| Malicious APK or archive author | Controls ZIP entries, manifest, XML, DEX, strings and nested content |
| Malicious intelligence/YARA author | Controls STIX text, descriptions and YARA rule text |
| Compromised external provider | Returns malformed, oversized or misleading responses |
| Local operator error | Runs destructive retention/deletion, uses weak configuration, mislabels results |
| Supply-chain attacker | Attempts to influence dependencies, engine binaries or rule packs |

## 5. Threats and controls

The identifiers below are referenced by the residual risk register.

### T-01: Parser exploit or process escape from hostile APK/archive content

- **Impact:** worker compromise, host escape, evidence corruption.
- **Controls:** engines run as supervised subprocesses with argument arrays and
  no shell; fixed absolute executables; process-group termination; wall-clock,
  output and resource limits; sanitised environment; scratch removal; worker
  container isolation with no egress and no Docker socket.
- **Evidence:** `worker/tests/test_supervisor.py` (17 tests),
  `tests/quality/test_phase15_fuzz.py`,
  `tests/quality/test_phase15_security.py`,
  `backend/tests/test_phase15_package_guards.py`.
- **Residual:** no coverage-guided fuzzer and no sanitizer build; parser memory
  safety ultimately depends on the third-party parsers. See R-09, R-16.

### T-02: Zip-slip, symlink, duplicate-name or archive-bomb attack

- **Impact:** arbitrary file write, overwrite of evidence, disk exhaustion.
- **Controls:** names are normalised and traversal is rejected; symlinks are
  refused; duplicate names are refused; entry count, size, total size and
  compression ratio are bounded; entries are never extracted to the host by the
  verifier; the static engine reads only safe members.
- **Evidence:** `test_archive_discovery_never_extracts_a_traversal_path`,
  `test_static_engine_does_not_follow_archive_paths`,
  `test_static_engine_bounds_a_compression_bomb`,
  `backend/tests/test_phase15_package_guards.py`.
- **Residual:** limits are configuration defaults, not a formal denial-of-service
  proof. See R-15.

### T-03: XML external entity or parser injection

- **Impact:** local file disclosure, SSRF-like local reads, report injection.
- **Controls:** XML parsing is bounded; entity expansion is not enabled; hostile
  network-security-config XML is handled as untrusted data and a parse failure
  is reported rather than silently ignored.
- **Evidence:** `test_xml_external_entities_are_not_expanded`; secret-marker
  assertions on the serialized report; malformed/truncated APK tests.
- **Residual:** only the parsers exercised by the corpus are covered. See R-09.

### T-04: Resource exhaustion during analysis

- **Impact:** worker starvation, queue backlog, denial of service.
- **Controls:** container CPU/memory/PID caps; per-engine timeouts; bounded
  stdout/stderr; archive and report size bounds; scratch size cap; API rate
  limits on expensive report/package/brief operations.
- **Evidence:** supervisor and job-lifecycle tests; compression-bomb test;
  benchmark resource measurements; clean-room partial-DEX path.
- **Residual:** no sustained concurrency/throughput test on pinned hardware.
  See R-14.

### T-05: Authorization bypass, IDOR or role escalation

- **Impact:** cross-case evidence disclosure, destructive operations by a
  lower-privilege caller.
- **Controls:** case ownership is checked before role; every case route resolves
  through the authorization service; admin-only configuration routes; worker
  interface fails closed without a token; API keys have explicit capability
  sets; an empty role list grants nothing.
- **Evidence:** `backend/tests/test_idor.py`,
  `backend/tests/test_authorization.py`,
  `backend/tests/test_security_review.py`,
  `backend/tests/test_security_posture.py`,
  `backend/tests/test_analysis_api.py`.
- **Residual:** API keys are the identity; there is no OIDC, user lifecycle, key
  rotation UI or PostgreSQL RLS. See R-11.

### T-06: Uploaded APK executed or interpreted in the API process

- **Impact:** direct API compromise.
- **Controls:** upload stores bytes only; analysis is dispatched to the worker;
  the API has no engine execution path; archives are inspected without host
  extraction.
- **Evidence:** route and worker tests; clean-room upload → worker → report flow;
  worker container configuration.
- **Residual:** none identified in the reviewed code path.

### T-07: Evidence-package tampering or traversal at export/import

- **Impact:** forged findings, planted files, false verification.
- **Controls:** deterministic package manifest; per-file and package SHA-256;
  report/manifest/finding-id agreement; traversal, symlink, duplicate, encrypted
  entry, compression-ratio, size and count checks; verifier never extracts;
  verification failure is an explicit failure, not a retryable success.
- **Evidence:** `backend/tests/test_report_export_service.py`,
  `backend/tests/test_phase15_package_guards.py`,
  clean-room package verification (15 files, 14 inventory entries).
- **Residual:** SHA-256 establishes integrity relative to a recorded digest, not
  origin or signer identity. See R-08.

### T-08: Hostile STIX/YARA content or prompt injection

- **Impact:** misleading output, instruction injection into an AI path, resource
  exhaustion.
- **Controls:** STIX parser is a strict, bounded subset; compound patterns and
  unknown objects are skipped and counted; descriptions remain data; YARA rule
  text is bounded and compiled in the worker with `includes=False`; provenance
  digests are checked; report context labels artifact text as untrusted.
- **Evidence:** `test_stix_injection_text_is_data_and_not_an_instruction`,
  `test_stix_limits_are_enforced_before_parsing`,
  `test_yara_provenance_mismatch_is_refused`,
  `worker/tests/test_yara.py`.
- **Residual:** STIX subset only; no signature verification; YARA semantics are
  validated by the worker, not the API. See R-10.

### T-09: Indicator ambiguity or credential leakage in normalization

- **Impact:** wrong enrichment, disclosure of embedded userinfo, false matches.
- **Controls:** canonical URL normalization removes userinfo and fragments;
  implicit ports are removed; invalid values are rejected; hash/domain rules are
  deterministic; query history stores a digest rather than the raw value.
- **Evidence:** `test_indicator_normalization_drops_userinfo_and_fragment`;
  `worker/tests/test_indicator_normalizer.py`;
  `backend/tests/test_indicator_normalizer.py`.
- **Residual:** normalization is URL/domain/hash-specific; semantic equivalence
  beyond the documented canonical form is not guaranteed. See R-17.

### T-10: External transfer without consent or with sample bytes

- **Impact:** privacy breach, reputational harm, evidence disclosure.
- **Controls:** external calls disabled by default; two deployment switches plus
  provider enablement plus credential plus per-request consent/reference;
  fixed endpoints; only canonical indicators or AI context metadata are sent;
  no sample bytes; redirects disabled; audited.
- **Evidence:** `backend/tests/test_phase14_intel.py`,
  `backend/tests/test_brief_service.py`, fake-transport assertions.
- **Residual:** live MalwareBazaar/URLhaus and one opt-in external AI endpoint
  were tested on 2026-10-25/26; provider-side retention, terms and other
  providers remain point-in-time and unverified. See R-06.

### T-11: Secret leakage in logs, errors or configuration

- **Impact:** credential compromise, case access.
- **Controls:** secrets are read from environment/Docker secrets; `.env` is
  gitignored; the browser holds no API key; request headers and API-key values
  are not logged; errors return bounded messages; worker logs are local.
- **Evidence:** `backend/tests/test_logging.py`,
  `backend/tests/test_config.py`, clean-room logs scanned for the worker token.
- **Residual:** there is no generic key-name redaction filter; future code that
  logs a header or a configuration dump could leak it. See R-12.

### T-12: Job retry, crash, stale lease or late result corrupts state

- **Impact:** duplicate evidence, a failed scan reported as clean, a worker
  overwriting another worker's result.
- **Controls:** explicit state machine; durable attempt rows; PostgreSQL as the
  state authority; Redis as dispatch only; fencing tokens; idempotency keys;
  bounded attempts and backoff; timeout/cancel finalisation.
- **Evidence:** `backend/tests/test_analysis_lifecycle.py` (39 tests),
  `backend/tests/test_reconciler.py` (15),
  `worker/tests/test_orchestrator.py` (26),
  `worker/tests/test_supervisor.py` (17); recovery selection **76 backend and
  46 worker tests passed** on 2026-10-23.
- **Residual:** no live kill/restart chaos run in this phase, though the earlier
  live Phase 03 fault injection exercised reclamation. See R-14.

### T-13: AI or scoring modifies canonical findings

- **Impact:** forensic integrity loss.
- **Controls:** AI brief is read-only and insert-only; claims must cite existing
  findings; rejected claims are retained as audit metadata, with their text
  withheld from ordinary responses; AI has no update path to findings,
  scores, coverage, opacity, graph or artifacts; scoring is deterministic and
  versioned.
- **Evidence:** `backend/tests/test_brief_service.py`,
  `backend/tests/test_scoring_*`, Phase 13 regression snapshots.
- **Residual:** local Ollama `v0.40.11` / `qwen2.5:0.5b` was live-verified on
  2026-10-25 with a stopped-server control and recovery; one external NVIDIA
  configuration was live-verified on 2026-10-25 (ADR-023). Real timeout,
  refusal and malformed-output behavior remains fake-tested rather than live.
  See R-06.

### T-14: Dependency, engine or rule-pack supply-chain compromise

- **Impact:** malicious parsing, false results, build compromise.
- **Controls:** lockfiles; pinned engine versions; vendored Quark rules pinned by
  commit and content digest; YARA pack digest; third-party inventory; no runtime
  rule download; no network egress from the worker.
- **Evidence:** `backend/uv.lock`, `worker/uv.lock`,
  `frontend/package-lock.json`, `docs/third-party/inventory.json`,
  `worker/scripts/fetch_quark_rules.py`, contract tests.
- **Residual:** no full SBOM, SLSA provenance, signature verification of packages
  or hosted dependency-vulnerability scan. See R-08, R-15.

### T-15: Benchmark or corpus contamination creates false confidence

- **Impact:** unsupported detection, precision or performance claims.
- **Controls:** manifest records source, licence, digest, purpose, safety and
  label provenance; all fixtures are project-generated; labels are marked
  `human_reviewed=false` and `source=synthetic_expectation`; unresolved external
  entries are excluded from every denominator; benchmark states
  `accuracy_claimed=false` and `real_malware_claimed=false`.
- **Evidence:** `tests/quality/corpus-manifest.json`,
  `tests/quality/benchmark.py`, `artifacts/phase15/benchmark/summary.json`.
- **Residual:** no real-world labelled corpus, so no detection rate is claimed.
  See R-04, R-05.

### T-16: Benchmark environment drift makes performance numbers misleading

- **Impact:** invalid comparison or false regression.
- **Controls:** environment manifest records OS, kernel, CPU count, Python and
  package versions, execution path and lack of hostname; performance is
  descriptive and not a CI gate; raw outputs are retained.
- **Evidence:** `artifacts/phase15/benchmark/environment.json`.
- **Residual:** single host, no pinned CPU model, no concurrency/throughput
  measurement. See R-14.

### T-17: Report generation or export failure creates a false success

- **Impact:** no report where the UI implies one; hidden error.
- **Controls:** report generation is transactional; an evidence location that is
  absent becomes `null`, not a fake string; a failed package verification is a
  failure with reasons; the clean-room flow checks report/PDF/package state.
- **Evidence:** the Phase 15 fix to
  `backend/src/droidtrace/services/report_service.py`; the extended regression in
  `backend/tests/test_reports_api.py`; clean-room 36/36 checks.
- **Residual:** PDF rendering and package generation remain bounded by configured
  limits; very large cases are truncated with stated limits. See R-16.

## 6. Security review checklist

| Area | Reviewed | Evidence / outcome |
|---|---|---|
| Upload validation and archive handling | Yes | Traversal, symlink, duplicate, ratio, bomb and fuzz tests pass |
| Subprocess execution | Yes | Argv-only supervisor, fixed executables, timeouts and resource limits |
| API authorization and IDOR | Yes | Ownership-before-role, admin gates, worker token, IDOR suite |
| Exports and packages | Yes | Manifest/digest/inventory checks, verifier fuzz, unsigned notice |
| AI and LLM boundary | Yes | Read-only brief, citation validation, untrusted-data framing; live local Ollama and one opt-in NVIDIA run passed; real timeout/refusal behavior fake-tested |
| External network and consent | Yes | Off by default, fixed endpoints, indicator-only bodies, audit; live MalwareBazaar/URLhaus calls passed 2026-10-26; point-in-time evidence only |
| Secrets and logs | Yes | Secrets not in Git, no API key in browser, no header logging; no generic redaction filter |
| Resource exhaustion | Partly | Bounds and fuzz tests; no sustained load/soak test |
| Failure recovery and idempotency | Yes | 76 backend + 46 worker recovery tests pass |
| Dependency supply chain | Partly | Lockfiles and inventory; no SBOM/provenance/vulnerability scan |
| Frontend injection and credential boundary | Yes | React escaping, no `dangerouslySetInnerHTML`, server-side proxy, contract/contrast tests |
| Human review and live model | Yes (limited) | 8/8 human-reviewed packet and live local Ollama passed; one model/host, one reviewer, 6/7 checker agreement, no semantic-entailment or model-accuracy claim |

## 7. Review conclusion

No new exploitable defect was found in the reviewed Phase 15 surfaces. The
security-relevant outcome of this phase is not a claim of completeness; it is a
set of explicit controls, reproducible adversarial tests and a residual-risk
register with owners. The principal open risks are the absence of hosted-CI and
external-penetration evidence, the lack of a real-world labelled corpus, the
unsigned package trust model, the pre-existing worker type-check debt and the
unverified live-provider/model paths.

The package output remains **integrity-only** until a scoped signing trust
anchor exists (ADR-017). A verified package is not proof of who produced it.
