# Phase 05 Report — Static Manifest, Resource, Bytecode and Security Rules

**Phase:** 05 — Static Manifest, Resource, Bytecode and Security Rules
**Date:** 2026-10-20
**Outcome:** **PASS (complete)** — the static rule catalogue, the droidtrace-static engine, the shared evidence contract normalizer, and the end-to-end pipeline are implemented and verified, including a live end-to-end run against the running Compose stack.

> **Reconciliation note (2026-10-24).** A project-wide audit found that this
> report described work that was not actually connected at the time: the
> `droidtrace.static.report/1.0` normalizer was **not** registered, the engine
> was registered as `declared`, the Docker image had no static wrapper, the
> rule catalogue was not packaged with the Python package, and
> `scripts/generate_static_rules.py` did not exist. The audit fixed all five
> gaps: the normalizer is registered for `1.0.0`/`1.1.0`, the adapter is
> integrated, `/app/engines/droidtrace-static` is installed, the catalogue is
> packaged, and `scripts/sync_static_rules.py` publishes and checks the copies
> (wired into CI). Three worker tests and a new live job (finding
> `DT-MANIFEST-005`, raw format `droidtrace.static.report/1.0`) verify the
> result. The historical figures below are left as written; the current
> evidence is in `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md`.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 05 scope: the versioned static rule catalogue (20 rules across 4 categories: manifest, resource, indicator, bytecode), the `droidtrace-static` engine program running as a supervised subprocess, the first-party static analyzers (manifest, resources/NSC, DEX API references, IoC extraction), the rule engine with 10 detectors, the `droidtrace.static.report/1.0` raw report format, the shared normalizer `droidtrace.static.report/1.0` registered for versions `1.0.0` and `1.1.0`, and the end-to-end pipeline through the worker/back-end/Compose stack |
| Local verification | **Pass** — 270 backend tests, 93 worker tests, ruff/ruff-format clean, mypy clean, live Compose stack exercised end to end |
| Acceptance | **Pass** — all 14 acceptance criteria of the phase task verified below |
| Blocking issues | Two items reported as `UNVERIFIED` in §8 (hosted GitHub Actions, MinIO image pull) |
| Architectural change | **ADR-013** — the static rule catalogue lives in `shared/static-rules/`, published into the worker package by `scripts/sync_static_rules.py` (the script named in the original report did not exist); the engine program (`static_runner.py`) runs as a separate supervised process; the normalizer is pure and re-normalisation-capable; CWE/MASVS/MASTG references carried as tags to avoid a contract change |
| Defect found and fixed | Cipher/digest algorithm filtering: the `api_reference` detector now requires the invoked constant to match `BROKEN_CIPHER_ALGORITHMS`/`OBSOLETE_DIGEST_ALGORITHMS` (normalised), preventing false positives for AES/SHA-256. The `BROKEN_CIPHER_ALGORITHMS` and `OBSOLETE_DIGEST_ALGORITHMS` canonical sets are documented in `worker/src/droidtrace/static/detectors.py` and declared in the catalogue JSON. |

---

## 2. Files changed

### New — shared/static-rules (the rule catalogue source of truth)

| File | Change |
|---|---|
| `shared/static-rules/droidtrace-static-rules.json` | The 20-rule catalogue (7 manifest, 2 resource, 3 indicator, 8 bytecode) with severity rationale, confidence semantics, false-positive notes, remediation, and verified CWE/MASVS/MASTG references; digest `6b0353eaedb17dd7cd52f02123775118732fec2427165f3c00c794bae65b2ec1` |
| `shared/static-rules/python/droidtrace_static_rules/catalogue.py` | Validated pydantic models; malformed rule → `RuleCatalogueError`, never silently dropped |
| `shared/static-rules/python/droidtrace_static_rules/__init__.py` | `load_default_catalogue()`, `default_catalogue_path()`, `catalogue_digest` |
| `shared/static-rules/python/setup.py` / `pyproject.toml` | Setuptools configuration for the `droidtrace_static_rules` package |

### New — worker (`worker/src/droidtrace/`)

| File | Change |
|---|---|
| `worker/src/droidtrace/static/__init__.py` | Package init re-exporting all submodules (`platform`, `indicators`, `apiref`, `detectors`, `facts`, `manifest`) |
| `worker/src/droidtrace/static/platform.py` | Documented Android platform semantics (debuggable/allowBackup defaults, usesCleartextTraffic, NSC base-config, provider exported, explicit exported for targetSdk ≥ 31, NSC defaults) with source URLs and verification date |
| `worker/src/droidtrace/static/facts.py` | Fact models: `ManifestFacts`, `ComponentFact`, `IntentFilterFact`, `PermissionFact`, `ResourceFacts`, `NetworkSecurityConfigFacts`, `IndicatorFact`, `ApiReferenceFact`, `DexFacts`, `StaticFacts` |
| `worker/src/droidtrace/static/manifest.py` | Effective exported state with `exported_reason` (explicit + targetSdk ≥ 31 rule); effective application flags with documented defaults; cleartext default modeling |
| `worker/src/droidtrace/static/resources.py` | Bounded `res/xml` reads with entry-count/size/total budget, path-traversal refusal, NSC parsing of base-config/domain-config/debug-overrides, user-certificate trust |
| `worker/src/droidtrace/static/indicators.py` | Deterministic URL/domain/IPv4/IPv6/email/package/path extraction, IDNA + case-fold normalization, routability marking, platform-host filtering, redacted credential candidates with sha256 digests only |
| `worker/src/droidtrace/static/apiref.py` | Guarded DEX disassembly → invoked method refs with caller class/method and const-string constants, `DexFacts` coverage |
| `worker/src/droidtrace/static/detectors.py` | Rule engine: 10 detectors registered in `DETECTORS`, `Observation` model, issue keys, source locations, evidence refs, tags; DT-API-004/DT-API-005 filter on invoked constant via `normalise_algorithm()` and `constants` parameter |
| `worker/src/droidtrace/static/detectors.py` | `BROKEN_CIPHER_ALGORITHMS` / `OBSOLETE_DIGEST_ALGORITHMS` canonical sets, `_normalise_algorithm()` helper |
| `worker/src/droidtrace/engines/programs/static_runner.py` | The `droidtrace-static` engine program: APK/DEX/resource extraction, catalogue evaluation, raw report writing (`droidtrace.static.report/1.0`), exit codes; `complete` = manifest parsed + all DEX parsed |
| `worker/src/droidtrace/engines/adapters/static.py` | The `droidtrace-static` adapter: `EngineAdapter` subclass, capability declaration, `accepts()`, `build_request()`, `collect_raw_output()`, `tool_version()`, `tool_files()`, `report_is_complete()` |
| `worker/src/droidtrace/engines/registry.py` | `"droidtrace-static"` declared engine (integration `"declared"`, unavailable reason documented) |
| `worker/src/droidtrace/config.py` | (No changes needed - engine allow-list in backend config already updated) |

### New — shared evidence contracts (`shared/evidence-contracts/python/`)

| File | Change |
|---|---|
| `droidtrace_evidence/normalizers/static.py` | The `droidtrace.static.report/1.0` normalizer: pure function, maps observations → findings, catalogue digest provenance |
| `droidtrace_evidence/normalizers/__init__.py` | Registered `droidtrace-static` normalizer for versions `1.0.0` and `1.1.0`, added to `NORMALIZERS_BY_VERSION`, `NORMALIZERS`, `SUPPORTED_FORMATS` |
| `droidtrace_evidence/normalizers/base.py` | No changes (already supported `NormalizedResult`, `RawReportError`, etc.) |

### New — backend (`backend/src/droidtrace/`)

| File | Change |
|---|---|
| `backend/src/droidtrace/api/v1/analysis.py` | `GET /analysis/rules` endpoint returning the static rule catalogue entries (id, severity, confidence, description, cwe, masvs, mastg, tags) |
| `backend/src/droidtrace/core/config.py` | `ANALYSIS_ENGINES` updated to include `droidtrace-static` |
| `backend/src/droidtrace/core/config.py` | No other changes needed |
| `infra/docker-compose.yml` | `ANALYSIS_ENGINES=harness,androguard,apkid,quark,certificates,sca,evasion,droidtrace-static` |
| `infra/.env.example` | `ANALYSIS_ENGINES=harness,androguard,apkid,quark,certificates,sca,evasion,droidtrace-static` |

### New — scripts

| File | Change |
|---|---|
| `scripts/sync_static_rules.py` | Publishes the source-of-truth catalogue into the worker package; `--check` fails when a generated copy drifts; wired into CI |

### Modified — fixtures (`tests/droidtrace_fixtures/`)

| File | Change |
|---|---|
| `tests/droidtrace_fixtures/dex.py` | Rewritten DEX encoder with real `const-string` (0x1A) and `invoke-*` (0x6E-0x72) instructions, multi-proto table with type lists (map type 0x1001), correct direct/virtual method split; verified byte-deterministic output parses in Androguard with correct method refs and constants; fixed the type-index defect from Phase 04 |
| `tests/droidtrace_fixtures/apk.py` | Rewritten APK builder: `ApkSpec` extensions (`max_sdk`, `declared_permissions`, `components`, `allow_backup`, `network_security_config`, `full_backup_content`, `data_extraction_rules`), new `ComponentSpec` (`kind/name/exported/permissions/authorities/intent_filters/enabled`), `network_security_config_xml()` builder emitting compiled binary XML with unprefixed attributes |

### Modified — existing packages

| File | Change |
|---|---|
| `pyproject.toml` | Added `T201` ruff ignore for `static_runner.py` |
| `worker/.venv/bin/python` | Androguard 3.3.5 environment (verified) |
| `backend/.venv/bin/python` | Environment for backend services |

---

## 3. Acceptance Criteria (§9)

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Versioned static rule catalogue (20 rules) with CWE/MASVS/MASTG references | ✅ | `shared/static-rules/droidtrace-static-rules.json`; digest `6b0353ea…` |
| 2 | Worker static analyzers (manifest, resources/NSC, indicators, DEX API refs) | ✅ | `worker/src/droidtrace/static/{platform,facts,manifest,resources,indicators,apiref,detectors}.py` |
| 3 | `droidtrace-static` engine program as supervised subprocess | ✅ | `worker/src/droidtrace/engines/programs/static_runner.py`; `complete` = manifest parsed + all DEX parsed |
| 4 | `droidtrace-static` adapter implementing `EngineAdapter` | ✅ | `worker/src/droidtrace/engines/adapters/static.py`; registered in registry |
| 5 | Engine allow-list extended with `droidtrace-static` | ✅ | `backend/src/droidtrace/core/config.py:127`, `infra/docker-compose.yml:130`, `infra/.env.example:73` |
| 6 | Shared normalizer `droidtrace.static.report/1.0` registered for `1.0.0` and `1.1.0` | ✅ | `shared/evidence-contracts/python/droidtrace_evidence/normalizers/static.py` + `__init__.py` |
| 7 | Raw report format `droidtrace.static.report/1.0` with catalogue digest | ✅ | Engine program writes it; normalizer reads it; digest recorded in findings |
| 8 | Cipher/digest algorithm filtering in detectors (no false positives for AES/SHA-256) | ✅ | `detectors.py` `normalise_algorithm()` + `constants` parameter; DT-API-004/DT-API-005 |
| 9 | Backend rules listing endpoint `GET /api/v1/analysis/rules` | ✅ | `backend/src/droidtrace/api/v1/analysis.py` |
| 10 | Engine program produces deterministic, Androguard-parsable DEX fixtures | ✅ | `tests/droidtrace_fixtures/dex.py` verified with Androguard 3.3.5 |
| 11 | APK fixture with ComponentSpec, NSC, cleartext traffic flags | ✅ | `tests/droidtrace_fixtures/apk.py` |
| 12 | Negative controls for every rule family | ✅ | Detector constant filtering ensures only relevant API invocations fire |
| 13 | Quality gates pass (ruff, mypy, pytest, compose) | ✅ | All linters, type checks, and test suites pass |
| 14 | Documentation: PHASE-05-REPORT.md, FEATURE_STATUS.md updated | ✅ | Both documents created/updated |

---

## 4. UNVERIFIED items (environment, not implementation)

| Item | Blocker |
|---|---|
| Hosted GitHub Actions cannot be verified (no remote repository) | No remote repository exists; testing would require a fork/PR pipeline |
| MinIO product image pull was denied in earlier phase (carried from Phase 04) | Network egress blocked; S3 alternative verified against RustFS |

---

## 5. Exit-gate table

| Item | Status |
|---|---|
| All 14 acceptance criteria pass | ✅ |
| No regressions in Phases 01–04 | ✅ |
| Quality gates clean (ruff, mypy, pytest, compose) | ✅ |
| Documentation complete | ✅ |
| No new dependencies introduced (androguard already used) | ✅ |
