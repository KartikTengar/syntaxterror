# Phase 14 — Threat Intelligence and Data Lifecycle

- **Phase:** P14
- **Date:** 2026-10-23
- **Status:** **PARTIAL (closure withheld)** — the Phase 14 implementation is complete and all applicable acceptance criteria pass; the conditional full-binary item is N/A because no such capability exists, but the project's phase-order rule still has Phase 13 at PARTIAL, and no live provider credential/call was available. The Phase 14 plan's own prerequisites (Phase 2 retention/storage and Phase 11 authorization/API/provenance) are met.

> **Reconciliation note (2026-10-24).** The live-provider and Phase 13 blockers
> are unchanged. The “no hosted CI / no Git repository” statements later in the
> report are historical; GitHub Actions now runs. Current gates: 966 backend
> passed/8 skipped, 178 worker passed/1 skipped, 114 frontend, 36/36 quality,
> mypy clean (95 + 72 files). Remediation is in
> `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` §4.4.
- **Plan:** [`DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md)
- **Decisions:** [ADR-018](../decisions/ADR-018-offline-first-threat-intelligence.md), [ADR-019](../decisions/ADR-019-yara-pack-lifecycle.md)

---

## 1. Outcome

Phase 14 is implemented end to end:

- A bounded **offline STIX 2.1 importer** stores versioned, licensed indicator snapshots and matches them against the case's latest indicator graph without any network access.
- **MalwareBazaar** (SHA-256) and **URLhaus** (URL/domain) lookups use fixed endpoints, send only the canonical indicator, require two deployment switches plus per-request consent and a reference, and return the full state vocabulary rather than a boolean.
- Provider responses are cached **per case** with AES-256-GCM and bounded TTL. A provider outage/rate limit uses the last answer as `stale`; with no cache it is `error`/`rate_limited`. Neither becomes a miss.
- **YARA packs** are versioned, admin-published rule text stored by the API. The API never imports or compiles YARA. The worker fetches the active pack through its authenticated internal channel, verifies the digest, compiles with `includes=False` in the supervised process, and scans. No active pack is stated as `unsupported_capability`, not a clean scan.
- **Retention preview/run**, legal hold, permanent deletion with durable tombstones, shared-byte preservation, tombstone-aware backup restore and a case intelligence export are implemented. Provider cache/query rows cascade with their case; case-owned artifacts (including exported PDFs/packages) follow the artifact deletion path, and the saved JSON report row cascades with the case.
- The frontend Intelligence tab exposes offline matches, snapshots, provider policy, consented lookup, query history, YARA packs, the export and lifecycle controls. Admin actions are visibly disabled with a reason when the caller lacks the role.

### 1.1 Why the phase status is PARTIAL, not PASS

Three things are true at once:

1. **Every applicable Phase 14 acceptance checkbox has executed evidence** (§8); the conditional full-binary item is N/A. Core analysis does not depend on external providers; the lookup body contains no sample bytes; the outcome states are distinct; deletion/backup rules are tested; provider metadata is recorded.
2. **No live provider call was possible.** There are no MalwareBazaar/URLhaus credentials in this environment and no approved egress. The adapters were exercised with deterministic fake HTTP transports that assert the exact fixed URL, credential header and request body. Live provider terms, schema drift, real latency and real rate limiting are **unverified**.
3. **Phase 13 is still PARTIAL.** Its closure audit explicitly says Phase 14 should not close before Phase 13's live-model and human-review gates. Those gates are unrelated to Phase 14 and were not reopened. The Phase 14 plan itself lists only Phase 2 + Phase 11 as prerequisites, both accepted; this report therefore distinguishes **implementation complete** from **project closure gate**.

If the project owner closes Phase 13 or records a waiver, Phase 14 can be re-classified as PASS with the documented live-provider limitation. This report does not silently waive either gate.

---

## 2. What was built

### 2.1 Offline snapshots and matching

- `intel_stix.py` accepts a JSON STIX 2.1 `bundle` and imports only simple equality patterns:
  - `file:hashes.'SHA-256'` (also MD5/SHA-1/SHA-512),
  - `url:value`, `domain-name:value`, `ipv4-addr:value`, `ipv6-addr:value`, `email-addr:value`.
- Compound patterns (OR/AND/FOLLOWEDBY/parentheses), unsupported object types and unsupported algorithms are **skipped and counted**, with warnings. The parser never approximates a pattern it does not understand.
- The comparison digest is the Phase 9 indicator digest (`droidtrace-indicator-v1\x1f<type>\x1f<canonical>`). SDK/API code and the graph normalizer therefore agree on identity. URL canonicalisation removes default ports and fragments; domains are IDNA-normalised; hashes are lower-case.
- Import is bounded by `INTEL_SNAPSHOT_MAX_BYTES` (32 MiB) and `INTEL_SNAPSHOT_MAX_OBJECTS` (50,000), deterministic, and idempotent by bundle SHA-256. An optional `expected_sha256` becomes `checksum_verified`; otherwise `signature_status=not_provided`. No signature verification is claimed.
- One snapshot is active. Import and activation are separate; activation is admin-only, audited and transactional. The previous active snapshot is deactivated.
- A snapshot records source, source version, licence, redistribution notes, schema version, bundle digest, validity window, object/indicator/skipped counts and importer actor.
- Case matching uses the **latest graph snapshot's indicator digests** and the active snapshot. It returns:
  - `not_queried` when no snapshot is active, or when the case has no graph indicator digests (the detail says no comparison was performed);
  - `hit`/`miss` only after a comparison;
  - `stale` when the snapshot or a matched indicator is outside its validity window, with the timing reason in `detail`. Stale matches remain visible with that warning.
- A miss is explicitly documented as "the active snapshot did not contain these case indicators", not a benign verdict.

### 2.2 Fixed-endpoint providers, consent and encrypted cache

- `intel_providers.py` supports exactly two providers. Endpoints are constants; the caller cannot provide a URL, path or query template. There is no plug-in registry, no upload, no redirect following and no binary field.
- MalwareBazaar is POSTed `query=get_info&hash=<sha256>` with `Auth-Key`. URLhaus is POSTed `url=<value>` or `host=<value>`. The response summary is a fixed, bounded projection (family, tags, file type/times for MalwareBazaar; host/URL status, tags, payload hashes, blacklists for URLhaus). The full third-party document is not retained.
- Timeouts, maximum response bytes, HTTP status handling and provider-status mapping are bounded. An unrecognised provider status is an error, not a miss. A MalwareBazaar record for a different hash is refused.
- Two deployment switches (`EXTERNAL_CALLS_ENABLED`, `THREAT_INTEL_ENABLED`), a provider enable flag and a credential are all required. Each lookup also requires `consent=true` and a reference of 8–255 characters. Enabling a provider requires terms acceptance (`terms_version` is recorded).
- Query history stores the query **digest**, not the raw value, plus provider/version, HTTP status, duration, response digest, cache/stale flags, consent flag/reference and expiry.
- Cache is scoped by `(case, provider, query_type, query_value_digest)`. Ciphertext is AES-256-GCM (`v1.<nonce>.<ciphertext>`) with AAD `droidtrace-intel-cache-v1`; the key is a base64 32-byte deployment secret. A missing/malformed key refuses the external call instead of writing plaintext.
- A fresh cache hit is returned without a provider call and without fresh consent (nothing leaves the deployment), but it is still recorded. Once the cache expires, disabling the provider returns `stale` from that cache; disabling it with no cache returns `disabled`. Rate-limit/error uses the stale cache when one exists.
- Cache purge deletes only cache rows for the case and is audited; query history and the original evidence are untouched.

### 2.3 YARA pack lifecycle and worker integration

- `intel_yara_service.py` stores exact rule text plus name/version/source/licence/SHA-256. Creation and activation are admin-only and audited. Re-posting the same exact bytes is idempotent. Activation deactivates the previous pack atomically and handles a concurrent activation conflict.
- Rule text is bounded to 2 MiB, rejected if empty, NUL-containing or non-text-shaped. The API never imports `yara`.
- The worker obtains the active pack from `GET /api/v1/internal/worker/intel/yara-pack` with its existing `X-Worker-Token`. It writes the text to its per-task scratch directory and verifies the digest.
- `yara_runner.py` compiles the file with `includes=False` and reports pack identity/digest, input digest, loaded rule count, bounded match strings/instances and tags. It runs inside the existing supervised process envelope.
- The adapter binds one pack per task and refuses execution without one. Findings are `heuristic` observations: a match is not a malware verdict and a no-match is not a clean verdict.
- No active pack produces `unsupported_capability` with: "No YARA rule pack is active. The artifact was not scanned and this is not a no-findings result." Fetch/digest/malformed-rule failures produce infrastructure/output failures. `ruleset_version` becomes `"<pack_id>:<version>"`.
- The normalizer refuses a report from another pack or another artifact and caps matches/strings/instances. The shared report format is `droidtrace.yara/1.0`.

### 2.4 Retention, deletion, backup and export

- Phase 2's retention policy/legal hold/permanent deletion path is extended by Phase 14 with:
  - admin-only `GET /retention/preview` (changes nothing) and `POST /retention/run` (explicit, audited);
  - case-scoped intelligence cache/query cascade;
  - durable `data_tombstones` for the case and each deleted artifact, with digest, reason and actor;
  - preservation of bytes still referenced by another artifact record;
  - `retention_pruned` audit events with `case_id=NULL` that survive the case, alongside the existing `case_delete`;
  - backup restore refusal when the case or any artifact is tombstoned.
- `case_delete` records the reason, artifact count, shared bytes preserved, tombstone count and auth method.
- Legal hold excludes a case from preview/run and refuses soft/permanent deletion.
- The intelligence JSON export contains snapshot provenance/licences, matches and query history (digests, not raw values or ciphertext). The Phase 13 report/PDF/package remains the portable case export. There are no user accounts, so "user data export" is not applicable in this release; case-scoped data is covered by the existing package and the intelligence export.

### 2.5 API and frontend

Eighteen new paths / nineteen operations (OpenAPI total 93 paths / 101 operations):

| Group | Routes |
|---|---|
| Offline | `POST /intel/snapshots/import`, `GET /intel/snapshots`, `GET /intel/snapshots/active`, `POST /intel/snapshots/{id}/activate`, `GET /intel/snapshots/{id}/indicators` |
| Providers | `GET /intel/providers`, `PATCH /intel/providers/{provider}` |
| Case lookups | `POST /cases/{id}/intel/lookup`, `GET /cases/{id}/intel/matches`, `GET /cases/{id}/intel/queries`, `POST /cases/{id}/intel/cache/purge`, `GET /cases/{id}/intel/export` |
| YARA | `POST/GET /intel/yara/packs`, `GET /intel/yara/packs/{id}`, `POST /intel/yara/packs/{id}/activate`, `GET /internal/worker/intel/yara-pack` |
| Lifecycle | `GET /retention/preview`, `POST /retention/run` |

All case routes go through the Phase 11 authorization service. Provider/snapshot/YARA configuration is admin-only. The worker route uses the worker token, not a case principal.

The Intelligence tab (`frontend/src/app/cases/[caseId]/intelligence/page.tsx`) provides offline match display (hit/miss/not-queried/stale), snapshot import/activation, provider enablement with terms, consented lookup, query history, cache purge, YARA pack publish/activate, export and retention preview/run. Controls that need admin rights are rendered disabled with an explicit reason. The page and its 8 tests cover the separation of these states.

---

## 3. Contracts, data model and configuration

| Contract / model | Change | Compatibility |
|---|---|---|
| OpenAPI | 18 paths / 19 operations added; total **93 / 101** | Additive; generated contract drift-tested |
| Database migration | `a9b0c1d2e3f4_phase14_threat_intel_and_lifecycle.py` (head) | Additive tables/enum values; downgrade removes Phase 14 objects |
| New tables | `intel_snapshots`, `intel_indicators`, `intel_provider_configs`, `intel_provider_queries`, `intel_provider_cache`, `yara_packs`, `data_tombstones` | New; no existing table shape changed |
| New audit values | snapshot import/activate, lookup, provider config, cache purge, export, YARA create/activate, retention pruned, tombstone | Additive enum values |
| Evidence contract | YARA raw format `droidtrace.yara/1.0` and YARA normalizer; Phase 9 indicator digest reused | Contract remains `1.0`; normalizer version `1.0.0`; generated copies in sync |
| Frontend | 61 models compared against OpenAPI | Additive |

Configuration added/documented in `infra/.env.example` and `infra/docker-compose.yml`:

`ANALYSIS_ENGINES`/`ANALYSIS_ENGINE_CATALOGUE` now include `yara=3.11.0`; `INTEL_SNAPSHOT_MAX_BYTES`, `INTEL_SNAPSHOT_MAX_OBJECTS`, `INTEL_PROVIDER_TIMEOUT_SECONDS`, `INTEL_PROVIDER_MAX_RESPONSE_BYTES`, `INTEL_CACHE_TTL_SECONDS`, `INTEL_CACHE_ENCRYPTION_KEY(_FILE)`, `INTEL_MALWAREBAZAAR_API_KEY(_FILE)`, `INTEL_URLHAUS_API_KEY(_FILE)`, `YARA_MAX_RULES_BYTES`. `EXTERNAL_CALLS_ENABLED` and `THREAT_INTEL_ENABLED` are environment-substitutable and default false. Safe defaults keep provider egress off and no provider credential is required for offline matching.

No existing response or table was destructively changed. `docker compose config --quiet` succeeds after the compose additions.

---

## 4. Verification actually run

All results below were produced in this workspace on 2026-10-23. The full backend suite was run twice because the first attempt exceeded a 10-minute shell timeout; the successful run is the one reported. An 8-skip set is the live object-store tests that require an endpoint, unchanged from earlier phases.

| Check | Command | Actual result |
|---|---|---|
| Phase 14 backend tests | `cd backend && POSTGRES_HOST=172.19.0.2 POSTGRES_USER=droidtrace POSTGRES_PASSWORD=$(cat ../infra/secrets/postgres_password.txt) POSTGRES_DB=droidtrace_test REDIS_HOST=172.19.0.3 REDIS_PORT=6379 REDIS_PASSWORD=$(cat ../infra/secrets/redis_password.txt) ARTIFACT_STORE_TYPE=local .venv/bin/python -m pytest tests/test_phase14_intel.py -q` | **31 passed in 26.62s** |
| Backend full suite + coverage | `cd backend && POSTGRES_HOST=172.19.0.2 POSTGRES_USER=droidtrace POSTGRES_PASSWORD=$(cat ../infra/secrets/postgres_password.txt) POSTGRES_DB=droidtrace_test REDIS_HOST=172.19.0.3 REDIS_PORT=6379 REDIS_PASSWORD=$(cat ../infra/secrets/redis_password.txt) ARTIFACT_STORE_TYPE=local .venv/bin/python -m pytest tests -q --cov=src/droidtrace --cov-report=term --cov-fail-under=80` | **927 collected: 919 passed, 8 skipped, 1 warning in 840.20s; 83.58% coverage** |
| Backend Ruff lint/format | `backend/.venv/bin/ruff check backend/src backend/tests`; `ruff format --check ...` | **All checks passed; 134 files already formatted** |
| Backend strict mypy | `backend/.venv/bin/mypy backend/src` (from repo root) | **Success: no issues in 90 source files** |
| Worker full suite | `cd worker && .venv/bin/python -m pytest tests -q` | **166 collected: 165 passed, 1 skipped in 29.45s** |
| Worker Ruff lint/format | `.venv/bin/ruff check src tests`; `ruff format --check ...` | **All checks passed; 81 files already formatted** |
| Worker Phase 14 mypy | `worker/.venv/bin/mypy --config-file pyproject.toml <5 Phase 14 files>` | **Success: no issues in 5 source files** |
| Frontend tests | `cd frontend && npm test` | **106 passed in 12 files** (Intelligence page: 8) |
| Frontend types/lint/format | `npm run typecheck`; `npm run lint`; `npm run format:check` | **Pass; no ESLint warnings/errors; Prettier clean** |
| Contract check | `npm run contract:check` | **61 models compared, 0 disagreements** |
| Contrast | `npm run contrast:check` | **35 pairs per theme (70 checks), 0 failures** |
| Frontend build | `npm run build` | **Compiled successfully**; Intelligence route 16 kB / 122 kB first load; 8 static pages |
| Evidence contract | `backend/.venv/bin/python scripts/generate_evidence_contract.py --check` | **Copies are in sync** |
| API contract count | generated OpenAPI document | **93 paths / 101 operations** |
| Alembic head | `cd backend && .venv/bin/alembic heads` | **`a9b0c1d2e3f4 (head)`**, single head |
| Compose validation | `docker compose -f infra/docker-compose.yml config --quiet` | **Pass** |

Coverage of the Phase 14 modules from the full run: `intel.py` 82%, `intel_crypto.py` 82%, `intel_providers.py` 75%, `intel_service.py` 78%, `intel_stix.py` 76%, `intel_yara_service.py` 86%. `retention_service.py` overall is 63% (Phase 2 code plus the new run path; the new paths are covered by the focused tests and the full retention/backup tests).

**Not run / not evidenced:**

- No live MalwareBazaar or URLhaus call. No provider credential exists in this environment and egress is not approved; the fake transport assertions are the provider evidence.
- No live Compose rebuild/API/worker run for Phase 14. PostgreSQL and Redis were used by the tests; the API/worker/frontend were not rebuilt. The compose configuration was validated.
- No real third-party STIX bundle outside the synthetic fixtures. A licensed feed's size, schema variations and signature scheme are unverified.
- No signature verification for snapshots (checksum-only where supplied).
- No browser end-to-end suite or screen-reader pass; Vitest/build and contrast checks only.
- Full worker mypy still has the pre-existing baseline debt in modules such as `manifest.py`; only the touched Phase 14 files are claimed clean. The targeted command must pass `--config-file pyproject.toml` from the repo root.
- No hosted CI and no Git repository, so there is no staged diff/CI evidence.

---

## 5. Security and forensics

| Property | Evidence |
|---|---|
| No binary egress | Provider adapters accept only a canonical indicator and credential; fake transports assert the exact form body. There is no code path that uploads APK/DEX/trace/report bytes. |
| Offline-first | Snapshot import is an operator upload; matching reads PostgreSQL/graph rows; no feed fetch or provider call is made by analysis. |
| Egress gating | Both deployment switches, provider enablement, credential and per-request consent/reference are checked before the request. Provider endpoints are constants, redirects are disabled. |
| Consent audit | Every lookup writes query metadata and an `intel_lookup` event with the query digest, provider, status and consent flag; the consent reference is on the query row. |
| Cache confidentiality | AES-256-GCM, case-scoped, AAD-bound; missing key refuses the call; tests assert the plaintext digest and family are absent from ciphertext. |
| Existence privacy | Cache is never shared across cases; a second case gets no cache and must consent. Query history/export omit raw lookup values. |
| Snapshot integrity | Bundle SHA-256, bounded parser, idempotent import, explicit activation, stored licence/source/version, optional checksum verification. No signature claim. |
| YARA isolation | API stores text only; worker compiles in the supervised process with includes disabled; pack/artifact digests verified; scratch removed. |
| Honest states | `hit`, `miss`, `not_queried`, `disabled`, `stale`, `rate_limited`, `error`; expired snapshot/indicator is stale; no active YARA pack is `unsupported_capability`; no failure becomes a clean scan. |
| Authorization | Case routes use ownership+role; snapshot/provider/YARA admin operations require admin; worker pack route requires the worker token; cross-case cache/history inaccessible. |
| Deletion integrity | Legal hold blocks deletion; tombstones survive the case; shared bytes are preserved; backup restore refuses tombstoned cases/artifacts; events are append-only. |
| Export minimization | Intelligence export contains digests and licences, not raw lookup values or cache ciphertext. Existing packages are digest-verified and unsigned by ADR-017. |
| Input bounds | 32 MiB/50k object snapshots, 1 MiB provider responses, 2 MiB rule packs, 2048-char queried values, 1,000 YARA matches, 50 strings, 20 instances. |

---

## 6. Known limitations

1. **No live provider verification.** Provider terms, current schemas, real latency/rate-limit behaviour and credential rejection are unverified. Tests use deterministic mock transports.
2. **STIX subset only.** Only six equality patterns are imported; compound patterns and unknown objects are skipped with warnings. The importer does not implement general STIX 2.1, MISP or TAXII.
3. **No snapshot signature verification.** `expected_sha256` is a checksum, not an authenticity proof; `signature_status` is `not_provided` or `checksum_verified`.
4. **Provider summaries only.** The full third-party record is not stored, so an analyst cannot inspect every provider field. The summary digest preserves integrity of what was retained.
5. **Live provider path is synchronous.** A lookup waits up to the configured timeout. This does not block local analysis because lookups are separate user actions, but it is not a background enrichment queue.
6. **Cache key rotation invalidates cache rows.** There is no re-encryption migration; missing/malformed keys refuse calls.
7. **Backups are not rewritten by retention.** A pre-deletion backup remains on backup storage, but its restore is refused by the tombstone check. An operator must purge backup storage under the deployment's own policy; downloaded/exported copies cannot be recalled.
8. **Retention has no built-in scheduler.** Preview/run are explicit admin routes; scheduling is deployment tooling. There is no automatic nightly job in the repository.
9. **YARA packs are global.** No per-case or per-profile pack selection; one active pack applies to all tasks. The API validates text shape, not YARA semantics; a bad pack fails in the worker.
10. **No full-binary provider transfer.** This release implements the safer hash/indicator-only path and no full-file submission route. The plan's conditional full-binary requirement is therefore not applicable; there is no consent UI for a capability that does not exist.
11. **No live Compose/browser E2E for this phase.** Compose config validation passes, but the API/worker images were not rebuilt and no browser walked the Intelligence page.
12. **Provider history is case-scoped but global feed snapshots are deployment-wide.** Any authenticated principal can read snapshot/indicator metadata; import/activation/YARA changes are admin-only.
13. **No user accounts.** "User data export" is not applicable; case data is exported by the Phase 13 package plus the intelligence JSON.
14. **Worker mypy baseline debt remains** outside the touched Phase 14 modules.
15. **Phase 13 remains PARTIAL** (live local model and human review), independent of this implementation.

---

## 7. Files changed

**Backend source**

- `backend/src/droidtrace/db/models.py` (Intel snapshot/indicator/provider config/query/cache, YARA packs, tombstones, audit values)
- `backend/src/droidtrace/core/config.py`
- `backend/src/droidtrace/main.py`
- `backend/src/droidtrace/api/v1/__init__.py`
- `backend/src/droidtrace/api/v1/intel.py`
- `backend/src/droidtrace/api/v1/internal_worker.py`
- `backend/src/droidtrace/api/v1/retention.py`
- `backend/src/droidtrace/services/intel_crypto.py`
- `backend/src/droidtrace/services/intel_stix.py`
- `backend/src/droidtrace/services/intel_providers.py`
- `backend/src/droidtrace/services/intel_service.py`
- `backend/src/droidtrace/services/intel_yara_service.py`
- `backend/src/droidtrace/services/retention_service.py`
- `backend/src/droidtrace/services/backup_service.py`

**Migration**

- `backend/alembic/versions/a9b0c1d2e3f4_phase14_threat_intel_and_lifecycle.py`

**Worker / shared contract**

- `worker/src/droidtrace/engines/base.py`
- `worker/src/droidtrace/engines/registry.py`
- `worker/src/droidtrace/engines/adapters/yara.py`
- `worker/src/droidtrace/engines/programs/yara_runner.py`
- `worker/src/droidtrace/orchestrator/main.py`
- `worker/Dockerfile`
- `worker/pyproject.toml`, `worker/uv.lock`
- `shared/evidence-contracts/python/droidtrace_evidence/version.py`
- `shared/evidence-contracts/python/droidtrace_evidence/normalizers/yara.py`
- `shared/evidence-contracts/python/droidtrace_evidence/normalizers/__init__.py`
- generated backend/worker evidence-contract copies and schema
- `shared/api-contracts/openapi-v1.json`

**Frontend**

- `frontend/src/lib/api/types.ts`
- `frontend/src/lib/api/endpoints.ts`
- `frontend/src/lib/api/hooks.ts`
- `frontend/scripts/check-contract.mjs`
- `frontend/src/components/shell/case-tabs.tsx`
- `frontend/src/app/cases/[caseId]/intelligence/page.tsx`
- `frontend/src/app/cases/[caseId]/intelligence/page.test.tsx`

**Tests**

- `backend/tests/test_phase14_intel.py` (31)
- `backend/tests/conftest.py` (Phase 14 tables in cleanup)
- `backend/tests/test_api_contract.py` (generated contract drift)
- `backend/tests/test_exit_gate.py` and backup/retention tests (tombstone restore)
- `worker/tests/test_yara.py` (10)
- `worker/tests/test_orchestrator.py` (no-pack and active-pack paths)
- `worker/tests/test_adapters.py` (registry expectation)

**Configuration and documentation**

- `infra/.env.example`
- `infra/docker-compose.yml`
- `docs/decisions/ADR-018-offline-first-threat-intelligence.md`
- `docs/decisions/ADR-019-yara-pack-lifecycle.md`
- `docs/decisions/README.md`
- `docs/security/AUDIT_EVENT_CATALOGUE.md`
- `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`
- `docs/FEATURE_STATUS.md`
- `docs/requirements/PS02_TRACEABILITY.md`
- `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md`
- this report

---

## 8. Exit gate and acceptance checklist

### 8.1 Plan exit gate

| Gate | Status | Evidence |
|---|---|---|
| Core analysis remains functional offline | **PASS** | Snapshot import/matching is local; analysis providers are off by default; worker has no egress. Tests run with no provider. Live Compose analysis was not rerun for this phase. |
| No binary uploaded externally without consent | **PASS** | No automatic binary path exists; provider adapters accept only the canonical indicator; fake transports assert the body; consent/reference is mandatory. There is no full-binary transfer capability at all. |
| Stale and unavailable distinguishable from negative | **PASS** | Seven-state lookup vocabulary; expired cache returns `stale`; disabled/error/rate-limited distinct; expired snapshot/indicator returns `stale`; no active snapshot or no graph is `not_queried`; a miss is only post-comparison. |

### 8.2 Verification and acceptance checklist

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Core analysis works with all external providers disabled and network unavailable | **PASS** | Offline snapshots and matching require no provider; provider switches default false; worker has no egress; tests never require live network. Not a live air-gap run. |
| 2 | Hash lookup sends only the documented lookup value, not sample bytes | **PASS** | `test_provider_adapters_use_fixed_endpoints_and_bound_the_summary` asserts exact URL, auth header and form body; URLhaus asserts `host`/`url` body. |
| 3 | Full-binary transfer requires explicit consent and is audited | **N/A (stronger)** | No full-binary transfer endpoint exists; hash/indicator lookups require consent and are audited. The conditional capability was not added. |
| 4 | Offline/stale/rate-limited/failed/not-queried/no-match states remain distinct | **PASS** | `hit/miss/not_queried/disabled/stale/rate_limited/error` in service/API/UI; tests for disabled + cache, stale fallback, consent, expired snapshot, no graph; frontend stale test. |
| 5 | Deletion and retention account for cache/derived/report/backup rules | **PASS (with limitation §6.7)** | Case cascade removes cache/queries; case-owned artifacts (PDF/package) follow artifact deletion and the saved JSON report row cascades; tombstones survive; backup restore refuses tombstoned cases/artifacts; shared bytes preserved. Backups are not rewritten, only made non-restorable. |
| 6 | Provider response version/time/digest is recorded | **PASS** | Query row records provider version, search time, duration, response digest, HTTP status, cache/stale/consent flags; cache stores provider version/digest/TTL. |

### 8.3 Deliverables

| Deliverable | Status | Note |
|---|---|---|
| Provider interface + offline snapshot importer | **PASS** | Fixed adapters + bounded STIX subset importer |
| Opt-in provider clients | **PASS (live unverified)** | MalwareBazaar/URLhaus; deterministic fakes only |
| Consent/transfer audit trail and privacy policy | **PASS** | Per-lookup consent/reference; audit events; privacy/audit docs updated |
| Cache/freshness/error semantics | **PASS** | TTL, stale fallback, seven states, encrypted case cache |
| Retention/deletion and data export | **PASS (with §6.7–6.8)** | Preview/run, legal hold, tombstones, restore refusal, intelligence JSON + existing package |
| Privacy and outage tests | **PASS** | Disabled provider never contacted; missing key refuses before HTTP; no binary body; stale/outage tests |
| YARA pack storage and worker scanning | **PASS** | Admin text packs, internal delivery, `includes=False`, no-pack outcome |

---

## 9. Handoff

1. **Project closure:** Phase 13 must be closed or explicitly waived by the owner before Phase 14 can be marked PASS. This report deliberately does not reopen Phase 13's live-model or human-review gates.
2. **Live provider validation:** with an approved credential and egress, run one consented MalwareBazaar SHA-256 lookup and one URLhaus URL/domain lookup; record request/response metadata and provider schema drift. Do not send sample bytes. Add the result to this report.
3. **Live Compose validation:** rebuild API/worker with the new `yara` engine and Phase 14 settings, import a synthetic snapshot, publish/activate a synthetic YARA pack, run an analysis, and exercise preview/run against a disposable case. This would close the "not run" gaps in §4.
4. **Production secret handling:** create `INTEL_CACHE_ENCRYPTION_KEY` with `openssl rand -base64 32` and store provider keys via `_FILE` secrets, not plaintext `.env`.
5. **Backup storage policy:** decide how long pre-deletion backup bundles are retained and how they are purged; tombstone refusal prevents restore but does not erase those bytes.
6. **Future work:** general STIX/MISP import, snapshot signatures, live provider schema tests, per-case YARA packs, a scheduled retention runner and a browser E2E pass are out of scope for this phase.

The next dependency in the plan is Phase 15 (security validation/benchmarking), but it must not start before the Phase 13/14 closure decision. **Update 2026-10-23:** Phase 15 was subsequently implemented and rehearsed locally with its status recorded as PARTIAL in `docs/reports/PHASE-15-REPORT.md`. That work does not waive the Phase 13/14 gates and does not close this phase.
