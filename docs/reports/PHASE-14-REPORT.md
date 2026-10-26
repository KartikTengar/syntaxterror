# Phase 14 — Threat Intelligence and Data Lifecycle

- **Phase:** P14
- **Date:** 2026-10-23 (offline closure audit 2026-10-25; live-provider closure 2026-10-26)
- **Status:** **PASS** — Phase 14's implementation, offline acceptance criteria and live-provider gate have executed evidence. At the moment Phase 14 closed, Phase 13 was still **PARTIAL**; the owner explicitly waived the project phase-order dependency for Phase 14 only. Phase 13 subsequently closed **PASS** later on 2026-10-26. The conditional full-binary item is N/A because no such capability exists. The Phase 14 plan's own prerequisites (Phase 2 retention/storage and Phase 11 authorization/API/provenance) are met.

> **Later Phase 13 closure (2026-10-26).** Phase 13 subsequently closed PASS
> with a live local Ollama run and an 8/8 human review (7 compared, 6
> agreements, one disclosed mismatch; 6/7 checker agreement, not model
> accuracy). The sequencing waiver was needed only while Phase 14 closed before
> Phase 13; it is not a current blocker. References below to Phase 13 remaining
> PARTIAL are historical and are annotated where material.

> **2026-10-26 live-provider closure.** The temporary abuse.ch Auth-Key supplied
> by the owner was used in process environment variables and in the gitignored
> `backend/.env` during the live setup. It was never committed; the final
> hygiene pass removed it from `backend/.env`, set `THREAT_INTEL_ENABLED=false`
> and cleared the provider/cache values there. No key was placed in
> `infra/secrets/`, a tracked file or a log. Live MalwareBazaar and URLhaus
> calls passed, including cache write/read, stale fallback, purge, consent,
> query-history and HTTP-status checks. The running Compose API was rebuilt and
> exercised end to end over HTTP with the same key; provider rows were returned
> to disabled and the container was recreated with `THREAT_INTEL_ENABLED=false`
> and no provider/cache key after the run. The live run found and fixed two
> schema/semantics defects: URLhaus returns a flat URL record (not nested under
> `url_info`) and rejects IPv6 host lookups with `invalid_host`. IPv6 is no
> longer advertised by URLhaus, and a provider format rejection is an error,
> not a miss. Migration `c2d3e4f5a6b7` corrects existing provider rows.

> **Reconciliation note (2026-10-24).** The “no hosted CI / no Git repository”
> statements later in the report are historical; GitHub Actions now runs. The
> 2026-10-24 gate counts in this note are historical; current counts are in
> §4.1a and §4.3.

> **2026-10-25 offline closure audit.** The audit found and fixed a set of
> concrete defects that the implementation tests did not exercise: invalid URL
> ports escaped as raw `ValueError` and could abort a STIX import; IPv6 URL
> hosts and trailing-dot hosts were canonicalized differently from graph
> indicators; SHA-256 indicators could never match an artifact node because
> artifact hashes live in node attributes rather than `indicator_digest`;
> duplicate indicator values collapsed provenance non-deterministically; the
> latest graph selection lacked a tie-break; a malformed cache nonce raised a
> raw `ValueError`; cache ciphertext was not actually bound to its
> case/provider/query context; lone surrogates in YARA text raised
> `UnicodeEncodeError`; provider HTTP status was never stored despite the schema
> claim; MalwareBazaar success without a hash invented the queried hash; and
> provider bodies were fully downloaded before the size limit was checked.
> Provider availability also now includes the required cache-encryption key.
> The focused suite grew from 31 to **42 tests** at that audit. Live providers
> were subsequently verified on **2026-10-26**; see §4.3. Phase 13 was still
> PARTIAL at that point and later closed PASS on 2026-10-26; the owner's
> explicit sequencing waiver is recorded in §8.4.
- **Plan:** [`DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md)
- **Decisions:** [ADR-018](../decisions/ADR-018-offline-first-threat-intelligence.md), [ADR-019](../decisions/ADR-019-yara-pack-lifecycle.md)

---

## 1. Outcome

Phase 14 is implemented end to end:

- A bounded **offline STIX 2.1 importer** stores versioned, licensed indicator snapshots and matches them against the case's latest indicator graph without any network access.
- **MalwareBazaar** (SHA-256) and **URLhaus** (URL/domain/IPv4) lookups use fixed endpoints, send only the canonical indicator, require two deployment switches plus per-request consent and a reference, and return the full state vocabulary rather than a boolean. Both providers were exercised live on 2026-10-26.
- Provider responses are cached **per case** with AES-256-GCM and bounded TTL. A provider outage/rate limit uses the last answer as `stale`; with no cache it is `error`/`rate_limited`. Neither becomes a miss.
- **YARA packs** are versioned, admin-published rule text stored by the API. The API never imports or compiles YARA. The worker fetches the active pack through its authenticated internal channel, verifies the digest, compiles with `includes=False` in the supervised process, and scans. No active pack is stated as `unsupported_capability`, not a clean scan.
- **Retention preview/run**, legal hold, permanent deletion with durable tombstones, shared-byte preservation, tombstone-aware backup restore and a case intelligence export are implemented. Provider cache/query rows cascade with their case; case-owned artifacts (including exported PDFs/packages) follow the artifact deletion path, and the saved JSON report row cascades with the case.
- The frontend Intelligence tab exposes offline matches, snapshots, provider policy, consented lookup, query history, YARA packs, the export and lifecycle controls. Admin actions are visibly disabled with a reason when the caller lacks the role.

### 1.1 Why the phase status is PASS

Three things are true at once:

1. **Every applicable Phase 14 acceptance checkbox has executed evidence** (§8); the conditional full-binary item is N/A. Core analysis does not depend on external providers; the lookup body contains no sample bytes; the outcome states are distinct; deletion/backup rules are tested; provider metadata is recorded.
2. **Live provider calls were made and recorded.** On 2026-10-26 a temporary abuse.ch Auth-Key was supplied through process environment variables. Thirteen live tests passed against the real MalwareBazaar and URLhaus APIs, and the rebuilt Compose API was exercised over HTTP: hit, cache hit, URL/host lookup, IPv6 rejection, query history, cache purge and provider disablement. The gitignored `backend/.env` also held the key during setup; it was never committed, and the final hygiene pass removed the key and disabled threat intel in that file. The live run found and fixed URLhaus flat-response parsing and the incorrect IPv6 capability claim.
3. **At the time Phase 14 closed, Phase 13 was still PARTIAL, and the owner explicitly waived the sequencing dependency for Phase 14 on 2026-10-26.** The Phase 14 plan itself lists only Phase 2 + Phase 11 as prerequisites, both accepted. The waiver closed Phase 14 only; it did not close Phase 13, whose 8 human claim reviews were then pending. Phase 13 later closed PASS on 2026-10-26. The waiver is recorded in §8.4 and was not a claim that Phase 13 had passed.

Phase 14 is therefore **PASS** on its own plan gates and on live-provider evidence, with the then-open Phase 13 sequencing dependency explicitly waived by the owner. The report does not silently waive any gate.

---

## 2. What was built

### 2.1 Offline snapshots and matching

- `intel_stix.py` accepts a JSON STIX 2.1 `bundle` and imports only simple equality patterns:
  - `file:hashes.'SHA-256'` (also MD5/SHA-1/SHA-512),
  - `url:value`, `domain-name:value`, `ipv4-addr:value`, `ipv6-addr:value`, `email-addr:value`.
- Compound patterns (OR/AND/FOLLOWEDBY/parentheses), unsupported object types and unsupported algorithms are **skipped and counted**, with warnings. The parser never approximates a pattern it does not understand.
- The comparison digest is the Phase 9 indicator digest (`droidtrace-indicator-v1\x1f<type>\x1f<canonical>`). SDK/API code and the graph normalizer therefore agree on identity. Hosts, URLs and IP literals are canonicalized by the **same shared `droidtrace_evidence` normalizer used to build the case graph**: URL default ports and fragments are removed, domains are IDNA-normalised with one trailing dot removed, IPv6 literals keep their brackets, and hashes are lower-case. A URL whose explicit port cannot be represented (`:notaport`, `:99999`) is skipped as one malformed object with a warning, not allowed to abort the bundle.
- Import is bounded by `INTEL_SNAPSHOT_MAX_BYTES` (32 MiB) and `INTEL_SNAPSHOT_MAX_OBJECTS` (50,000), deterministic, and idempotent by bundle SHA-256. An optional `expected_sha256` becomes `checksum_verified`; otherwise `signature_status=not_provided`. No signature verification is claimed.
- One snapshot is active. Import and activation are separate; activation is admin-only, audited and transactional. The previous active snapshot is deactivated.
- A snapshot records source, source version, licence, redistribution notes, schema version, bundle digest, validity window, object/indicator/skipped counts and importer actor.
- Case matching uses the **latest graph snapshot's indicator digests and artifact SHA-256 values**, and the active snapshot. The latest graph is selected deterministically by `created_at desc, id desc`. Artifact nodes are matched through the SHA-256 in their attributes because that is where the graph stores the artifact digest; without that path a file-hash indicator could never match a real case. Duplicate indicator values keep one match per source record, ordered by digest and STIX id, so provenance does not collapse or reorder between runs. It returns:
  - `not_queried` when no snapshot is active, or when the case has no graph indicator digests (the detail says no comparison was performed);
  - `hit`/`miss` only after a comparison;
  - `stale` when the snapshot or a matched indicator is outside its validity window, with the timing reason in `detail`. Stale matches remain visible with that warning.
- A miss is explicitly documented as "the active snapshot did not contain these case indicators", not a benign verdict.

### 2.2 Fixed-endpoint providers, consent and encrypted cache

- `intel_providers.py` supports exactly two providers. Endpoints are constants; the caller cannot provide a URL, path or query template. There is no plug-in registry, no upload, no redirect following and no binary field.
- MalwareBazaar is POSTed `query=get_info&hash=<sha256>` with `Auth-Key`. URLhaus is POSTed `url=<value>` or `host=<value>`. The response summary is a fixed, bounded projection (family, tags, file type/times for MalwareBazaar; host/URL status, tags, payload hashes, blacklists for URLhaus). The full third-party document is not retained. The live 2026-10-26 run confirmed that the current URLhaus URL response is **flat** (the fields are at the top level, not under `url_info`), that blacklists use `spamhaus_dbl`/`surbl`, that payloads use `response_sha256`/`file_type`, and that host `url_count` is returned as a string; the adapter accepts both the live and legacy shapes and normalizes `url_count` to an integer.
- URLhaus accepts **URL, domain and IPv4** queries. It rejects IPv6 host literals with `query_status=invalid_host`. IPv6 is therefore not advertised in the provider configuration (migration `c2d3e4f5a6b7`), the service refuses an `ipv6` query before any HTTP call, and `invalid_host` is an error rather than a manufactured miss. A miss means the provider searched and found nothing.
- Timeouts, maximum response bytes, HTTP status handling and provider-status mapping are bounded. The response body is **streamed and counted as it arrives**; a lying `Content-Length` cannot force an over-limit body to be retained, and a body over `INTEL_PROVIDER_MAX_RESPONSE_BYTES` (1 MiB default) is refused before parsing. An unrecognised provider status is an error, not a miss. A MalwareBazaar record for a different hash is refused, and a success record with no `sha256_hash` is refused rather than back-filled with the queried value. The official MalwareBazaar documentation test hash now returns more than 100 MB because of accumulated community comments; that response is refused by the bound. The live suite therefore uses a compact, stable sample hash instead (see §4.3).
- Two deployment switches (`EXTERNAL_CALLS_ENABLED`, `THREAT_INTEL_ENABLED`), a provider enable flag, a credential and the cache-encryption key are all required. Each lookup also requires `consent=true` and a reference of 8–255 characters. Enabling a provider requires terms acceptance (`terms_version` is recorded).
- Query history stores the query **digest**, not the raw value, plus provider/version, HTTP status, duration, response digest, cache/stale flags, consent flag/reference and expiry. HTTP status is recorded from real 2xx/429/4xx responses and from provider errors.
- Cache is scoped by `(case, provider, query_type, query_value_digest)`. Ciphertext is AES-256-GCM (`v2.<nonce>.<ciphertext>`) with associated data `droidtrace-intel-cache-v2` **plus the case/provider/query/digest context**, so a token moved to another cache row fails authentication. `v1` tokens remain readable with their original format AAD until their TTL expires; the next write is `v2`. The key is a base64 32-byte deployment secret. A missing/malformed key or a malformed nonce refuses the external call instead of writing plaintext or raising a raw library error.
- A fresh cache hit is returned without a provider call and without fresh consent (nothing leaves the deployment), but it is still recorded. Once the cache expires, disabling the provider returns `stale` from that cache; disabling it with no cache returns `disabled`. Rate-limit/error uses the stale cache when one exists.
- Cache purge deletes only cache rows for the case and is audited; query history and the original evidence are untouched.

### 2.3 YARA pack lifecycle and worker integration

- `intel_yara_service.py` stores exact rule text plus name/version/source/licence/SHA-256. Creation and activation are admin-only and audited. Re-posting the same exact bytes is idempotent. Activation deactivates the previous pack atomically and handles a concurrent activation conflict.
- Rule text is bounded to 2 MiB, rejected if empty, NUL-containing, non-text or not valid UTF-8 (including lone surrogates), and otherwise stored byte-for-byte. The API never imports `yara`.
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

Eighteen new paths / nineteen operations (current full OpenAPI document: 101 paths / 110 operations):

| Group | Routes |
|---|---|
| Offline | `POST /intel/snapshots/import`, `GET /intel/snapshots`, `GET /intel/snapshots/active`, `POST /intel/snapshots/{id}/activate`, `GET /intel/snapshots/{id}/indicators` |
| Providers | `GET /intel/providers`, `PATCH /intel/providers/{provider}` |
| Case lookups | `POST /cases/{id}/intel/lookup`, `GET /cases/{id}/intel/matches`, `GET /cases/{id}/intel/queries`, `POST /cases/{id}/intel/cache/purge`, `GET /cases/{id}/intel/export` |
| YARA | `POST/GET /intel/yara/packs`, `GET /intel/yara/packs/{id}`, `POST /intel/yara/packs/{id}/activate`, `GET /internal/worker/intel/yara-pack` |
| Lifecycle | `GET /retention/preview`, `POST /retention/run` |

All case routes go through the Phase 11 authorization service. Provider/snapshot/YARA configuration is admin-only. The worker route uses the worker token, not a case principal.

The Intelligence tab (`frontend/src/app/cases/[caseId]/intelligence/page.tsx`) provides offline match display (hit/miss/not-queried/stale), snapshot import/activation, provider enablement with terms, consented lookup, query history, cache purge, YARA pack publish/activate, export and retention preview/run. Controls that need admin rights are rendered disabled with an explicit reason. The page and its 9 tests cover the separation of these states.

---

## 3. Contracts, data model and configuration

| Contract / model | Change | Compatibility |
|---|---|---|
| OpenAPI | 18 paths / 19 operations added by Phase 14; current full document **101 paths / 110 operations** after later phases | Additive; generated contract drift-tested |
| Database migration | `a9b0c1d2e3f4_phase14_threat_intel_and_lifecycle.py`; corrections `c2d3e4f5a6b7_phase14_urlhaus_ipv6_correction.py`; current repository head is `c2d3e4f5a6b7` (it follows the Phase 15 migration `b7c8d9e0f1a2`) | Additive tables/enum values; downgrade removes Phase 14 objects. The correction migration updates the URLhaus `supported_query_types`/`config_digest` in place and is reversible. |
| New tables | `intel_snapshots`, `intel_indicators`, `intel_provider_configs`, `intel_provider_queries`, `intel_provider_cache`, `yara_packs`, `data_tombstones` | New; no existing table shape changed |
| New audit values | snapshot import/activate, lookup, provider config, cache purge, export, YARA create/activate, retention pruned, tombstone | Additive enum values |
| Evidence contract | YARA raw format `droidtrace.yara/1.0` and YARA normalizer; Phase 9 indicator digest reused | Contract remains `1.0`; normalizer version `1.0.0`; generated copies in sync |
| Frontend | 67 models compared against OpenAPI in the current contract check | Additive |

Configuration added/documented in `infra/.env.example` and `infra/docker-compose.yml`:

`ANALYSIS_ENGINES`/`ANALYSIS_ENGINE_CATALOGUE` now include `yara=3.11.0`; `INTEL_SNAPSHOT_MAX_BYTES`, `INTEL_SNAPSHOT_MAX_OBJECTS`, `INTEL_PROVIDER_TIMEOUT_SECONDS`, `INTEL_PROVIDER_MAX_RESPONSE_BYTES`, `INTEL_CACHE_TTL_SECONDS`, `INTEL_CACHE_ENCRYPTION_KEY(_FILE)`, `INTEL_MALWAREBAZAAR_API_KEY(_FILE)`, `INTEL_URLHAUS_API_KEY(_FILE)`, `YARA_MAX_RULES_BYTES`. `EXTERNAL_CALLS_ENABLED` and `THREAT_INTEL_ENABLED` are environment-substitutable and default false. Safe defaults keep provider egress off and no provider credential is required for offline matching.

No existing response or table was destructively changed. `docker compose config --quiet` succeeds after the compose additions.

---

## 4. Verification actually run

### 4.1 2026-10-25 offline closure audit

All commands below were executed in this workspace on 2026-10-25. The focused suite includes the eight new test functions and three new parametrized edge cases added by the audit. No live provider call was made in that run; the live gate was executed on 2026-10-26 (§4.1a and §4.3). The counts here are historical; the current counts are in §4.1a.

| Check | Command | Actual result |
|---|---|---|
| Phase 14 backend tests | `cd backend && POSTGRES_PASSWORD=$(cat ../infra/secrets/postgres_password.txt) .venv/bin/python -m pytest tests/test_phase14_intel.py -q` | **42 passed in 19.12s** |
| Affected regression set | `cd backend && POSTGRES_PASSWORD=$(cat ../infra/secrets/postgres_password.txt) .venv/bin/python -m pytest tests/test_graph_service.py tests/test_graph_persistence.py tests/test_graph_contract.py tests/test_phase17_stix_export.py tests/test_api_contract.py tests/test_analysis_lifecycle.py tests/test_exit_gate.py -q` | **136 passed in 59.14s** |
| Backend full suite + coverage | `cd backend && POSTGRES_PASSWORD=$(cat ../infra/secrets/postgres_password.txt) .venv/bin/python -m pytest tests -q --cov=src/droidtrace --cov-report=term --cov-fail-under=80` | **1014 passed, 8 skipped, 1 warning in 534.60s; 83.08% coverage** |
| Worker full suite | `cd worker && .venv/bin/python -m pytest tests -q` | **178 passed, 1 skipped in 22.10s** |
| Frontend tests | `cd frontend && npm test -- --run` | **136 passed in 18 files** (Intelligence page: 9) |
| Frontend types | `cd frontend && npm run typecheck` | **Pass** |
| Frontend lint | `cd frontend && npm run lint` | **0 errors, 4 pre-existing `no-img-element` warnings** in `sign-in/page.tsx`, `app-shell.tsx`, `sidebar.tsx` (not Phase 14 files) |
| Frontend format | `cd frontend && npm run format:check` | **All matched files use Prettier style** |
| Contract check | `cd frontend && npm run contract:check` | **67 models compared, 0 disagreements** |
| Contrast | `cd frontend && npm run contrast:check` | **70 checks, 0 failures** |
| Frontend build | `cd frontend && npm run build` | **Compiled successfully** (Next.js 16.4.2; all 28 routes generated) |
| Backend Ruff | `cd backend && .venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests` | **All checks passed; 153 files already formatted** |
| Backend strict mypy | `uv run --project backend mypy backend/src` from repo root | **Success: no issues in 103 source files** |
| Worker Ruff | `cd worker && .venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests` | **All checks passed; 86 files already formatted** |
| Worker strict mypy | `uv run --project worker mypy --config-file worker/mypy.ini worker/src` from repo root | **Success: no issues in 72 source files** |
| Evidence contract | `cd backend && .venv/bin/python ../scripts/generate_evidence_contract.py --check` | **Copies are in sync** |
| API contract count | generated OpenAPI document | **101 paths / 110 operations** (Phase 14 subset 18/19) |
| Alembic head | `cd backend && .venv/bin/python -m alembic heads` | **`b7c8d9e0f1a2 (head)`**, single head |
| Phase 13 gate (at Phase 14 closure) | `cd backend && .venv/bin/python -m droidtrace.tools.review_claims status --packet ../docs/ai/brief-claim-review-packet-v1.json` | **8 pending, 0 reviewed, 0 unresolved** at that moment; later closed on 2026-10-26 at **0 pending, 8 reviewed, 0 unresolved** |

Environment note: the first worker and mypy invocations failed because the
checked-out `.venv` console scripts still had shebangs pointing at the
pre-rename path `/run/media/.../College & Tools/droidtrace-project`. The
shebangs were repaired in the local, uncommitted virtual environments only;
the reruns above are the actual gate results. No test was skipped, weakened or
edited to accommodate the path change.

### 4.1a 2026-10-26 live-provider closure run (current)

Executed in this workspace on 2026-10-26 with the temporary abuse.ch Auth-Key supplied by the owner. The key was passed in the process environment and the temporary Compose override. The gitignored `backend/.env` also contained it during setup; it was never committed, and the final hygiene pass removed it and set `THREAT_INTEL_ENABLED=false` with empty provider/cache values in that file. No key was placed in `infra/secrets/` or a tracked file. The temporary Compose override, admin key file and verification script were deleted after the run.

| Check | Command | Actual result |
|---|---|---|
| Phase 14 backend tests | `uv run pytest backend/tests/test_phase14_intel.py -q` | **43 passed in 37.37s** |
| Affected regression set | `uv run pytest backend/tests/test_phase14_intel.py backend/tests/test_analysis_lifecycle.py backend/tests/test_api_contract.py backend/tests/test_exit_gate.py -q` | **107 passed in 51.73s** |
| Live MalwareBazaar/URLhaus suite | `DROIDTRACE_LIVE_TI_KEY=<temporary key> uv run pytest backend/tests/test_phase14_live.py -v` | **13 passed in 29.76s** (real provider HTTP; details in §4.3) |
| Changed-file Ruff | `uv run ruff check` + `ruff format --check` on the two services, two tests and the correction migration | **All checks passed; 5 files formatted** |
| Changed-file mypy | `uv run mypy backend/src/droidtrace/services/intel_providers.py backend/src/droidtrace/services/intel_service.py backend/tests/test_phase14_live.py` | **Success: no issues in 3 source files** |
| Alembic heads | `cd backend && ... uv run alembic heads` | **`c2d3e4f5a6b7 (head)`**, single head |
| Production DB head | `SELECT version_num FROM alembic_version` after the API container recreated | **`c2d3e4f5a6b7`** |
| Live Compose API | rebuild and `up --wait api`, then HTTP calls on `localhost:8010` | **LIVE_API_RESULT=PASS**; API healthy, details in §4.3 |
| Post-hygiene rerun (after `backend/.env` sanitisation) | the two pytest commands above | **43 passed in 21.04s**; **107 passed in 50.33s** |
| Runtime restoration | container recreated with the normal three-file Compose set | `THREAT_INTEL_ENABLED=false`; provider/cache keys empty; both provider rows disabled; disposable case soft-deleted; gitignored `backend/.env` key values cleared |

### 4.2 2026-10-23 implementation run (historical)

The results in this subsection were produced on 2026-10-23 and are retained for
the implementation record. They are superseded by §4.1a for current counts. The
full backend suite was run twice because the first attempt exceeded a 10-minute
shell timeout; the successful run is the one reported. An 8-skip set is the
live object-store tests that require an endpoint, unchanged from earlier phases.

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

**Not run / not evidenced (historical section; current status in §4.3):**

- No live MalwareBazaar or URLhaus call. No provider credential exists in this environment and egress is not approved; the fake transport assertions are the provider evidence.
- No live Compose rebuild/API/worker run for Phase 14. PostgreSQL and Redis were used by the tests; the API/worker/frontend were not rebuilt. The compose configuration was validated.
- No real third-party STIX bundle outside the synthetic fixtures. A licensed feed's size, schema variations and signature scheme are unverified.
- No signature verification for snapshots (checksum-only where supplied).
- No browser end-to-end suite or screen-reader pass; Vitest/build and contrast checks only.
- At the time, full worker mypy had pre-existing baseline debt; the 2026-10-25 audit in §4.1 reports a clean 72-file worker run.
- At the time there was no hosted CI or Git repository in this workspace; the repository is now a Git checkout and GitHub Actions runs. This does not change the Phase 14 gate evidence.

### 4.3 Live-provider gate (2026-10-26) — PASS

Live verification was performed with a temporary abuse.ch Auth-Key supplied by
the owner. The key was passed through `DROIDTRACE_LIVE_TI_KEY` and the
temporary Compose override environment; it was not committed and was not placed
in `infra/secrets/` or a log. The gitignored `backend/.env` also held it during
setup; the final hygiene pass removed the key and set
`THREAT_INTEL_ENABLED=false` there. The temporary override, generated admin key
and verification script were deleted after the run.

**Direct provider suite — 13 passed in 29.76s.** These tests call
`https://bazaar.abuse.ch` and `https://urlhaus-api.abuse.ch` through the real
adapter with no mock transport:

| Live test | Result | Observed evidence |
|---|---|---|
| `test_malwarebazaar_live_hash_hit` | PASS | Real record returned for SHA-256 `04d9c053…f654f4`; family `RemcosRAT`; tags include `RAT`, `RemcosRAT` |
| `test_malwarebazaar_live_hash_miss` | PASS | A well-formed unknown SHA-256 returned `miss`, not an error |
| `test_urlhaus_live_url_hit` | PASS | Live URL `http://45.61.49.78/razor/r4z0r.mips` returned `hit`; flat response parsed; payload list bounded |
| `test_urlhaus_live_host_hit` | PASS | Live host lookup with the known IPv4 host returned `hit` and a numeric `url_count` |
| `test_urlhaus_live_ipv4_lookup` | PASS | IPv4 host lookup returned `hit`; `url_count` converted from the provider string to an integer |
| `test_urlhaus_ipv6_rejected_before_http` | PASS | IPv6 is refused locally with `does not support query type`; the transport is never called |
| `test_full_lookup_flow_cache_write_read` | PASS | First lookup contacted the provider; the second returned the encrypted cache row with `cache_hit=true` and no consent |
| `test_stale_fallback_when_provider_disabled` | PASS | Disabling the provider after a cached hit returned `stale`, with the “Showing the last cached answer.” detail |
| `test_cache_purge` | PASS | Case-scoped cache rows were deleted; the purge count matched |
| `test_unsupported_query_type_rejected` | PASS | A type absent from `supported_query_types` was refused before HTTP |
| `test_query_history_does_not_reveal_raw_value` | PASS | History exposed only the query digest, not the raw indicator |
| `test_consent_required_before_external_call` | PASS | No consent meant no provider request |
| `test_cache_encryption_key_required` | PASS | A missing cache key refused the lookup before egress |

The run surfaced two real defects that the mock fixtures had encoded
incorrectly, and both were fixed before the final pass:

1. **URLhaus URL responses are flat.** The live response places `url`,
   `url_status`, `host`, `threat`, `blacklists` and `payloads` at the top level,
   not under `url_info`. The adapter now accepts the live shape and the legacy
   nested shape.
2. **URLhaus rejects IPv6.** `/v1/host/` answers `query_status=invalid_host` for
   IPv6 literals. `invalid_host` is a provider-format rejection, not a negative
   search result, so it is now an error. URLhaus advertises `url`, `domain` and
   `ipv4` only; the service refuses `ipv6` before HTTP. Migration
   `c2d3e4f5a6b7` corrects existing rows and recomputes the configuration
   digest.

The official MalwareBazaar documentation sample hash was not used for the live
hit test: its current record carries more than 100 MB of accumulated comments
and is correctly refused by the 1 MiB response bound. The compact RemcosRAT
sample above exercises the same live path within the bound.

**Live Compose API — end-to-end HTTP, `LIVE_API_RESULT=PASS`.** The API image was
rebuilt from the fixed source and recreated with the temporary provider key,
cache key and an admin API key. All requests below went to
`http://localhost:8010/api/v1`:

| Step | HTTP/result | Observed evidence |
|---|---|---|
| Provider list | 200 | Both providers disabled before the run, with correct query types and `credential_configured=true` |
| Enable MalwareBazaar and URLhaus | 200 | `enabled=true`, `available=true` for both |
| Create disposable case | 201 | Temporary case; soft-deleted at the end |
| MalwareBazaar SHA-256 hit | 200 | `status=hit`, `cache_hit=false`, `stale=false`, family `RemcosRAT` |
| Repeat lookup without consent | 200 | `status=hit`, `cache_hit=true`, `stale=false`, same summary; no provider call |
| URLhaus URL hit | 200 | `status=hit`; host `45.61.49.78`; payload count 1; blacklists projected |
| URLhaus IPv4 host hit | 200 | `status=hit`; `url_count=9` (integer); bounded URL list and `urlhaus_reference` |
| URLhaus IPv6 lookup | **400** | `"Provider 'urlhaus' does not support query type 'ipv6'"`; no query row, no HTTP call |
| Query history | 200 | 4 rows; provider/type/status/HTTP status/cache/stale/consent/digest recorded |
| Cache purge | 200 | `purged=3` |
| Disable both providers | 200 | `enabled=false` for both |
| Soft-delete disposable case | **204** | Case archived, not permanently destroyed |

**Runtime restoration.** After the run the API container was recreated with the
normal three-file Compose set (no temporary override). It reports
`THREAT_INTEL_ENABLED=false`, `EXTERNAL_CALLS_ENABLED=true` (the pre-existing
local default), no cache-encryption key and no provider keys in the container.
The gitignored `backend/.env` was sanitized the same day: provider/cache values
are empty and `THREAT_INTEL_ENABLED=false`. Both provider rows are disabled,
the disposable case is soft-deleted and the production database head is
`c2d3e4f5a6b7`.

**Phase 13 dependency at Phase 14 closure.** The authoritative packet then
reported **8 pending, 0 reviewed, 0 unresolved**. Phase 13 later closed PASS on
2026-10-26 after the local-model and human-review evidence in
`PHASE-13-REPORT.md` §12.
The owner explicitly waived the phase-order dependency for Phase 14 on
2026-10-26 (§8.4). No synthetic reviewer, AI judgment or status edit was
introduced into the Phase 13 packet.

---

## 5. Security and forensics

| Property | Evidence |
|---|---|
| No binary egress | Provider adapters accept only a canonical indicator and credential; fake transports assert the exact form body. There is no code path that uploads APK/DEX/trace/report bytes. |
| Offline-first | Snapshot import is an operator upload; matching reads PostgreSQL/graph rows; no feed fetch or provider call is made by analysis. |
| Egress gating | Both deployment switches, provider enablement, credential, cache key and per-request consent/reference are checked before the request. Provider endpoints are constants, redirects are disabled, and caller input cannot change the URL. |
| Consent audit | Every lookup writes query metadata and an `intel_lookup` event with the query digest, provider, status and consent flag; the consent reference is on the query row. |
| Cache confidentiality | AES-256-GCM `v2`, case-scoped and context-bound AAD (case ID, provider, query type, digest); missing/malformed key refuses the call; tests assert the plaintext digest and family are absent from ciphertext and that a token moved to another context fails authentication. Legacy `v1` rows remain readable until expiry. |
| Provider metadata | Query rows record provider/version, search time, duration, response digest, cache/stale/consent flags, and the actual HTTP status for 2xx, 429 and error responses. |
| Existence privacy | Cache is never shared across cases; a second case gets no cache and must consent. Query history/export omit raw lookup values. |
| Snapshot integrity | Bundle SHA-256, bounded parser, idempotent import, explicit activation, stored licence/source/version, optional checksum verification. No signature claim. URL/domain/IP identity is shared with the graph normalizer; malformed URL ports skip one object rather than aborting the import. |
| Hash provenance | Artifact SHA-256 values are read from graph artifact attributes and matched with the same `artifact_hash` indicator digest as STIX; each match cites its node and STIX record. Duplicate values produce deterministically ordered provenance. |
| YARA isolation | API stores text only and rejects invalid UTF-8/surrogates; worker compiles in the supervised process with includes disabled; pack/artifact digests verified; scratch removed. |
| Honest states | `hit`, `miss`, `not_queried`, `disabled`, `stale`, `rate_limited`, `error`; expired snapshot/indicator is stale; no active YARA pack is `unsupported_capability`; no failure becomes a clean scan. |
| Authorization | Case routes use ownership+role; snapshot/provider/YARA admin operations require admin; worker pack route requires the worker token; cross-case cache/history inaccessible. |
| Deletion integrity | Legal hold blocks deletion; tombstones survive the case; shared bytes are preserved; backup restore refuses tombstoned cases/artifacts; events are append-only. |
| Export minimization | Intelligence export contains digests and licences, not raw lookup values or cache ciphertext. Existing packages are digest-verified and unsigned by ADR-017. |
| Input bounds | 32 MiB/50k object snapshots, 1 MiB provider responses **streamed and aborted while reading**, 2 MiB rule packs, 2048-char queried values, 1,000 YARA matches, 50 strings, 20 instances. |

---

## 6. Known limitations

1. **Live provider verification is a point-in-time sample.** MalwareBazaar and URLhaus were exercised live on 2026-10-26 (13 tests plus a rebuilt-API HTTP walkthrough). Provider schema drift, long-run rate-limit behaviour and credential revocation are not continuously monitored; the live suite is opt-in and skips without `DROIDTRACE_LIVE_TI_KEY`. Mock transports remain the default offline evidence.
2. **STIX subset only.** Only six equality patterns are imported; compound patterns and unknown objects are skipped with warnings. The importer does not implement general STIX 2.1, MISP or TAXII.
3. **No snapshot signature verification.** `expected_sha256` is a checksum, not an authenticity proof; `signature_status` is `not_provided` or `checksum_verified`.
4. **Provider summaries only.** The full third-party record is not stored, so an analyst cannot inspect every provider field. The summary digest preserves integrity of what was retained.
5. **Live provider path is synchronous.** A lookup waits up to the configured timeout. This does not block local analysis because lookups are separate user actions, but it is not a background enrichment queue.
6. **Cache key rotation invalidates cache rows.** There is no re-encryption migration; missing/malformed keys refuse calls. `v2` tokens are context-bound and cannot be moved between cache rows; legacy `v1` tokens remain readable with their original format AAD until their TTL expires.
7. **Backups are not rewritten by retention.** A pre-deletion backup remains on backup storage, but its restore is refused by the tombstone check. An operator must purge backup storage under the deployment's own policy; downloaded/exported copies cannot be recalled.
8. **Retention has no built-in scheduler.** Preview/run are explicit admin routes; scheduling is deployment tooling. There is no automatic nightly job in the repository.
9. **YARA packs are global.** No per-case or per-profile pack selection; one active pack applies to all tasks. The API validates text shape, not YARA semantics; a bad pack fails in the worker.
10. **No full-binary provider transfer.** This release implements the safer hash/indicator-only path and no full-file submission route. The plan's conditional full-binary requirement is therefore not applicable; there is no consent UI for a capability that does not exist.
11. **No browser E2E for this closure.** The rebuilt Compose API was exercised end to end over HTTP on 2026-10-26, but no browser walked the Intelligence page in that run; frontend evidence remains the Vitest/typecheck/build/contrast gates in §4.1.
12. **Provider history is case-scoped but global feed snapshots are deployment-wide.** Any authenticated principal can read snapshot/indicator metadata; import/activation/YARA changes are admin-only.
13. **No user accounts.** "User data export" is not applicable; case data is exported by the Phase 13 package plus the intelligence JSON.
14. **Hash matching is SHA-256 only for artifact nodes.** STIX MD5/SHA-1/SHA-512 indicators are imported and can match a graph node whose digest was built for that type, but the current graph artifact nodes expose only SHA-256, so those algorithms cannot match an artifact node. Email indicators are imported but the graph currently has no email indicator producer; only SHA-256 can match artifact nodes through the artifact-attribute path.
15. **Worker mypy is clean in the current audit.** The historical baseline debt noted in earlier reports no longer blocks the 72-file strict run; this does not imply that every third-party library has complete stubs.
16. **Phase 13 was PARTIAL at Phase 14 closure** (live local model and 8 human claim reviews were then open), independent of this implementation. The owner explicitly waived the phase-order dependency for Phase 14 only. Phase 13 later closed PASS on 2026-10-26; the waiver did not close it, but it is no longer a blocker.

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
- `backend/alembic/versions/c2d3e4f5a6b7_phase14_urlhaus_ipv6_correction.py` (live-run correction; follows the Phase 15 migration and is the current head)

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

- `backend/tests/test_phase14_intel.py` (43)
- `backend/tests/test_phase14_live.py` (13 opt-in live tests; skipped unless `DROIDTRACE_LIVE_TI_KEY` is set)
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
| 2 | Hash lookup sends only the documented lookup value, not sample bytes | **PASS** | `test_provider_adapters_use_fixed_endpoints_and_bound_the_summary` asserts exact URL, auth header and form body; URLhaus asserts `host`/`url` body. The live suite on 2026-10-26 confirmed the same fixed endpoints and form bodies against the real APIs, and the rebuilt API ran consented MB/URLhaus lookups (§4.3). The response is streamed and bounded at 1 MiB, including a test where `Content-Length` lies. There is no file/multipart field. |
| 3 | Full-binary transfer requires explicit consent and is audited | **N/A (stronger)** | No full-binary transfer endpoint exists; hash/indicator lookups require consent and are audited. The conditional capability was not added. |
| 4 | Offline/stale/rate-limited/failed/not-queried/no-match states remain distinct | **PASS** | `hit/miss/not_queried/disabled/stale/rate_limited/error` in service/API/UI; tests for disabled + cache, stale fallback, consent, expired snapshot, no graph, rate-limit (not a miss), artifact-hash hit and deterministic duplicate provenance; frontend stale test. |
| 5 | Deletion and retention account for cache/derived/report/backup rules | **PASS (with limitation §6.7)** | Case cascade removes cache/queries; case-owned artifacts (PDF/package) follow artifact deletion and the saved JSON report row cascades; tombstones survive; backup restore refuses tombstoned cases/artifacts; shared bytes preserved. Backups are not rewritten, only made non-restorable. |
| 6 | Provider response version/time/digest is recorded | **PASS** | Query row records provider version, search time, duration, response digest, HTTP status, cache/stale/consent flags; tests assert HTTP 200 on a hit and HTTP 429 on a rate-limited row; cache stores provider version/digest/TTL. |

### 8.3 Deliverables

| Deliverable | Status | Note |
|---|---|---|
| Provider interface + offline snapshot importer | **PASS** | Fixed adapters + bounded STIX subset importer |
| Opt-in provider clients | **PASS** | MalwareBazaar/URLhaus fixed adapters; 13 live tests and a rebuilt-API HTTP walkthrough passed on 2026-10-26 (§4.3) |
| Consent/transfer audit trail and privacy policy | **PASS** | Per-lookup consent/reference; audit events; privacy/audit docs updated |
| Cache/freshness/error semantics | **PASS** | TTL, stale fallback, seven states, encrypted case cache |
| Retention/deletion and data export | **PASS (with §6.7–6.8)** | Preview/run, legal hold, tombstones, restore refusal, intelligence JSON + existing package |
| Privacy and outage tests | **PASS** | Disabled provider never contacted; missing key refuses before HTTP; no binary body; stale/outage tests |
| YARA pack storage and worker scanning | **PASS** | Admin text packs, internal delivery, `includes=False`, no-pack outcome |

### 8.4 Closure gates and owner waiver (2026-10-26)

| Gate | Status | Evidence / decision |
|---|---|---|
| Live provider verification | **PASS** | 13 live MalwareBazaar/URLhaus tests and a rebuilt-Compose HTTP run: hit, cache hit, URL/IPv4 host hit, IPv6 refusal, history, purge, disablement (§4.3). The key was never committed; it was removed from the gitignored `backend/.env` and the container/process environment, and threat intel was disabled there. |
| Phase 13 sequencing at Phase 14 closure | **WAIVED BY OWNER; PHASE 13 LATER CLOSED PASS** | On 2026-10-26 the owner explicitly chose “Waive Phase 13, mark Phase 14 PASS.” At that moment the Phase 13 packet reported 8 pending, 0 reviewed, 0 unresolved; the waiver applied only to Phase 14 sequencing. Phase 13 later closed PASS on 2026-10-26 after its own evidence was recorded. |
| Live Compose/build walkthrough | **PASS (API); browser E2E not run** | API image rebuilt from the fixed source and recreated; all Phase 14 HTTP steps passed. No browser walked the Intelligence page in this closure. |
| Full-binary consent flow | **N/A** | No full-binary transfer capability exists; adding and auditing one is explicit future work, not a hidden implementation. |

Phase 14 is **PASS** on its plan gates and live-provider evidence. At closure,
the only project-level gate not satisfied by evidence was the Phase 13
sequencing rule, which the owner explicitly waived for this phase. Phase 13
later closed PASS on 2026-10-26; that later closure does not change this
report's evidence or its waiver record.

---

## 9. Handoff

1. **Phase 14 is closed PASS.** The implementation, offline acceptance criteria, and live provider gate have executed evidence. The project-level Phase 13 sequencing dependency was explicitly waived by the owner on 2026-10-26.
2. **Phase 13 later closed PASS (2026-10-26).** At Phase 14 closure its authoritative packet had 8 pending, 0 reviewed and 0 unresolved human claim reviews, and its live local-model gate was open. Both were closed later the same day: local Ollama passed health/brief/assessment with a no-fallback control, and all 8 records were reviewed and evaluated. The Phase 14 waiver does not transfer to any later phase, but the Phase 13 gate is now satisfied.
3. **Production provider configuration:** enable per deployment with both switches, a provider credential supplied via `*_FILE` Docker secrets (not a plaintext `.env`), and `INTEL_CACHE_ENCRYPTION_KEY` generated with `openssl rand -base64 32`. The checked-in runtime defaults remain off with no keys.
4. **Re-running the live suite:** `DROIDTRACE_LIVE_TI_KEY=<key> uv run pytest backend/tests/test_phase14_live.py -v`. It is skipped without the variable and must never be committed with a key.
5. **Backup storage policy:** decide how long pre-deletion backup bundles are retained and how they are purged; tombstone refusal prevents restore but does not erase those bytes.
6. **Future work:** general STIX/MISP import, snapshot signatures, per-case YARA packs, a scheduled retention runner and a browser E2E pass remain out of scope for this phase.

**Next dependency.** Phase 15 (security validation/benchmarking) was implemented and rehearsed locally with its status recorded as PARTIAL in `docs/reports/PHASE-15-REPORT.md`. Phase 13 and Phase 14 both closed PASS on 2026-10-26, so Phase 15's predecessor gate is satisfied; its own closure decision remains separate. Phase 16/17 and later work remain governed by the project phase-order rule.
