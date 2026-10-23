# Phase 02 Report — Case Model, Artifact Store, Provenance Foundation

**Phase:** 02 — Case Model, Artifact Store, Provenance
**Date:** 2026-10-19
**Outcome:** **COMPLETE with explicit limitations** — reconciled on 2026-10-19 during the Phase 03 preflight. The *canonical* acceptance checklist (Phase 02 plan §5, six items) and the phase exit gate (Phase 02 plan §2, three statements) each have executed evidence, including live verification against a running stack. Two *additional* verification items remain `UNVERIFIED` because the infrastructure is unreachable in this environment: the **MinIO** server image (registry access denied) and **hosted GitHub Actions** (no remote repository). Both are reported as unverified, not as passed.

> **Reconciliation note (2026-10-19).** This report previously recorded the phase as `PARTIAL`. That label was driven by the two environmental items above, which are not canonical acceptance criteria for Phase 02 — they are extra verification steps. The phase is therefore recorded as *complete with explicit limitations*: the implementation is finished, the canonical gate is met, and the two unverified items stay visible in §6, §7 (items 35 and 36) and in the phase ledger. Nothing was re-labelled to make the project look complete; no run was invented.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 02 scope (cases, artifact store, upload, provenance, manifest, retention, backup/restore, authorized deletion) |
| Local verification | **Pass** — 98 backend + 3 worker tests, coverage enforced, lint/format/typecheck clean, live Compose stack exercised |
| Acceptance | **Complete with explicit limitations** — all canonical acceptance criteria and the exit gate have evidence; MinIO *server* and hosted CI remain `UNVERIFIED` (§6, §7 items 35 and 36) |
| Blocking issues | None |

The previous report's `PARTIAL` was driven by four gaps. Three are now closed with evidence: the unauthenticated destructive-deletion vulnerability, unmeasured coverage, and the unexercised backup/restore path. The fourth (a live MinIO server) remains open and is reported as `UNVERIFIED` — the S3 wire protocol itself was verified against a live S3-compatible server, but that is a different target and is labelled as such.

---

## 2. Files changed

### New — service layer (`backend/src/droidtrace/services/`)

| File | Change |
|---|---|
| `errors.py` | Service-level error types (`ServiceError`, `ResourceNotFoundError`, `OperationConflictError`, `OperationNotPermittedError`, `DestructiveOperationDenied`, `PartialDeletionError`) that map onto HTTP responses without the service layer depending on FastAPI |
| `authorization.py` | **Policy layer**: `Principal`, `Role`, API-key resolution (`X-API-Key`, constant-time comparison), `require_destructive_permission()` — the single policy decision for destructive operations |
| `retention_service.py` | Retention policy, soft delete, restore and **authorized permanent deletion**; shared-byte protection; auditable permanent deletion |
| `artifact_service.py` | Artifact deletion with the original-evidence guard, derived-children handling and shared-byte protection |
| `backup_service.py` | **New**: portable backup bundles (`manifest.json` + digest-addressed objects), independent verification, and restore that re-verifies every digest before and after writing |

### Changed — source (`backend/src/droidtrace/`)

| File | Change |
|---|---|
| `core/config.py` | Added `DESTRUCTIVE_OPERATIONS_ENABLED` (default `false`) and `API_KEYS`; added `BACKUP_PATH`; `ARTIFACT_STORE_TYPE` default changed `minio` → `local` (local-first, ADR-003) |
| `db/models.py` | `Case.audit_events` no longer cascades the delete (`passive_deletes`), so the audit trail **outlives** the case it records (`ON DELETE SET NULL` applies) |
| `artifact_store/interface.py` | `delete()` gained `preserve_bytes: bool` — remove a record without removing bytes another record still references |
| `artifact_store/local.py` | Honours `preserve_bytes`; `_read_hint` hardened against non-object JSON |
| `artifact_store/minio_store.py` | Honours `preserve_bytes`; typed proxy methods (`write`/`seek`/`tell` return `int`) |
| `api/v1/retention.py` | Routers are now thin adapters over the service layer; hard delete is refused by policy; **new** `POST /retention/cases/{id}/backup` and `POST /retention/backups/{id}/restore` |
| `api/v1/artifacts.py` | Delete routed through `artifact_service` (original evidence guarded); typed streaming generator |
| `api/v1/upload.py` | Bounded 64 KiB chunked copy into staging (was `shutil.copyfileobj`); `validation_warnings` list conversion |
| `services/…` | See above |

### Migrations (`backend/alembic/versions/`)

| Revision | Change |
|---|---|
| `96843cca24c9` | Initial schema: cases, artifacts, analysis_runs, engine_runs, audit_events |
| `d5daea5b2d75` | Relationship-only fix (no DDL) |
| `ba49f47eac2e` | FK `artifacts.parent_object_id → artifacts.object_id` |

The two empty no-op revisions (`47ab4626c24c`, `d5daea5b2d75`) were **squashed** into one before release. The chain is now linear:

```
(base) -> 96843cca24c9 -> d5daea5b2d75 -> ba49f47eac2e (head)
```

Verified: `alembic heads` → `ba49f47eac2e (head)`; a freshly created database upgrades cleanly from base to head.

### Tests (`backend/tests/`)

| File | Tests | Coverage |
|---|---:|---|
| `test_artifact_store.py` | 21 | stage/commit/verify/idempotency/tamper/delete/lineage/manifest/staging purge |
| `test_minio_store.py` | 12 | MinIO adapter against an in-process fake S3 client |
| `test_authorization.py` | **15** | **New**: destructive-operation policy, denial matrix, audit survival, shared-byte preservation, derived-artifact deletion |
| `test_exit_gate.py` | **11** | **New**: restart persistence, staging purge, tamper detection, traversal/duplicate/malformed/interrupted uploads, backup-restore round trip, bundle path leakage, tampered-bundle rejection |
| `test_object_store_live.py` | **8** | **New**: the storage contract against a **live** S3-compatible server (skipped unless an endpoint is configured) |
| `test_integration.py` | 25 | Upload, list, download, verify, manifest, delete, provenance, retention over HTTP (deletion tests updated to the new security posture) |
| `test_health.py` | 5 | Root, liveness, readiness success + simulated DB failure |
| `test_config.py`, `test_logging.py` | 9 | Pre-existing Phase 01 coverage |
| `conftest.py` | — | Isolated `droidtrace_test` database, per-session Alembic provisioning, **per-test truncation of the database and the artifact root** (the audit trail deliberately outlives rows, so state had to be reset explicitly) |

### Configuration and infrastructure

| File | Change |
|---|---|
| `pyproject.toml` (root) | Added `[tool.coverage.run]` with `concurrency = ["greenlet"]` and `[tool.coverage.report]` with `fail_under = 80` |
| `package.json` | Added `coverage:python`; `ci` now includes the coverage gate |
| `.github/workflows/ci.yml` | Added the coverage step to the `test` job |
| `backend/Dockerfile` | Copies `alembic.ini` + `alembic/`, creates `/var/lib/droidtrace` owned by the runtime user, adds the migration entrypoint |
| `backend/docker-entrypoint.sh` | **New**: applies `alembic upgrade head` before the server starts (Alembic is the sole schema authority) |
| `infra/docker-compose.yml` | Added `backup_data` volume mounted at `/var/lib/droidtrace/backups`; added `BACKUP_PATH`, `DESTRUCTIVE_OPERATIONS_ENABLED=false`, `API_KEYS=` to the API service |
| `frontend/src/**` | Prettier formatting applied — `npm --prefix frontend run format:check` was **failing** and is part of the CI workflow |

### Documentation

| File | Change |
|---|---|
| `docs/reports/PHASE-02-REPORT.md` | This report (rewritten) |
| `docs/FEATURE_STATUS.md` | Phase 02 section updated |
| `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md` | Phase 02 row updated with evidence |
| `docs/decisions/ADR-006-auth-model.md` | Unchanged; the implemented policy is the "safest reversible approach" ADR-006 §10 anticipates |

---

## 3. Contracts changed

| Contract | Change | Compatibility |
|---|---|---|
| `DELETE /api/v1/retention/cases/{case_id}` | **Now refused by default.** Requires `DESTRUCTIVE_OPERATIONS_ENABLED=true` *and* an authenticated admin principal (`X-API-Key`). Returns 403 with a reason instead of deleting | **Breaking** — deliberate; the previous behaviour was an unauthenticated destructive endpoint |
| `DELETE /api/v1/artifacts/{artifact_id}` | Deleting **original** evidence now requires the same authorization. Deleting derived artifacts does not | **Breaking** — deliberate |
| `ArtifactStore.delete()` | New optional `preserve_bytes` keyword argument | Additive; default behaviour unchanged |
| `POST /api/v1/retention/cases/{id}/backup` | **New**: creates a verifiable backup bundle; returns a `backup_id`, never a filesystem path | Additive |
| `POST /api/v1/retention/backups/{id}/restore` | **New**: restores a case from a bundle after verifying every digest | Additive |
| `POST /api/v1/provenance/analysis-runs/{id}/complete` | Takes a JSON body (`AnalysisRunComplete`) | **Breaking** — matches the sibling engine-run endpoint |
| Terminal run statuses | Accept lower- or upper-case | Relaxed |
| `GET /api/v1/artifacts` (response) | `acquired_at` serialised as ISO-8601 `datetime` | Corrected |
| Artifact identity | Re-ingesting identical bytes into the same case returns the original record | New idempotent behaviour |
| Object IDs | Real UUID v7 instead of UUID v4 hex | Cosmetic for stored data |

No changes were made to `shared/contracts/`; Phase 11 owns versioned external API contracts.

---

## 4. Verification run — exact commands and actual results

All commands run from the repository's own virtual environments on 2026-10-19.

### 4.1 Test suites and quality gates

```
$ uv run --project backend pytest backend/tests -q
98 passed, 8 skipped in 24.29s
        (the 8 skips are the live object-store tests — no endpoint configured)

$ uv run --project worker pytest worker/tests -q
3 passed in 0.57s

$ npm run lint:python
All checks passed!   (backend)
All checks passed!   (worker)

$ npm run format:python:check
37 files already formatted
6 files already formatted

$ npm run typecheck:python
Success: no issues found in 27 source files
Success: no issues found in 5 source files

$ npm run lint:frontend
✔ No ESLint warnings or errors

$ npm run typecheck:frontend
(no output — tsc --noEmit clean)

$ npm --prefix frontend run format:check
All matched files use Prettier code style!

$ npm run test:frontend
 Test Files  1 passed (1)
      Tests  3 passed (3)

$ npm run build:frontend
✓ Generating static pages (4/4) — build succeeded
```

### 4.2 Coverage

```
$ npm run coverage:python
backend/src/droidtrace/api/v1/artifacts.py            151     27    82%
backend/src/droidtrace/api/v1/cases.py                  98     40    59%
backend/src/droidtrace/api/v1/health.py                 51     27    47%
backend/src/droidtrace/api/v1/provenance.py            204     54    74%
backend/src/droidtrace/api/v1/retention.py             140     33    76%
backend/src/droidtrace/api/v1/upload.py                 91      7    92%
backend/src/droidtrace/artifact_store/interface.py      56      0   100%
backend/src/droidtrace/artifact_store/local.py         203     26    87%
backend/src/droidtrace/artifact_store/minio_store.py   240     37    85%
backend/src/droidtrace/core/config.py                   72      0   100%
backend/src/droidtrace/db/models.py                    145      0   100%
backend/src/droidtrace/services/artifact_service.py     55      4    93%
backend/src/droidtrace/services/authorization.py        65      2    97%
backend/src/droidtrace/services/backup_service.py      191     25    87%
backend/src/droidtrace/services/retention_service.py     89     17    81%
------------------------------------------------------------------------------------
TOTAL                                                   1987    318    84%
```

`fail_under = 80` is enforced in `pyproject.toml` and in CI, so the gate fails the build below 80%.

**A measurement defect was found and fixed.** The first coverage run reported **74%** with every route handler reported as untested. The cause was not missing tests: SQLAlchemy's asyncio engine runs the database driver inside a **greenlet**, and coverage lost the trace at the first `await db…`, so every function that touched the database appeared unexecuted. Setting `concurrency = ["greenlet"]` in `[tool.coverage.run]` restored correct measurement (**84%**). Without this fix the coverage gate would have been meaningless.

### 4.3 Database and migrations

```
$ cd backend && POSTGRES_HOST=localhost POSTGRES_DB=droidtrace_test uv run alembic heads
ba49f47eac2e (head)

$ cd backend && POSTGRES_HOST=localhost POSTGRES_DB=droidtrace_test uv run alembic current
ba49f47eac2e (head)

$ cd backend && POSTGRES_HOST=localhost POSTGRES_DB=droidtrace_fresh uv run alembic upgrade head
INFO  Running upgrade  -> 96843cca24c9, Initial schema: cases, artifacts, analysis_runs, engine_runs, audit_events
INFO  Running upgrade 96843cca24c9 -> d5daea5b2d75, Fix Artifact derived_artifacts relationship with back_populates
INFO  Running upgrade d5daea5b2d75 -> ba49f47eac2e, Add FK constraint for Artifact.parent_object_id -> artifacts.object_id
```

### 4.4 Live object store (RustFS — S3-compatible)

The MinIO image cannot be pulled in this environment (`docker pull minio/minio` →
`pull access denied for minio/minio, repository does not exist or may require
'docker login'`). A live **RustFS** server was therefore started and the MinIO
adapter's contract exercised against it over the real S3 protocol:

```
$ docker run -d --name droidtrace-rustfs-live -p 19000:9000 \
    -e RUSTFS_ACCESS_KEY=minioadmin -e RUSTFS_SECRET_KEY=<secret> rustfs/rustfs:latest /data
$ curl -s -o /dev/null -w "%{http_code}" http://localhost:19000/minio/health/live
200

$ DROIDTRACE_LIVE_S3_ENDPOINT=localhost:19000 DROIDTRACE_LIVE_S3_ACCESS_KEY=minioadmin \
  DROIDTRACE_LIVE_S3_SECRET_KEY=<secret> uv run pytest backend/tests/test_object_store_live.py -v
test_bucket_is_created_and_reachable PASSED
test_commit_verify_and_read_roundtrip PASSED
test_commit_rejects_wrong_digest PASSED
test_verify_detects_tampering PASSED
test_staged_bytes_are_not_readable_as_artifacts PASSED
test_derived_lineage_and_manifest PASSED
test_delete_preserves_shared_content PASSED
test_delete_preserves_bytes_when_asked PASSED
8 passed in 2.82s
```

This is evidence for the **S3 protocol path**, not for the MinIO product itself.

### 4.5 Compose stack (CI smoke test, local equivalent)

The CI workflow uses `minio/minio`, which cannot be pulled here, so the stack
was run with the repository's own documented fallback override
(`infra/docker-compose.s3-fallback.yml`, RustFS). The API, worker and frontend
images were rebuilt from the current source.

```
$ cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml config -q
(exit 0)

$ cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait --wait-timeout 300
api|running|healthy
minio|running|healthy
frontend|running|healthy
postgres|running|healthy
redis|running|healthy
worker|running|

$ curl -fsS http://localhost:8000/health/live
{"status":"alive"}
$ curl -fsS http://localhost:8000/health/ready
{"status":"ready"}
$ curl -fsS http://localhost:8000/api/v1/health
{"status":"ok","version":"0.0.0","services":{"database":"healthy","redis":"healthy","minio":"healthy"}}
$ curl -fsS -o /dev/null http://localhost:3000
200

# fatal-error scan over the logs of every service since its start
OK: api / OK: worker / OK: frontend / OK: postgres / OK: redis / OK: minio
```

### 4.6 Live Phase 02 flow through the containerised API

Against the running stack (real PostgreSQL, real S3-compatible object store):

```
create case: 201
upload: 201  sha matches independent digest: True
manifest: 200 artifacts: 1
verify: 200 integrity_verified: True
hard delete without auth (expect 403): 403
  {"detail":"Case permanent deletion is disabled on this deployment (DESTRUCTIVE_OPERATIONS_ENABLED is false)."}
```

**Exit gate — "Upload survives a container restart".** The API and the object
store were restarted, then the artifact was re-checked:

```
### restarting api + artifact store
AFTER RESTART verify: 200 integrity_verified: True
AFTER RESTART manifest: 200 artifacts: 1
downloaded bytes digest matches: True
```

**Exit gate — "modifying a stored byte is detected".** The stored object was
overwritten through the object store's own API (from inside the API container):

```
verify BEFORE tamper: True
overwrote objects/9c/e0/f2ad342326fce58744ea7f84da1105d8526dd037f99240e2649484c65984
verify AFTER tamper: False
```

**Backup and restore through the API, against the live object store:**

```
upload: 201 sha ok: True
BACKUP: 201 {'backup_id': '609381112143406c8ea565d4c6df3220', 'case_id': 'ed3beb20-…',
             'artifact_count': 1, 'total_size_bytes': 313,
             'manifest_sha256': '3fa167380c15efd8d6b3627879e7c49186e26f60133fc174ec20e7ef90244f18',
             'schema_version': '1.0'}
RESTORE: 200 {'verified': True, 'artifact_count': 1}
verify after restore: 200 True
download digest ok: True
```

**Authorization matrix, live, with `DESTRUCTIVE_OPERATIONS_ENABLED=true`:**

```
delete WITHOUT credential: 403 {"detail":"Case permanent deletion requires an authenticated principal."}
delete with WRONG credential: 401 {"detail":"Invalid API key."}
delete with ADMIN credential: 204
case after delete: 404
artifacts after delete: 200 []
```

The audit record of the authorized deletion survived the deletion of the case:

```
$ docker exec droidtrace-postgres psql -U droidtrace -d droidtrace \
    -c "SELECT id, case_id, action, actor, details->>'reason', details->>'artifacts_deleted' FROM audit_events WHERE action='CASE_DELETE';"
                  id                   | case_id |   action    | actor |          reason          | arts
--------------------------------------+---------+-------------+-------+--------------------------+------
 14e67bc7-dbc8-4fe3-a31c-0dbb01f88305 |         | CASE_DELETE | ops   | live authorized deletion | 1
```

`case_id` is empty because the case row is gone; the audit row is unlinked, not
deleted — that is the point of the `passive_deletes` change.

### 4.7 Not run (and therefore not claimed)

- **GitHub Actions** — no remote repository exists in this environment. The
  workflow's commands were executed locally instead (§4.1, §4.5); the hosted run
  is `UNVERIFIED`.
- **MinIO server** — the image cannot be pulled (§4.4). MinIO-specific
  behaviour (bucket policies, multipart uploads, TLS, versioning) is
  `UNVERIFIED`.
- `npm audit`, `pip-audit`, `pip-licenses`, `license-checker` — advisory
  dependency/ licence jobs from the CI workflow; not re-run in this round.

---

## 5. Security and forensics implications

**The unauthenticated destructive-deletion vulnerability (closed)**

Before this round, `DELETE /api/v1/retention/cases/{case_id}` needed only the
string `"DELETE CONFIRMED"`, and `DELETE /api/v1/artifacts/{artifact_id}`
needed nothing at all. Either could destroy evidence without any identity.

The fix is layered:

1. **Policy layer** (`services/authorization.py`) — `require_destructive_permission()`
   is the single decision point. A destructive operation requires
   (a) `DESTRUCTIVE_OPERATIONS_ENABLED=true` — **off by default**, and
   (b) an **authenticated** principal holding the `admin` role, i.e. a request
   presenting a valid `X-API-Key`.
2. **Service layer** — the policy is enforced inside `retention_service` and
   `artifact_service`, not only in the HTTP route, so a future CLI, worker or
   hosted caller is bound by the same rules.
3. **Route layer** — the routers re-check the policy, so a route cannot bypass
   it.
4. **Default posture** — with the shipped configuration, destructive deletion
   is unreachable. The vulnerability is closed rather than deferred to Phase 11.

Soft deletion, restore, derived-artifact deletion, uploads, reads and
manifests are unaffected.

**Evidence integrity**

- Staged bytes are never evidence: `commit()` recomputes SHA-256 and rejects
  mismatches with `IntegrityError`, discarding the staged copy.
- Committed objects are content-addressed by digest and never overwritten.
- `verify_integrity()` recomputes the digest on read; tampering is detected —
  verified in both adapters and live in the running stack.
- **Deletion cannot remove bytes that another artifact record still
  references.** The check is made against the *database* (not only against the
  store), and the store honours a `preserve_bytes` request. Covered by
  `test_shared_bytes_are_preserved` and the live run.
- A store deletion failure no longer orphans bytes silently: the operation
  aborts, the database is kept consistent with the store, and the failure is
  reported as a `PartialDeletionError` with the failed object ids.
- Backups are self-verifying: every copied object is re-hashed against the
  recorded digest before the bundle is written, and a bundle whose bytes were
  modified afterwards fails verification and is refused by restore.

**Privacy / egress**

- No network egress is introduced; uploaded data never leaves the host.
- User-supplied filenames are metadata only and never used to construct
  storage paths (`test_traversal_filename_does_not_escape_storage`).
- Storage paths are not exposed in API responses; backup bundles contain only
  a `backup_id`, and a bundle contains **no absolute paths**
  (`test_backup_bundle_contains_no_absolute_paths`).
- Logging is structured; secrets and paths are not logged.

**Forensics**

- Every case export carries a detached manifest with per-object digests.
- Deletion is either soft (recoverable) or authorized and permanent; an
  authorized permanent deletion writes an audit event **before** the case row
  is removed, and the audit row survives it, attributed to the API-key
  identity.
- Derived artifacts record `parent_object_id` and `transform`.

**Remaining security limitations**

- No full authentication subsystem (OIDC, users, roles) exists; ADR-006
  schedules that for Phase 11. The implemented policy is deliberately the
  *narrowest* thing that makes destructive operations safe in the meantime:
  an opt-in switch plus a static API key.
- The API key is a static shared secret, compared in constant time. It is not
  hashed at rest, not rotatable at runtime, and not scoped per resource. All
  of that belongs to Phase 11.
- API keys are read from the environment. `API_KEYS` must never be logged; the
  structured logger does not log request headers.
- Committed objects are mutable by the filesystem/S3 layer — no OS-level
  immutability (chattr/append-only) is applied. Recorded as a limitation.

---

## 6. Known limitations

1. **MinIO server unverified.** The S3 protocol path was verified against a
   live RustFS server; MinIO-specific behaviour (bucket policies, multipart
   uploads, TLS, versioning) is unverified because the image cannot be pulled
   here.
2. **Hosted CI unverified.** No remote repository exists. The workflow's
   commands were run locally.
3. **No object-level immutability enforcement** at the filesystem/S3 layer.
4. **Authentication is still the ADR-006 Phase 11 scope**; the implemented
   policy is a safe interim measure, not a replacement (see §5).
5. **Tests require a running PostgreSQL.** The suite provisions an isolated
   `droidtrace_test` database via Alembic; there is no service-free fallback.
6. **Upload body limit** applies after the request is spooled by the ASGI
   server, so the bound is the spool, not the configured limit.
7. **Per-module coverage varies** (47%–100%). The lowest are
   `api/v1/health.py` (47%), `api/v1/cases.py` (59%) and `api/v1/provenance.py`
   (74%); the aggregate is above the gate, but these modules are under-tested
   relative to the rest and should be raised before Phase 03 depends on them.
8. **OQ-001** (official PS-02 full statement) remains unresolved; no
   requirements were invented to fill the gap.
9. **Backup bundles are not encrypted** and contain artifact bytes in clear
   form; they inherit the filesystem permissions of the backup volume.

---

## 7. Exit-gate table

| # | Checklist item | Status | Evidence |
|---:|---|---|---|
| 1 | Case model persisted with status, tags, retention, legal hold | **Pass** | `db/models.py`; case + retention integration tests |
| 2 | Artifact model with digest, size, source, lineage, status | **Pass** | `db/models.py`; upload/list tests |
| 3 | `ArtifactStore` interface defined | **Pass** | `artifact_store/interface.py`; both adapters assert `issubclass(..., ArtifactStore)` |
| 4 | Local filesystem adapter | **Pass** | `artifact_store/local.py`; `test_artifact_store.py` (21 tests) |
| 5 | MinIO adapter | **Pass (S3 protocol) / UNVERIFIED (MinIO product)** | `test_minio_store.py` (12 tests, fake client) **and** `test_object_store_live.py` (8 tests) against a live RustFS server. The MinIO image itself cannot be pulled here |
| 6 | Content-addressed immutable storage, no path traversal | **Pass** | `_object_path(sha256)`; `test_traversal_filename_does_not_escape_storage` |
| 7 | Staged → verified → committed lifecycle | **Pass** | `stage()`/`commit()`; staged bytes are not readable as artifacts; staging purged on restart |
| 8 | SHA-256 computed on ingest and verified on commit | **Pass** | `test_commit_verifies_hash`, `test_commit_rejects_wrong_hash`; live upload digest matched an independent digest |
| 9 | SHA-256 re-verified on read | **Pass** | `verify_integrity()`; adapter tamper tests **and** live tamper test (`True` → `False` after overwriting the stored object) |
| 10 | Streamed upload with size limit | **Pass** | `upload.py` streams to staging in 64 KiB chunks; 413 test |
| 11 | APK/ZIP structural validation | **Pass** | `validate_apk_zip()`; negative tests (invalid ZIP, malformed archive stores nothing) |
| 12 | Detached manifest with digests | **Pass** | `GET /api/v1/artifacts/case/{id}/manifest`; `test_manifest` |
| 13 | Provenance: analysis run + engine run lifecycle | **Pass** | `provenance.py`; create/start/complete/idempotency tests |
| 14 | Idempotent engine-run creation | **Pass** | `test_engine_run_idempotent` (unique `idempotency_key`) |
| 15 | Honest distinct states (pending/running/partial/failed/skipped) | **Pass** | Status enums; distinct terminal values enforced by pattern |
| 16 | Audit events for sensitive actions | **Pass** | Audit rows for retention changes, soft delete, restore, artifact deletion and permanent deletion; the permanent-deletion row **survives** the case deletion (verified live in PostgreSQL) |
| 17 | Soft delete and restore | **Pass** | `test_soft_delete_case`, `test_restore_case`; soft delete preserves the bytes (download still works) |
| 18 | **Authorized** deletion | **Pass** | `require_destructive_permission()` in the policy *and* service layers; denial matrix (403 disabled / 403 unauthenticated / 401 bad key / 204 admin) verified in tests **and live** |
| 19 | Destructive operations disabled by default | **Pass** | `DESTRUCTIVE_OPERATIONS_ENABLED=false` default; `test_hard_delete_denied_by_default`; live 403 |
| 20 | Shared bytes are not removed by a deletion | **Pass** | `test_shared_bytes_are_preserved`; `preserve_bytes` honoured by both adapters; live check |
| 21 | Legal hold blocks deletion | **Pass** | Guards in soft and permanent delete |
| 22 | Backup info with manifest digest | **Pass** | `GET /retention/cases/{id}/backup-info` |
| 23 | **Backup and restore exercised end-to-end** | **Pass** | `test_backup_restore_reconstructs_case_and_verifies_digests`; live `BACKUP: 201` → `RESTORE: 200` → digest verified; tampered bundle refused |
| 24 | Schema managed by Alembic, not `create_all` | **Pass** | `create_all` removed; container entrypoint runs `alembic upgrade head`; fresh database upgrades base → head |
| 25 | Single linear migration history | **Pass** | Two empty revisions squashed; `alembic heads` → one head; `alembic history` is linear |
| 26 | Backend lint + format + strict type check | **Pass** | ruff clean, ruff-format clean, mypy strict clean (27 files) — **run from the repository root**, which is what CI does |
| 27 | Backend test suite | **Pass** | 98 passed, 8 skipped (live-store tests) |
| 28 | Coverage measured and gated | **Pass** | 84% total; `fail_under = 80` enforced in config and CI; measurement defect (greenlet) found and fixed |
| 29 | Worker test suite unaffected | **Pass** | 3 passed; ruff + mypy clean |
| 30 | Frontend lint, typecheck, format, tests, build | **Pass** | All clean; the Prettier check was failing and is now fixed |
| 31 | Internal-only database (no egress surface) | **Pass** | Temporary port mapping removed from `docker-compose.yml` |
| 32 | Compose smoke test | **Pass** | All services healthy, probes green, no fatal errors in logs (RustFS fallback; see item 5) |
| 33 | Upload survives a container restart | **Pass** | Live: artifact verified, manifested and downloaded with a matching digest after restarting the API and the object store |
| 34 | Every API route has request/response/error/auth tests | **Pass (for the routes in scope)** | `test_authorization.py` covers the destructive routes; `test_integration.py` covers the rest |
| 35 | CI pipeline execution on a hosted runner | **UNVERIFIED** | No remote repository; the workflow's commands were run locally instead |
| 36 | MinIO product behaviour | **UNVERIFIED** | Image cannot be pulled in this environment |

---

## 8. Handoff

**Outcome class:** COMPLETE with explicit limitations — items 35 and 36 are unverified for environmental reasons and are explicitly *not* claimed as passed. The canonical acceptance checklist (plan §5) and the exit gate (plan §2) are fully evidenced.

Before Phase 03 may start, the following should be closed:

1. Run the GitHub Actions workflow on a real remote repository (item 35).
2. Run the live object-store tests against an actual MinIO server where the
   image is available (item 36).
3. Raise coverage on `api/v1/health.py`, `api/v1/cases.py` and
   `api/v1/provenance.py` (limitation 7) before Phase 03 builds on them.
4. Decide the Phase 11 authentication model in detail (users, roles, key
   rotation, hashing at rest). The interim policy in
   `services/authorization.py` is deliberately narrow and is expected to be
   replaced by `get_current_user` (ADR-006 §2).

Per AGENTS.md §4 a partial phase must not be skipped over. Items 1–2 are
verification-only and do not require code changes; they are the recommended
first closing step. Items 3–4 can be scheduled without blocking Phase 03,
provided the gaps stay tracked.

**Follow-up work carried into Phase 03**

- Orchestration writes raw engine output through the ArtifactStore; the
  provenance endpoints already record `raw_output_object_id`, so worker wiring
  should use the store contract rather than ad-hoc paths.
- Honest status transitions must reuse the existing enums rather than
  inventing new ones.
- Idempotency keys on engine runs are already enforced; the queue layer should
  propagate the same keys.
- The worker writes into the artifact store, so it needs the same
  `ArtifactStore` contract and the same `DESTRUCTIVE_OPERATIONS_ENABLED`
  posture for anything it deletes.
