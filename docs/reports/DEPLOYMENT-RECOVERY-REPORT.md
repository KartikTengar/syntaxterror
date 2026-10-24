# Hosted Deployment Recovery Report

Date: 2026-10-24
Scope: bringing the DroidTrace stack up on Vercel + Render + Supabase + Upstash
and verifying the full analyst workflow against the live services.

This report records what broke, what was changed, and what was actually observed.
It is not a production-readiness claim.

## 1. Outcome

**The deployed stack works end to end.** A live run through the Vercel frontend
created a case, uploaded an APK, verified its SHA-256, dispatched analysis, had
the Render worker execute `droidtrace-static`, persisted findings and a graph,
generated a report, built an evidence package, verified the package, downloaded
it and matched the package digest, and reloaded the case from Supabase.

One material limitation remains: **the artifact store's bytes are ephemeral**
on Render's free tier (see §5). Database and queue state are durable; byte-level
evidence survives only while the storage service stays warm and is not
redeployed.

## 2. Live verification evidence

Commands are reproducible from `docs/deployment/OPERATIONS_RUNBOOK.md`.

| Check | Command | Observed result |
|-------|---------|-----------------|
| API dependency health | `GET /api/v1/health` (public; state labels only) | `{"status":"ok","services":{"database":"healthy","redis":"healthy","artifact_store":"healthy"}}` on commit `7d37bc4` |
| Worker liveness / readiness | `GET /health/live`, `/health/ready` | `200 {"status": "ok"}` / `200 {"status": "ready"}` |
| Storage liveness | `GET /minio/health/live` | `200` |
| Unauthenticated API | `GET /api/v1/cases` with no session | `401 unauthenticated` |
| Frontend sign-in | `POST /api/session` with an analyst key | `200`, identity `drill-analyst`, roles `["admin"]` |
| Authenticated proxy | `GET /api/v1/cases` with the session cookie | `200` |
| Keep-alive | QStash delivery log for the three 10-minute GET schedules | `DELIVERED`, HTTP `200` from API (2.3 s), worker (2.3 s) and storage (0.3 s) |
| Full workflow | `python scripts/live_e2e.py --base-url https://droidtrace.vercel.app ...` | `E2E RESULT: PASS` |

End-to-end identifiers from the passing run:

```
case_id:                 540135d4-9a22-40f4-a3b3-06ac9e07d5e8
artifact_id:             78097a27-a6b0-4c85-b2e6-881e9f2b6637
artifact sha256:         ddef9a07a95048474cf18cbb7e201ba57e3d78e677d5def9c22525d7de50fd64
job_id:                  04d2a345-2d9d-4a16-b45f-6cd149b744d6
job status:              partial  (the engine declares nested_archives: 0.0)
findings:                1
graph:                   4 nodes, 4 edges
report_id:               6920dfee48334355b02e67288afb5402
package digest:          2907a543318fd91ff480376ae0f8bdd8888073985a8800e95f765c1292e5a011
package verification:    verified: true, failures: []
downloaded 25,216 bytes; recomputed SHA-256 matched the package digest
case read back from the database with the same name
```

The task outcome `partial` is correct and expected: `droidtrace-static` reports
`nested_archives: 0.0` because it does not inspect nested archives. The system
must not present that as a clean scan; it does not.

A second run used a real, intentionally vulnerable application rather than a
synthetic fixture: Damn Vulnerable Bank v1.1.0 (3,784,858 bytes, SHA-256
`76c308fac6a655a3534771777780e004feb1d91be032857768c891b2baf40ba6`). It passed
the same workflow and produced 15 findings: cleartext traffic, five exported
components without a permission, `allowBackup`, a network security config that
permits cleartext and trusts user-installed CAs, and six hardcoded URLs. Case
`3c2a47f4-21f0-454c-b45f-294633f706d9`, job
`60cae716-480e-46f1-832d-e99d5c82cc78`, report
`00a28397dc424ba18d1396baff68eeea`, package
`01a16da6ed157eb0b09c8f903ed29151`; `E2E RESULT: PASS`, package verification
passed, and the downloaded bytes matched the package digest.

## 3. Defects found and fixed

### D1. Render environment variables could not be set with the CLI

`render services update` has no `--env-var` flag, and the services had no
environment at all. The CLI stores its API key in `~/.render/cli.yaml`; the
Render REST API was used directly:

```
PUT https://api.render.com/v1/services/{serviceId}/env-vars
[{"key":"…","value":"…"}, …]
```

The body is a **bare array**; the first attempt wrapped it in
`{"envVars": [...]}` and Render answered `400`. A generated-secret file
(mode 600, outside the repository) fed a small Python client so no secret was
typed into a tracked file. Result: 27 variables on the API, 16 on the worker,
4 on the storage service.

### D2. Upstash Redis is TLS-only; the application built `redis://`

`Settings.redis_url` and `WorkerSettings.redis_url` hard-coded the `redis`
scheme. Upstash accepts only `rediss://`, so the API reported
`redis: unhealthy` while the raw queue connection failed.

Fix: `REDIS_TLS` (default `false`) in both settings, selecting `rediss` when set.
Regression test `test_redis_tls_uses_rediss_scheme`. Local Compose Redis is
unchanged. Commit `5098986`.

### D3. The worker could not serve Render's health check

Render's free plan offers web services only, so the orchestrator had to expose
an HTTP liveness surface. `worker/health_server.py` now serves `/health/live`
and `/health/ready` (the latter checks a heartbeat file younger than 90 s), runs
alongside the orchestrator, and binds `$PORT` if the platform assigns one.
Commit `5098986`.

### D4. Worker image build failed: the wrapper was created after `USER appuser`

`RUN printf … > /app/start.sh` ran as the non-root user, but `/app` is
root-owned, so the build failed with permission denied. The wrapper is now
created before the privilege drop and made `0555`; the runtime user is still
`appuser`. Commit `6c64dba`.

### D5. Vercel CLI ignored the project's Root Directory

The project has Root Directory `frontend`; running `vercel deploy` from
`frontend/` made Vercel look for `frontend/frontend` and the deploy failed.
The production deployment was rebuilt from the existing Git deployment with
`vercel redeploy <url> --environment production` after adding
`DROIDTRACE_API_URL`. `DROIDTRACE_API_KEY` was deliberately **not** added, so a
visitor must sign in with an API key. The browser bundle contains no key.

### D6. Upload returned 500 when the storage service was cold or had restarted

A live upload failed with `internal_error`, correlation
`54b4a6100d414c369d2beb7938988b2b`. The API log showed:

```
MaxRetryError: HTTPSConnectionPool(host='droidtrace-minio.onrender.com', port=443):
Max retries exceeded … (Caused by ResponseError('too many 502 error responses'))
```

Two causes: Render's proxy answers `502` while the free storage container
starts, and a restart/rescale wipes RustFS `/data`, removing the bucket. The
store then reported `artifact_store: unhealthy` even though the service answered
`/minio/health/live` after 14 s.

Fix in `MinioArtifactStore` (commit `7d37bc4`):

- a `urllib3` pool with six retries on `502/503/504`, 1.5 s backoff, 20 s
  connect timeout and 180 s read timeout;
- `_ensure_bucket()` on health checks and before small writes, recreating a
  missing bucket;
- a commit retry that recreates the bucket on `NoSuchBucket` and rewinds the
  staged stream;
- construction no longer fails when the store is cold.

Additionally, three QStash schedules now GET the API, worker and storage health
endpoints every 10 minutes so the free services do not idle out
(`docs/deployment/OPERATIONS_RUNBOOK.md` §7). The schedules were created through
the QStash REST API with `Upstash-Method: GET`; the first attempt through the
MCP helper used POST, which the health endpoints reject (`405`/`501`), and the
first REST attempt URL-encoded the destination, which QStash rejected.

### D7. An intermittent frontend test made CI red

The `rejects a modified encrypted cookie` test flipped the **last** base64url
character of the session token. That character can encode only unused padding
bits, so the decoded ciphertext was sometimes unchanged and a correctly rejected
session looked accepted. The test now flips the first payload character, which
always changes a ciphertext byte. Full frontend suite: 114/114 passing
(commit `1752ddc`). No production code changed; the test now exercises the
behaviour it claims to.

### D8. Two case sections returned 404 in production

The root `.gitignore` patterns `artifacts/` and `coverage/` also matched
`frontend/src/app/cases/[caseId]/artifacts/` and `.../coverage/`. Both page
files were untracked, so the Vercel build did not contain them and the live
routes returned 404. Fixed in `b41b4fe` by unignoring those two source
directories and adding the pages. A headless-browser pass over all eleven case
tabs returned HTTP 200 with no API failures and no rendered "page could not be
found" text. The only remaining request-level 404 was `/favicon.ico`, addressed
by adding `frontend/src/app/icon.svg`.

### D9. Vercel did not deploy pushes to main

Vercel did not create a deployment after the `b41b4fe` or `0d34648` pushes;
`vercel ls` showed no new build. The production alias was updated by running
`vercel deploy --prod` from the repository root with a temporary `.vercel`
project link, because the project's Root Directory is `frontend` and a deploy
started inside that directory fails on `frontend/frontend`. The runbook now
documents the manual procedure. Reconnecting the project's Git integration is
the durable fix.

## 4. Files and contracts changed

| File | Change |
|------|--------|
| `backend/src/droidtrace/core/config.py` | `REDIS_TLS` selects `rediss://` |
| `backend/src/droidtrace/artifact_store/minio_store.py` | retry/timeout policy, bucket re-ensure, `NoSuchBucket` recovery |
| `backend/tests/test_config.py` | TLS DSN regression test |
| `worker/src/droidtrace/config.py` | `REDIS_TLS` selects `rediss://` |
| `worker/health_server.py` | `/health/live`, `/health/ready`, `$PORT`, lint-clean |
| `worker/Dockerfile` | wrapper created before `USER appuser` |
| `scripts/live_e2e.py` | live workflow harness (API key via argument; never committed) |
| `frontend/.gitignore` | ignores `.vercel` and `.env*` created by `vercel link` |
| `frontend/src/lib/server/session.test.ts` | tamper with a significant ciphertext byte, not base64 padding |
| `docs/deployment/*`, this report | architecture, runbook, evidence |

No API schema, evidence-contract schema, database migration or worker outcome
changed. `REDIS_TLS` is additive and defaults to the previous behaviour.

## 5. Known limitations and residual risk

1. **Ephemeral artifact bytes (material).** Render's free web services have no
   persistent disk. A restart, redeploy or long idle period resets RustFS
   `/data`; stored APKs, raw engine output and generated packages disappear.
   The store recreates the bucket and the API reports healthy, but the bytes are
   gone. The runbook and architecture document say so. A durable deployment
   needs a paid Render disk, a managed S3 bucket with static credentials, or an
   equivalent store.
2. **Sleeping services.** Even with keep-alive, a QStash allowance exhaustion or
   a platform restart causes a cold start. Object-store calls retry through it;
   the first browser request may take tens of seconds.
3. **No AI, threat intelligence or dynamic capture.** The AI status route
   reports the capability as unavailable; intel uses local data only; no device
   is attached for ADB/Frida. These are pre-existing phase limitations, not
   regressions from this deployment.
4. **Version string.** `/api/v1/health` reports `version: "0.0.0"` because
   `APP_VERSION` is not set. It identifies the deployment, not the commit.
5. **Free-tier quota.** Supabase 500 MB, Upstash 256 MB and QStash's daily
   message allowance are not sized for production evidence volumes.
6. **Package signatures.** Package verification is SHA-256 content integrity
   only; `signed: false`. It does not establish who produced the package.
7. **Hosted worker isolation is weaker than local.** The Render worker has
   outbound network access to the managed Redis, API and object store, and
   Render does not enforce a read-only root filesystem. It still runs non-root,
   has no Docker socket and may only execute fixed engine programs. The local
   Compose profile (`network_mode: none`, read-only rootfs) remains the stronger
   configuration; the hosted deployment is a demo, not a production isolation
   claim.
8. **Frontend upload cap (4.5 MB).** The Vercel Function proxy rejects larger
   request bodies with `413 FUNCTION_PAYLOAD_TOO_LARGE`. The UI now enforces a
   4.4 MB limit; the API accepts up to 100 MB, so larger APKs need a direct API
   upload. A browser-to-object-store presigned upload is the durable fix.

## 6. Security review of the changes

- No secret was added to Git; the Render API key, database password, Upstash
  password and RustFS secret live only in provider configuration or mode-600
  files outside the repository.
- The frontend has no API key; sessions remain httpOnly, SameSite=strict and
  encrypted with a 64-hex secret.
- The worker runs as a non-root user and the application tree is root-owned;
  the orchestrator's scratch directory is `/tmp/droidtrace-scratch`. Render does
  **not** enforce a read-only root filesystem or block egress: the hosted worker
  must reach managed Redis, the API and the object store. The local Compose
  profile keeps `network_mode: none` and a read-only rootfs; the hosted topology
  is weaker and is labelled a demo, not a production isolation claim. The worker
  has no Docker socket.
- `REDIS_TLS` strengthens transport security for the hosted queue and leaves
  local development unchanged.
- The object-store retry policy retries only idempotent or content-addressed
  operations; a failed digest check still fails closed.

## 7. Handoff

Next work, in order:

1. Decide on durable artifact storage (paid disk vs managed S3) before calling
   the deployment a production environment.
2. Set `APP_VERSION` to a release identifier and redeploy.
3. Run the full CI suite on the final docs/script commit and record the result.
4. Keep the QStash schedules within the free allowance, or move keep-alive to a
   paid scheduler.
5. Complete the outstanding human gates (video, collaborators, submission);
   they are independent of this deployment.
