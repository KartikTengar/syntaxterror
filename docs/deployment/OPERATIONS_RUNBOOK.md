# DroidTrace Hosted Operations Runbook

Operational procedures for the deployment described in
`docs/deployment/DEPLOYMENT_ARCHITECTURE.md`. Commands are written for a
workstation with `curl`, `gh`, the Render CLI, the Vercel CLI and `uv`.

Never paste production secrets into a shell that records history, a commit, a
report or a chat. The commands below read secrets from the provider dashboard or
a mode-600 local file.

## 1. Health and identity checks

```bash
# API: liveness and dependency health. Both are public by design; the
# dependency summary exposes state labels and the version, never case data.
curl -fsS https://droidtrace-api.onrender.com/health/live
curl -fsS https://droidtrace-api.onrender.com/api/v1/health

# Worker: liveness and readiness (heartbeat file younger than 90 s)
curl -fsS https://droidtrace-worker.onrender.com/health/live
curl -fsS https://droidtrace-worker.onrender.com/health/ready

# Artifact store
curl -fsS https://droidtrace-minio.onrender.com/minio/health/live
```

Expected API dependency health:

```json
{"status":"ok","services":{"database":"healthy","redis":"healthy","artifact_store":"healthy"}}
```

`artifact_store` is `healthy` when the bucket exists; the adapter creates it if
the storage service came back with an empty volume. A healthy store does **not**
mean earlier objects survived a restart (see the durability table).

`/api/v1/health` requires no credential: it answers operator/UI readiness
questions with state labels and the service version only. If a policy requires
dependency states to be private, gate this path at the reverse proxy; keep
`/health/live` reachable so the platform probe keeps working.

## 2. Analyst sign-in smoke test

```bash
# 401 without a session is the expected, safe answer
curl -s -o /dev/null -w '%{http_code}\n' https://droidtrace.vercel.app/api/v1/cases

# Sign in with an analyst key; the cookie stays on the server
curl -s -c /tmp/dt.cookies -X POST https://droidtrace.vercel.app/api/session \
  -H 'Content-Type: application/json' \
  --data "{\"apiKey\":\"$DROIDTRACE_API_KEY\"}"

curl -s -b /tmp/dt.cookies https://droidtrace.vercel.app/api/v1/cases
```

The deployment intentionally has no frontend-side API key, so an
unauthenticated browser must see the sign-in page rather than a case list.

## 3. Full end-to-end verification

`scripts/live_e2e.py` exercises the live analyst path: sign-in, case creation,
artifact upload, digest verification, analysis dispatch, worker execution,
findings, graph, report generation, evidence-package build, package verification,
download-digest comparison and case reload.

```bash
uv run --project backend python scripts/live_e2e.py \
  --base-url https://droidtrace.vercel.app \
  --api-key "$DROIDTRACE_API_KEY" \
  --apk tests/fixtures/phase15/minimal-benign.apk
```

Exit code `0` and `E2E RESULT: PASS` mean every assertion passed. Keep the
printed summary as evidence; it contains identifiers and digests, not secrets.

Notes:

- `droidtrace-static` declares `nested_archives: 0.0` because it does not look
  inside nested archives. Its tasks therefore end `partial` by design. The
  job-level outcome `partial` is a valid terminal state with declared coverage
  gaps, not a failure and not a clean result.
- The first request after an idle period can take tens of seconds while Render
  starts the container. The client timeout is 120 s; the object-store client
  retries `502/503/504` with backoff for up to ~3 minutes.
- The frontend proxy is a Vercel Function. Vercel caps a Function request body
  at 4.5 MB, so the UI enforces a 4.4 MB upload limit. The API itself accepts
  up to `MAX_UPLOAD_SIZE` (100 MB). Larger APKs must be uploaded directly to
  the API with `X-API-Key`, or analysed with
  `scripts/live_e2e.py --base-url https://droidtrace-api.onrender.com`.

## 4. Deploying

| Change | Mechanism |
|--------|-----------|
| `backend/**` | Push to `main`; Render rebuilds `droidtrace-api` (root directory `backend`) |
| `worker/**` | Push to `main`; Render rebuilds `droidtrace-worker` (root directory `worker`) |
| `infra/**` (storage) | Push to `main`; Render rebuilds `droidtrace-minio` (root directory `infra`) |
| `frontend/**` | Manual production deploy from the repository root; see below (the project's Git integration is not active) |
| Environment variable only | Update it in the Render/Vercel dashboard and redeploy the affected service |

Render deploys after the CI checks on `main`; a build failure leaves the previous
deploy live. Verify with §1 after every deploy.

Manual redeploy:

```bash
render deploys create srv-dbe57ri9lscs73a0tt40 --confirm   # API
render deploys create srv-dbe59ifb9u1s73c7lq80 --confirm   # worker
render deploys create srv-dbe594rncjis73e73730 --confirm   # storage

# Vercel: deploy the current checkout. The project Root Directory is
# `frontend`, so the project link has to be at the repository root; deploying
# from inside `frontend` makes Vercel look for `frontend/frontend` and fail.
mkdir -p .vercel
cp frontend/.vercel/project.json .vercel/project.json
vercel deploy --prod --yes --archive=tgz
rm -rf .vercel
```

`vercel redeploy <production-deployment-url>` rebuilds an existing deployment;
it does **not** pick up a new commit. Reconnecting the project's Git integration
is the durable fix for automatic frontend deploys.

Roll back by deploying the previous commit with
`render deploys create <service-id> --commit <sha> --confirm`, or by reverting
the change on `main` and pushing. Database migrations are forward-only; take a
Supabase backup before a schema-changing deploy.

## 5. Logs and diagnosis

```bash
render logs --resources srv-dbe57ri9lscs73a0tt40 --limit 300 --output json | tail
render logs --resources srv-dbe59ifb9u1s73c7lq80 --limit 300 --output json | tail
```

Every API error response carries a `correlation_id`. Search the API logs for it
to find the stack trace:

```bash
render logs --resources srv-dbe57ri9lscs73a0tt40 --limit 2000 --output json \
  | grep <correlation-id>
```

Upstash console (through the Upstash MCP tools or https://console.upstash.com):
inspect queue keys, leases, and the database's TLS/eviction settings. Eviction
must stay **off**: this database is a job queue, and evicting a lease loses work.

## 6. Secret rotation

| Secret | Where to rotate | Follow-up |
|--------|-----------------|-----------|
| Analyst/viewer API keys | Regenerate and update `API_KEYS` + `API_KEY_ROLES` on the API | Active sessions keep working until they expire; remove the old key only after clients migrate |
| `WORKER_API_TOKEN` | Update on API **and** worker in one change window | Internal worker routes fail closed while the values differ |
| `METRICS_TOKEN` | Update on the API | Scrapers must use the new bearer token |
| `SECRET_KEY` | Update on the API | Invalidates signed material that uses it; verify sessions afterwards |
| Supabase password | Supabase dashboard → Database → Reset password | URL-encode the new password in `POSTGRES_PASSWORD`; redeploy the API |
| Upstash password | Upstash console → Reset password | Update `REDIS_PASSWORD` on API and worker; TLS stays on |
| RustFS credentials | Update `RUSTFS_*` on storage and `MINIO_*` on API and worker | Objects survive a credential change if the volume survived; recreate the bucket only if the store reset |

After any rotation run §1 and §3.

## 7. Keep-alive

Free Render web services sleep after ~15 minutes without traffic, which also
wipes the storage volume. Three Upstash QStash schedules ping every 10 minutes
with **GET** (the health endpoints answer `405`/`501` to POST):

| Target | Cron | Method | Schedule ID |
|--------|------|--------|-------------|
| RustFS `/minio/health/live` | `*/10 * * * *` | GET | `scd_53ThbUFvS2TdBasCQ1u2pAfsKxWB` |
| API `/health/live` | `*/10 * * * *` | GET | `scd_6EyxgkbtDTYh2tDxKbZgPeDqD1dp` |
| Worker `/health/live` | `*/10 * * * *` | GET | `scd_6cRYf1knB6PKU3zdkbiJMemJYLK8` |

They live on the `us-east-1` QStash user; the global `qstash.upstash.io` host
routes to the account's default region and returned `404` for these IDs. Create
a schedule with the REST API and the `Upstash-Method: GET` header, or with the
Upstash MCP `qstash_manage_schedule` tool (which sends POST — only use it for
POST-accepting destinations).

QStash's free tier has a daily message allowance; three 10-minute schedules use
432 deliveries/day. A destination that is still starting returns `502`, which
QStash retries and counts as additional messages. If the allowance is exhausted,
the schedules pause until the next day and the services sleep.

## 8. Common incidents

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| Upload returns `500` with `MaxRetryError`/`502` | Storage cold start longer than the retry budget | Re-run the upload; check §1; keep-alive should prevent recurrence |
| Upload returns `413 FUNCTION_PAYLOAD_TOO_LARGE` | Vercel Function request-body cap (4.5 MB) | Upload directly to the API (100 MB limit) or use the API E2E; the UI pre-checks 4.4 MB |
| `artifact_store: unhealthy` | RustFS asleep or bucket missing | Wake the storage URL, then re-check; the API recreates the bucket |
| Job stays `queued` | Worker asleep or Redis unreachable | Open the worker health URL to wake it; check `redis` in §1 |
| Job ends `partial` | Engine declared a coverage gap (expected for `droidtrace-static`) | Read the task coverage; do not present it as a clean scan |
| Sign-in returns `invalid_credential` | Key not in `API_KEYS` or wrong environment | Check the API key list; rotate through the dashboard |
| Vercel sign-in returns `service_unavailable` | `DROIDTRACE_API_URL` missing or API down | Check the Vercel env and §1 |
| Artifacts missing after a deploy | Free-tier storage volume was reset | Re-upload the evidence; record the loss; see the durability table |

## 9. Test-data hygiene

Live E2E runs create real cases. Delete them once the evidence has been
captured (the API soft-deletes and records an audit event):

```bash
curl -X DELETE -H "X-API-Key: $DROIDTRACE_API_KEY" \
  https://droidtrace-api.onrender.com/api/v1/cases/<case-id>
```

Never delete cases you did not create. The deployment shares the Supabase
project with no other workload, but the rule is the same.
