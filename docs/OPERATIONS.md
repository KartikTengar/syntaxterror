# DroidTrace Operations Guide

Phase 16 deliverable. This document describes how a trained operator runs,
observes, backs up and recovers a DroidTrace deployment. Markers through
the text state how each specific claim was established:

- **[executed @2026-10-23]** — the command was run in the recorded
  environment and its output is an artifact listed in
  `PHASE-16-REPORT.md` (paths under `/tmp/opencode/droidtrace-mon/`).
- **[by inspection]** — verified by reading the referenced source/config,
  not by executing it here.
- **PENDING** — the step exists but has not run yet; do not trust it until
  the phase report shows its verdict.

The monitoring profile and the scheduled-backup units are *opt-in*
artifacts. DroidTrace's default (dev and hosted) remains the seven-service
stack plus the two monitoring containers only when explicitly started.

## 1. Deployment topology (hosted profile)

Services (per `infra/docker-compose.yml` + `docker-compose.hosted.yml`):

| Service | Image/pin | Network | Host ports |
|---|---|---|---|
| postgres | pinned image, secrets-mounted | internal | none |
| redis | pinned image, + password secret | internal | none |
| minio | rustfs/S3 fallback overlay | internal | none |
| api | local build (`infra/` compose) | internal + frontend | only via proxy |
| worker | local build | internal | none |
| frontend | local build | internal + frontend | only via proxy |
| proxy (caddy) | caddy:2.8.4-alpine | frontend | 127.0.0.1 TLS in |
| prometheus (monitoring profile) | prom/prometheus:v3.11.3 | internal | none by default |
| grafana (monitoring profile) | grafana/grafana:11.6.9-security-01 | internal | none by default |

The only ingress to the whole stack is the caddy proxy; `/api/v1/internal/*`
returns **404** at the proxy edge. **[by inspection of
`infra/hosted/Caddyfile.local`; the proxy-level 404 also exercised live in
the Phase 16 first-slice probes]**

## 2. Monitoring profile (optional, `infra/docker-compose.monitoring.yml`)

Design decisions and their reasons:

1. **Scrape is authenticated with the same secret the API reads.**
   `prometheus.yml` uses `authorization.credentials_file:
   /run/secrets/metrics_token`; the monitoring file also mounts that secret
   into `api` and sets `METRICS_TOKEN_FILE=/run/secrets/metrics_token`
   (core/config.py resolves `_FILE` first). One file = one source of truth;
   the value never appears in compose YAML, dashboards, logs or argv.
2. **Zero egress preserved.** Prometheus and Grafana join the internal
   (egress-less) network only; `internal: true` blocks internet access.
3. **No public UI.** Neither container publishes a host port by default.
   `docker-compose.monitoring.local.yml` binds Prometheus UI to
   `127.0.0.1:9091` and Grafana to `127.0.0.1:3001` for a local console.
   **[executed @2026-10-23: the drill stack bound 19091/13001 because 3001 was
   already taken on the host; both answered over loopback.]** Docker does not
   apply published ports when a container is attached only to an
   `internal: true` network (observed live: `HostConfig.PortBindings` was set
   but `NetworkSettings.Ports` stayed empty). The local overlay therefore adds
   a normal `monitoring_ui` bridge so the loopback bindings take effect. Using
   that overlay is an explicit egress trade-off; the default monitoring
   profile remains internal/egress-less. For remote dashboards an operator
   must provide an authenticated TLS proxy route themselves.
4. **Hardening.** Both containers: `read_only` root, `cap_drop: ALL`,
   `no-new-privileges`, tmpfs scratch space, explicit memory/CPU/pids
   limits. Data lands on named volumes (`prometheus_data`,
   `grafana_data`).
5. **Fail-fast credentials.** `GRAFANA_ADMIN_PASSWORD=${...:?}` — the stack
   refuses to create a Grafana with someone else's default password.

### Start / stop

```sh
# hosted profile + monitoring (from the repo root):
docker compose --env-file infra/.env.hosted \
  -f infra/docker-compose.yml -f infra/docker-compose.hosted.yml \
  -f infra/docker-compose.s3-fallback.yml \
  -f infra/docker-compose.monitoring.yml \
  -f infra/docker-compose.monitoring.local.yml \
  --profile monitoring up -d --wait          # [executed @2026-10-23]
docker compose --profile monitoring stop     # leaves volumes in place
```

The executed run used the disposable drill env/override described in
`PHASE-16-REPORT.md`: 9 containers up — 8 with healthy health checks plus the
Caddy proxy running without a health check — including Prometheus and
Grafana. Two operational prerequisites were discovered by running it:

- **Trusted host:** Prometheus scrapes `http://api:8000`, so `api` must be
  present in the API's `TRUSTED_HOSTS` list (otherwise the scrape receives
  `400 Invalid host header`, the target is down, and no series exist).
  Do not weaken the proxy-facing host list; add the internal service name.
- **Secret readability:** the token file must be readable by the Prometheus
  container's non-root user. A mode-0600 file owned by the deploying user
  produces `permission denied` on the credential file. Use a mode/owner
  appropriate for the container uid (the drill used a 0444 file). On a POSIX
  host, prefer 0440/0444 scoped to that uid. This drill workspace is a FUSE mount
  that ignores `chmod` (files display as 0777) — do not copy that mode to
  production.

`scripts/generate-secrets.sh` creates `infra/secrets/metrics_token.txt` so
a fresh deployment does not need to invent one. **[by inspection]**

### Static validation

```sh
python3 scripts/validate_monitoring.py
```

Checks (all **[executed @2026-10-23]**, 4/4 PASS; output in
`/tmp/opencode/droidtrace-mon/monitoring-static.txt`): structural parse;
PromQL metric whitelist (every expression references a family the API actually
exports — no fabricated series); token-leak scan (the generated token must not
appear in any monitoring/compose file); `promtool check config/rules` executed
from the pinned Prometheus image itself, with files mounted at their runtime
paths.

### Live verification

```sh
python3 scripts/verify_monitoring_live.py \
  --prometheus-url http://127.0.0.1:19091 \
  --grafana-url http://127.0.0.1:13001 \
  --env-file /tmp/opencode/droidtrace-mon/deployment.env \
  --api-container droidtrace-mon-api-1
```

It proves: Prometheus target healthy; a real `droidtrace_build_info`
sample traveled the whole scrape path (401 would leave no series);
Grafana requires auth (401 unauthenticated); the dashboard and datasource
are provisioned; the datasource proxy returns a REAL frame from the
in-container checks: no token → 401, wrong token → 401, mounted token →
200 with families. When host port publishing is unavailable (e.g. only an
internal network), pass `--api-url http://localhost:8000` and run the
script itself inside a container on the same network; the C checks then run
there instead of via `docker exec`.

**Executed results @2026-10-23:** 11/11 PASS on both vantages — host
loopback (`monitoring-verify-host.json`) and in-network
(`monitoring-verify.json`). C3 observed 6 backup bundles and a
`droidtrace_backup_latest_age_seconds` sample, proving the backup runs and
metrics export share one real pipeline.

**Honesty note:** the Grafana *web UI* is not verified by these checks (no
browser); the API-level equivalence is what is verified.

### Alert rules (infra/monitoring/prometheus/alert.rules.yml)

| Rule | Meaning | Threshold basis |
|---|---|---|
| DroidtraceMetricsTargetDown | scrape target unreachable 2m | `up == 0` |
| DroidtraceConditionFiring | an app-computed condition fired ≥5m | the deployment's own `ALERT_*` values (single source of truth) |
| DroidtraceWorkerNotAnswering | stale worker >0 for 5m | WORKER_STALE_AFTER_SECONDS |
| DroidtraceDatabaseDown / RedisDown / ArtifactStoreDown | dependency check failed 2m | health probes in the API |
| DroidtraceServerErrorRateHigh | 5xx share of served traffic > 5% over 10m, held 5m | request families from request_metrics |
| DroidtraceNoBackupForWeek | no complete backup bundle in 7d | `min_over_time(droidtrace_backups_total[7d]) == 0` |

Nothing in DroidTrace acts on an alert — alerts never delete or modify
evidence. **[by inspection of backend/src/droidtrace/api/v1/operations.py
alerts + this rules file]**

## 3. Backups and the isolated restore drill

### What a backup is

`backend/src/droidtrace/services/backup_service.py` writes a bundle into
`BACKUP_PATH` (the `backup_data` volume → `/var/lib/droidtrace/backups`,
so bundles survive container replacement): `manifest.json` +
digest-addressed object files. `restore_backup` refuses bundles that fail
digest checks and refuses anything whose case has a
`data_tombstones` row (Deliberate destruction wins over backup).
**[by inspection]**

### Scheduled backups (prepared, NOT enabled)

`infra/systemd/droidtrace-backup.{service,timer}` + `README.md`:
an operator decision to start. The runner is
`scripts/backup_run.py` (per case: back up when the newest bundle is
older than `--max-age-hours`).

### The restore drill (scripts/backup_drill.py)

Runs INSIDE the API container (it needs the app's session/store
exactly as serving code has them) against a *disposable* stack so live
customer-style evidence is never touched:

```sh
docker exec -i <api-container> python - < scripts/backup_drill.py \
  > /tmp/opencode/droidtrace-mon/backup-drill.raw
sed -n '/^===DRILL_REPORT_JSON===$/,$p' \
  /tmp/opencode/droidtrace-mon/backup-drill.raw | tail -n +2 \
  > /tmp/opencode/droidtrace-mon/backup-drill-report.json
```

The marker matters: structlog writes request-scoped lines to stdout too, so
naively redirecting stdout produces a file that is not valid JSON.

The drill: case + 2 synthetic zip artifacts over the real HTTP path →
`create_backup` → `verify_backup` → **destroy the evidence** (rows +
stored bytes) → `restore_backup` → reconstruction proved over HTTP
including byte-level SHA-256 → tamper detection (edited object in a
bundle COPY must fail verification) → tombstone refusal (restore must
refuse a destroyed-by-decision case). Exit 0 iff required steps pass.

**Executed @2026-10-23: PASS 9/9** (7 required + 2 optional), evidence
`backup-drill-report.json`. The deletion was observed as a real `404` over
the API, both artifacts were reconstructed with matching byte digests, the
tampered copy failed verification, and the tombstoned restore was refused.

The scheduled runner was executed **inside the same API container** with
`--max-age-hours 0` to force a sweep: 3 cases examined, 3 bundles created,
3 verified, 0 failures (`backup-run-report.json`). The systemd units remain
**prepared, not enabled** — enabling them is an operator decision.

## 4. Supply-chain artifacts

**[executed @2026-10-23]** CycloneDX SBOMs (Syft 1.55.0,
checksum-verified against the official release's `checksums.txt`) and Trivy
0.76.1 vulnerability scans for `droidtrace-mon-api`, `droidtrace-mon-worker`,
`droidtrace-mon-frontend`, `prom/prometheus:v3.11.3` and
`grafana/grafana:11.6.9-security-01`. Evidence, including image IDs/digests,
per-target counts and deduplicated CRITICAL/HIGH findings, is under
`/tmp/opencode/droidtrace-mon/supply-chain/` (`SUPPLY-CHAIN-SUMMARY.md`).

These scans are **evidence, not a release gate**: no VEX statements or
severity thresholds were applied, and findings were not patched in this
session. The API/worker Debian base layer carries the bulk of the OS
findings; application-level upgrades (e.g. `starlette`, `python-multipart`,
`cryptography`, `certifi`, `tar`) are follow-up work with their own
regression runs. One trivy DB record (`CVE-2026-107891`) had no details and
was skipped by the scanner; the summary records that limitation.

## 5. Worker drain / recovery

**[executed @2026-10-23 in the disposable stack, never against p16]**

```sh
python3 scripts/worker_drain_drill.py \
  --project droidtrace-mon \
  --api-container droidtrace-mon-api-1 \
  --drain-mode stop          # or: --drain-mode kill
```

The drill submits a real harness job over HTTP, waits until the last
observed job state is `running`, then stops (`SIGTERM`) or kills (`SIGKILL`)
only the worker container and records which recovery path actually happened.

| Path | Observed result | Evidence |
|---|---|---|
| SIGTERM drain | job `running` at stop → `succeeded` while the worker had exited; the in-flight task completed during the drain | `worker-drain-report.json` |
| SIGKILL fault | job stayed `running` after the kill → `retry_scheduled` after ~60 s lease expiry → `queued` → restarted worker → `succeeded`; `RestartCount=0` (an explicit kill does not auto-restart) | `worker-kill-report.json` |

The drill reports `D2.job_reached_running` as FAIL (optional check) when the
job finished before the intervention; that distinction is deliberate so an
"idle-worker restart" is never presented as in-flight recovery.

### Dependency and queue faults **[executed @2026-10-23]**

These were run in the same disposable stack with a host-side Docker/HTTP probe;
the evidence files record each step and timing.

- **Bounded readiness.** The database probe is capped at 3 seconds in both
  `/health/ready` and the metrics/operations surfaces. With Postgres stopped,
  `/health/ready` returned `503 Not ready: database unavailable`,
  `/internal/metrics` still returned 200 with
  `droidtrace_dependency_up{service="database"} 0`, and the other dependencies
  stayed visible. After `docker start postgres`, readiness returned 200 and the
  dependency gauge returned 1. Without the bound, Docker DNS/driver retries left
  readiness blocked for tens of seconds — do not remove it.
  Evidence: `db-interruption-report.json`.
- **Queue backlog.** With the worker stopped before submission, a real harness
  job stayed `queued`; authenticated metrics showed `droidtrace_queue_depth 1`
  and `droidtrace_queue_oldest_waiting_seconds` ≈ 9.15. After the worker
  restarted, the job reached `succeeded` and the depth returned to 0.
  Evidence: `queue-backlog-report.json`.
- **Disk pressure was not injected.** Filling a volume is destructive; the
  absolute/percentage alert decision is unit-tested, but a runtime disk-full
  exercise is still a Phase 16 gap (see `PHASE-16-REPORT.md` §4).

## 6. Incident quick reference

| Symptom | First checks | Where |
|---|---|---|
| Metrics target down alert | `docker compose ps`, scrape error in Prometheus targets page | §2 |
| Readiness 503 while Postgres is down | check the postgres container and `droidtrace_dependency_up{service="database"}`; the probe is bounded at 3 s, so a hang is itself a bug | §5 |
| 5xx share high | `/internal/metrics` panel p95 + status classes | dashboard panels 11–13 |
| Queue depth grows without progress | `droidtrace_jobs{state}` by state + worker heartbeat age | panels 6–8 |
| No backup for a week | `backup_run.py` / drills | §3 |
