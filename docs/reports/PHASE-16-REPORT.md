# Phase 16 — Operations, Deployment and Release

- **Phase:** P16
- **Date:** 2026-10-23
- **Status:** **PASS (limited) — closed 2026-10-26.** Every item claimed as PASS has an executed artifact. The local operations slice is complete: fresh deploy, restore drill, worker/DB/queue drills, running-isolation checks, container SBOM/vulnerability records, and a Trivy secret scan over all six current images (0 secrets). The remaining gaps are external-only and are owner-accepted: remote public-TLS deployment (**X-06**), Helm/Vault (**X-07**), sigstore/SLSA (**X-08**), tagged/signed release (**X-09**), VEX/severity gate (**X-10**) and the un-injected disk-pressure drill (**X-11**) in [`CLOSURE-EXCEPTIONS-2026-10-26.md`](CLOSURE-EXCEPTIONS-2026-10-26.md). No production-readiness, vulnerability-free or signed-release claim is made.

> **Closure note (2026-10-26).** This report's original PARTIAL verdict was
> correct for the evidence available on 2026-10-23. Two items have since been
> executed or re-decided:
>
> - **Container-layer secret scan — executed.** Trivy `v0.76.1`
>   (`--scanners secret`) scanned the six images running in the stack
>   (`infra-api`, `infra-worker`, `infra-frontend`, `postgres:16-alpine`,
>   `redis:7-alpine`, `rustfs/rustfs`): **0 secrets in 13 scanned targets**.
>   Results are retained under `/tmp/opencode/phase16-secrets/`.
> - **Disk-pressure drill — owner-accepted external exception X-11.** A safe
>   isolated drill host is not available; injecting pressure on the shared host
>   risks the running evidence stack. The alert logic remains unit-tested only.
> - **Remote TLS, Helm/Vault, sigstore/SLSA, tagged release and VEX — accepted
>   external exceptions X-06…X-10.** None is represented as executed.
>
> **Outcome: PASS (limited)** for the local operations scope. Criteria 1, 2, 4
> and 5 pass with executed evidence; criterion 3 and criterion 6 are limited by
> the accepted exceptions above.

> **Historical reconciliation note (2026-10-24).** The “non-Git workspace”
> clause below is historical: the private repository and GitHub Actions now
> exist, and the CI workflow builds images and runs the Compose smoke test. The
> 2026-10-23 regression figures quoted in §1 are historical; the current freeze
> figures are recorded in the final verification section of
> `PROJECT-STATUS-AUDIT-2026-10-24.md`.
- **Plan:** [`PHASE-16-OPERATIONS_DEPLOYMENT_RELEASE.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-16-OPERATIONS_DEPLOYMENT_RELEASE.md)
- **Runbook:** [`docs/OPERATIONS.md`](../OPERATIONS.md)
- **Feature status:** [`docs/FEATURE_STATUS.md`](../FEATURE_STATUS.md)
- **Evidence directory:** `/tmp/opencode/droidtrace-mon/` (outside the repository; quoted by filename throughout)
- **Environment:** Kali Linux host, Docker Compose. All destructive drills ran in the disposable project `droidtrace-mon`; the pre-existing hosted stack (`p16`) was used for read-only probes only and was not rebuilt or restored.

---

## 1. Outcome

The Phase 16 operations slice is implemented and exercised end to end:

- A hosted Compose profile with TLS/reverse-proxy guidance, file-secret injection,
  read-only/cap-drop/no-new-privileges hardening and deny-by-default worker egress.
- Authenticated Prometheus metrics, admin-only operations diagnostics and a
  non-destructive storage reconciliation report.
- A pinned Prometheus + Grafana stack with real-family alert rules, a 13-panel
  dashboard, and live verification on two network vantages.
- A backup/restore drill that destroys the evidence before restoring it, verifies
  byte-level digests, detects tampering and refuses a tombstoned restore, plus an
  RPO-aware scheduled runner and prepared **but not enabled** systemd units.
- Worker SIGTERM drain, SIGKILL lease-reclaim, database-interruption and
  queue-backlog drills in the disposable stack.
- Container SBOMs and vulnerability scans for all five images, with findings and
  their limits consolidated instead of presented as a clean bill.
- A final regression run: **941 backend passed / 8 skipped**, **175 worker passed
  / 1 skipped**, **108 frontend passed**, strict mypy clean on both Python
  components, single Alembic head.

Three real defects were found by executing the drills rather than by reading code:

1. **Unbounded readiness probe.** With Postgres stopped, Docker DNS/driver retries
   left `/health/ready` blocked for tens of seconds instead of returning an honest
   503; a Prometheus scrape would also hang. Fixed with a 3-second bound in both
   the health and operations/metrics probes, plus regression tests. The live
   re-run then returned 503 in under a second and kept metrics scrapeable with
   `droidtrace_dependency_up{service="database"} 0`.
2. **Monitoring host ports did not exist.** Docker does not publish ports for a
   container attached only to an `internal: true` network. The local monitoring
   overlay now adds a normal bridge for loopback UI binding, with the egress
   trade-off documented. The default monitoring profile remains egress-less.
3. **Drill evidence bugs.** The worker drill could report a job as "never ran"
   when it had run and finished inside the poll window, and it wrote both modes to
   one report path. The poll now returns immediately on `running`, report names
   are per-mode, and check results are real booleans.

**Decision:** `PASS (limited)` as of 2026-10-26. The operations posture is
demonstrably better and the evidence is reproducible locally. The remaining
gaps are external-only dependencies accepted by the owner (X-06…X-11); no
production-readiness, remote-deployment, signed-release or vulnerability-free
claim is made.

---

## 2. What changed

### 2.1 Monitoring and alerting

- `infra/monitoring/prometheus/prometheus.yml`: one job (`droidtrace-api` →
  `api:8000`) with a Bearer token read from `/run/secrets/metrics_token`; the
  token value never appears in a compose file, dashboard or repository file.
- `infra/monitoring/prometheus/alert.rules.yml`: eight rules over families the
  API actually exports, including dependency down, queue backlog, stale workers,
  failed/alerting states and backup staleness.
- `infra/monitoring/grafana/...`: provisioned datasource (uid `droidtrace-prom`)
  and dashboard (uid `droidtrace-operations`, 13 panels, schema 39).
- `infra/docker-compose.monitoring.yml`: `monitoring` profile; no host ports;
  read-only roots, tmpfs, `cap_drop: ALL`, `no-new-privileges`, resource limits,
  internal-only network. `GRAFANA_ADMIN_PASSWORD` is mandatory.
- `infra/docker-compose.monitoring.local.yml`: opt-in loopback UI overlay. It now
  attaches Prometheus and Grafana to a second, non-internal bridge. This is what
  makes `127.0.0.1:9091` / `127.0.0.1:3001` work; the overlay therefore grants
  egress and is explicitly not for an exposed deployment.
- `scripts/validate_monitoring.py`: structural parse, PromQL metric whitelist,
  token-leak scan and `promtool` from the pinned image.
- `scripts/verify_monitoring_live.py`: P1–P8 plus C1–C3, with host-loopback and
  in-network (`--api-url`) vantages.

Operational prerequisites discovered by running the stack: `api` must be in the
API's `TRUSTED_HOSTS` for Prometheus's `Host: api:8000` scrape, and the token file
must be readable by Prometheus's non-root user (the drill used mode 0444 for a
read-only secret copy; never print its value).

### 2.2 Backup, restore and schedule

- `scripts/backup_drill.py` runs inside the API container and creates a case with
  two synthetic artifacts over the real HTTP path, then creates/verifies a backup,
  deletes the evidence entirely, restores it and proves reconstruction over HTTP
  with matching SHA-256 and bytes. It also tampers with a copy of the bundle (must
  fail verification) and attempts to restore a tombstoned case (must be refused).
- `scripts/backup_run.py` is the RPO-aware runner. It was executed with
  `--max-age-hours 0` to force a sweep: 3 cases examined, 3 bundles created and
  verified, 0 failures.
- `infra/systemd/droidtrace-backup.{service,timer}` and its README are prepared.
  The timer is **not enabled**; enabling it is an operator decision once an RPO
  is chosen.

### 2.3 Fault drills and bounded readiness

- `scripts/worker_drain_drill.py`: fixed poll semantics, per-mode report paths and
  boolean check results. SIGTERM and SIGKILL runs are recorded separately.
- `backend/src/droidtrace/api/v1/health.py` and
  `backend/src/droidtrace/api/v1/operations.py`: the database probe is wrapped in
  a 3-second `asyncio.timeout`. The metrics endpoint remains scrapeable while the
  database is down; the readiness endpoint fails closed quickly.
- `backend/tests/test_health.py`: a hanging-session test proves the readiness
  response is bounded (fails within 2 s if the bound is removed).
- `backend/tests/test_operations.py`: a hanging-session test for the metrics/status
  probe, a disk-low alert test for both absolute and percentage thresholds, and
  the metrics-bounds test no longer treats the documented route template
  `{case_id}` as a leak. The concrete-UUID no-leak guarantee remains covered by
  `test_http_metrics_measure_real_requests_with_bounded_labels`.

### 2.4 Supply chain

- Syft 1.55.0 (CycloneDX JSON) and Trivy 0.76.1, both checksum-verified, were used
  without root against the five images.
- `/tmp/opencode/droidtrace-mon/supply-chain/` holds the SBOMs, scans,
  `IMAGE-DIGESTS.md` and `SUPPLY-CHAIN-SUMMARY.md`.
- The API image was rebuilt after the readiness fix and its SBOM/scan were
  regenerated; the other four images were not rebuilt. The summary records the
  post-fix rescan.
- Findings were **not patched**. No VEX statements or severity policy gate were
  applied. One Trivy DB record (`CVE-2026-107891`) had no vulnerability details and
  was skipped by the scanner; the summary records that limitation.

### 2.5 Frontend and typing

- The Phase 16 Next.js 16 security upgrade is unchanged: 108 tests, 61 contract
  models, lint/typecheck/contrast clean, production build clean.
- Worker strict mypy debt from earlier phases was removed (34 errors → 0) and
  backend strict mypy remains clean. No blanket ignores were added.

### 2.6 Key files touched across the slice

Source, tests and contracts:

- `backend/src/droidtrace/api/v1/health.py`, `operations.py`
- `backend/src/droidtrace/services/request_metrics.py`
- `backend/tests/test_health.py`, `backend/tests/test_operations.py`
- worker source/type fixes and stubs from the worker-typing slice (70 files
  type-checked); no migration was added
- frontend security upgrade and proxy/contract mirror (Phase 16 first slice)

Infrastructure and scripts:

- `infra/docker-compose.monitoring.yml`, `docker-compose.monitoring.local.yml`
- `infra/monitoring/prometheus/*`, `infra/monitoring/grafana/*`
- `infra/systemd/droidtrace-backup.{service,timer}` + README
- `scripts/validate_monitoring.py`, `verify_monitoring_live.py`,
  `backup_drill.py`, `backup_run.py`, `worker_drain_drill.py`

Documentation:

- `docs/OPERATIONS.md` (new/updated), `docs/DEVELOPMENT.md`,
  `docs/FEATURE_STATUS.md`, `docs/requirements/PS02_TRACEABILITY.md`,
  `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md`,
  the Phase 16 plan and this report.

No database migration was added; Alembic reports one head (`a9b0c1d2e3f4`).

---

## 3. Verification and results

### 3.1 Monitoring

| Check | Result | Evidence |
|---|---|---|
| Static validation (structure, metric whitelist, token leak, `promtool` from the pinned image) | **4/4 PASS** | `monitoring-static.txt` |
| Live verification, in-network vantage | **11/11 PASS** | `monitoring-verify.json` |
| Live verification, host-loopback vantage | **11/11 PASS** | `monitoring-verify-host.json` |
| Real series traveled the scrape path | `droidtrace_build_info{environment="production",instance="api:8000",version="0.0.0"} 1` | P3 in both JSON files |
| Dashboard/datasource | 13 panels, uid `droidtrace-operations`; datasource query returned a frame with values | P6–P8 |
| Auth behavior | no token 401, wrong token 401, mounted token 200 | C1–C3 |

The host run was repeated after the API rebuild: **11/11 PASS**, with C3 showing
6 backup bundles and a `droidtrace_backup_latest_age_seconds` sample. The Grafana
*web UI* was not browser-inspected; the API-level equivalent is what is verified.

### 3.2 Disposable stack and backup/restore

| Check | Result | Evidence |
|---|---|---|
| Stack | 9 containers up (8 with health checks healthy; the Caddy proxy has no health check) | `docker ps` |
| Backup drill | **PASS 9/9** (7 required + 2 optional) | `backup-drill-report.json` |
| Evidence destruction observed | case deleted over the API, `404` | `evidence.destroy` step |
| Restore reconstruction | 2 artifacts, digests and bytes match | `restore.reconstruction` |
| Tamper detection | edited bundle copy refused | `verify.tamper_detected` |
| Tombstone refusal | restore refused for a destroyed-by-decision case | `tombstone.restore_refused` |
| Scheduled runner | 3 cases examined, 3 created + verified, 0 failures | `backup-run-report.json` |

### 3.3 Fault drills

| Scenario | Result | Observed path | Evidence |
|---|---|---|---|
| SIGTERM drain | **PASS** (4 required checks; 6 total) | job was `running` at stop; it succeeded while the worker had exited — in-flight completion during the drain | `worker-drain-report.json` |
| SIGKILL kill | **PASS** (4 required checks; 6 total) | job stayed `running` after the kill; `retry_scheduled` after ~60 s lease expiry → `queued`; restarted worker → `succeeded`; `RestartCount=0` | `worker-kill-report.json` |
| Database interruption | **PASS 9/9** | readiness 503 (bounded) and metrics 200 with `droidtrace_dependency_up{service="database"} 0`; after restart, ready 200 and dependency 1 | `db-interruption-report.json` |
| Queue backlog | **PASS 8/8** | worker stopped before submission → `queued`; metrics `droidtrace_queue_depth 1`, oldest wait 9.151 s; restart → `succeeded`; depth 0 | `queue-backlog-report.json` |
| Disk pressure | **NOT EXERCISED** | no destructive fill was performed. The alert decision is unit-tested for absolute and percentage thresholds, but that is not a runtime disk-full test | `test_disk_low_alert_uses_absolute_and_percentage_thresholds` |

### 3.4 Regression and quality gates

| Check | Command (summary) | Result | Evidence |
|---|---|---|---|
| Backend tests | `pytest backend/tests -q` with live Postgres/Redis | **941 passed, 8 skipped**, 382.79 s | `regression-backend.txt` |
| Worker tests | `pytest worker/tests -q` with live Postgres/Redis | **175 passed, 1 skipped**, 21.28 s | `regression-worker.txt` |
| Python lint | `npm run lint:python` | clean (161 backend/shared + 83 worker files) | `regression-python-lint.txt` |
| Python format | `npm run format:python:check` | clean, same file counts | `regression-python-lint.txt` |
| Strict mypy | `npm run typecheck:python` | backend **92 files**, worker **70 files**, **0 issues** | `regression-mypy.txt` |
| Frontend | lint, typecheck, Vitest, contract, contrast | lint/typecheck clean; **108/108 tests**, 12 files; contract **61 models**; all contrast pairs pass | `regression-frontend.txt` |
| Alembic | `alembic heads` | single head `a9b0c1d2e3f4` | `regression-alembic.txt` |
| Worker isolation (current stack) | inspect + in-container probes | read-only root, `cap_drop=ALL`, no-new-privileges, pids limit 100, internal-only network; TCP egress `OSError`, DNS `gaierror`, `/etc` write denied, no Docker socket | `worker-isolation-check.txt` |

Coverage was **not** re-measured in this run; the previous local figure (89%) is
not restated as a current gate. There is no hosted CI in this workspace.

### 3.5 Supply chain

The consolidated report lists per-target counts, deduplicated CRITICAL/HIGH
findings, image IDs/digests and caveats. Headline figures:

- API/worker Debian 13.7 layer: 1,646 findings each (1 CRITICAL / 113 HIGH / 662
  MEDIUM / 866 LOW / 4 UNKNOWN). This is the base-image snapshot, not the
  application dependency set.
- API Python: 55 findings (2 CRITICAL / 22 HIGH / 18 MEDIUM / 13 LOW); worker
  Python: 13 (2 / 2 / 8 / 1).
- Frontend Alpine 3.23.4: 53 OS findings (0 / 4 / 15 / 32 / 2); Node: 38 (1 / 22 /
  12 / 3).
- Prometheus v3.11.3: no CRITICAL, 46 HIGH in the Go binary scan.
- Grafana 11.6.9-security-01: upstream OS/binary findings including 2 CRITICAL and
  31 HIGH on the Alpine layer.

These are **not** fixed in this phase and no policy gate was applied. The GitHub
Advisory/Trivy findings are a remediation backlog, not a vulnerability-free claim.

---

## 4. Exit-gate table (Phase 16 plan §5)

| # | Criterion | Verdict | Evidence / gap |
|---|---|---|---|
| 1 | Fresh deploy works from docs; core workflow and health checks are demonstrated | **PASS (local disposable env)** | Documented Compose file set deployed as fresh project; 9 containers up; case → upload → harness job; readiness/metrics/dashboard exercised. Caveat: local environment, not a remote public-TLS `.env.hosted` deployment |
| 2 | A restore drill reconstructs a case and verifies original and derived object hashes | **PASS** | `backup-drill-report.json`: destroy → restore → 2 artifacts with matching SHA-256/bytes; tamper refused; tombstone refused |
| 3 | Worker death, DB interruption, disk-pressure and queue backlog are visible/recoverable | **PASS (limited)** | Worker SIGTERM/SIGKILL, DB interruption and queue backlog PASS with artifacts. Disk pressure was **not** fault-injected; the alert decision is unit-tested only. Owner-accepted exception **X-11**; no live disk-pressure recovery claim is made |
| 4 | Secrets are not present in repository, container layers or logs | **PASS** | Compose/files/token-leak checks and auth probes pass; token values were never printed; `infra/secrets/` is gitignored. Trivy `0.76.1 --scanners secret` scanned all six current images (13 targets): **0 secrets**. The FUSE mount's 0777 display remains a host-local limitation (limitation 10) |
| 5 | Service boundaries, worker restrictions and egress are verified in running configuration | **PASS** | Current worker: read-only root, `cap_drop=ALL`, no-new-privileges, pids limit, internal-only network, TCP/DNS egress blocked, no Docker socket; hosted public proxy refuses internal routes (prior live check) |
| 6 | Licence, SBOM and vulnerability review results are retained for each release | **PASS (limited)** | SBOMs and scans are retained for the drill images; the current images are checksummed and scanned. No tagged/signed release exists, so "for each release" is not claimed. Copyleft/distribution decision, VEX, severity gate and signing/provenance are owner-accepted exceptions **X-08…X-10** |

**Overall: PASS (limited), closed 2026-10-26.** Criteria 1, 2, 4 and 5 pass with
executed evidence. Criteria 3 and 6 are limited only by X-08…X-11. Criteria
1's remote public-TLS variant is X-06 and its Helm/Vault variant is X-07; the
local Compose deployment is fully exercised.

---

## 5. Security and forensics implications

- **Secrets:** the metrics token is generated into a file, mounted read-only, and
  never printed or committed. Prometheus authenticates with a Bearer credential
  file. Verification proves 401 without/with a wrong token and 200 with the
  mounted token. The local monitoring overlay's added bridge is an explicit
  egress trade-off; the default profile remains internal-only. The deployment
  directory is a FUSE mount that does not enforce POSIX modes (see limitation 10).
- **Truthful failure:** a stopped database is reported as 503/unready and as
  `dependency_up 0`, not as a healthy empty result. Readiness now fails fast rather
  than stalling the orchestrator/scraper.
- **Evidence integrity:** the restore drill deletes the source evidence before
  restoring it, verifies byte-level SHA-256, rejects a tampered bundle and refuses
  a tombstoned case. Backup success alone is not presented as recoverability.
- **Label hygiene:** request metrics use route templates, never concrete ids,
  filenames, paths or exception text; the scraper excludes its own endpoint. The
  regression test now checks for real leaks (filesystem roots, tracebacks) instead
  of the harmless template name `case_id`.
- **Worker isolation:** current running configuration confirms no egress, no
  Docker socket, read-only root and capability drop.
- **Repository and CI:** this workspace is now a Git repository with a hosted
  GitHub Actions workflow. The historical “No Git” note in the 2026-10-23 draft
  is superseded; the current freeze verification is recorded in the project
  status audit.

---

## 6. Known limitations and not-performed work

1. **Disk pressure was not injected.** Filling a host volume to trigger the
   absolute/percentage thresholds would be destructive; the alert decision is
   covered only by a unit test. Owner-accepted exception **X-11**.
2. **Container-layer scan is secret-only.** Trivy scanned for secrets, not for
   every possible PII pattern; the six current images reported 0 findings.
3. **No Helm, Vault/sealed-secrets, sigstore or SLSA provenance.** Compose file
   secrets and unsigned local images are the current mechanism (**X-07**, **X-08**).
4. **Container CVEs were not remediated.** The counts above are real; no VEX,
   severity policy gate or patched rebuild was performed. A trivy DB record with no
   details was skipped (**X-10**).
5. **No remote public-TLS `.env.hosted` deployment.** The loopback/hosted-local
   profile was exercised; Caddy public ingress and DNS/TLS on a remote host were
   not. The Grafana UI was not browser-inspected (**X-06**).
6. **Scheduled backups are prepared, not enabled.** No RPO/RTO value has been
   established by measurement, so none is claimed.
7. **Metrics are single-process.** The counters are exact for one API process; a
   horizontally scaled deployment must switch to multi-process aggregation.
8. **No coverage re-measurement is claimed for the original drill.** Coverage is
   re-run in the freeze verification; it is not retroactively attached to the
   Phase 16 drill.
9. **Predecessor gates closed after this report.** Phases 13, 14 and 15 closed
   PASS/PASS (limited) on 2026-10-26. Phase 17 is tracked separately.
10. **Local secret-file modes are not POSIX-enforced.** This workspace lives on a
    FUSE mount where `chmod` is ignored and `infra/secrets/*.txt` displays as
    0777. The files are gitignored and mounted read-only into containers, but on
    this host any local user can read them. A POSIX host must use ownership-scoped
    0440/0444 files (or an external secret manager); do not copy this mode to
    production.

---

## 7. Handoff

Phase 16 is closed **PASS (limited)** for the local operations scope. The
following remain external follow-ups, not open phase gate items:

1. Run a **safe disk-pressure drill** on an isolated host and capture the alert
   plus recovery evidence (X-11).
2. Deploy the **`.env.hosted` public-TLS path** on a remote host and exercise the
   browser/API boundary (X-06).
3. Add **Helm/Vault** support if a Kubernetes target is chosen (X-07).
4. Add **release signing/provenance** (sigstore/SLSA) and a **VEX/severity policy
   gate**; patch or explicitly accept the findings in the supply-chain backlog
   (X-08…X-10).
5. Choose an **RPO**, enable the backup timer, and verify a scheduled run.
6. Keep the hosted CI workflow green on the freeze commit.

---

## 8. Evidence index

| Artifact | What it shows |
|---|---|
| `/tmp/opencode/droidtrace-mon/monitoring-static.txt` | 4/4 static monitoring checks including `promtool` |
| `/tmp/opencode/droidtrace-mon/monitoring-verify.json` | 11/11 live checks, in-network |
| `/tmp/opencode/droidtrace-mon/monitoring-verify-host.json` | 11/11 live checks, host loopback (after API rebuild) |
| `/tmp/opencode/droidtrace-mon/backup-drill-report.json` | 9/9 backup/restore/tamper/tombstone steps |
| `/tmp/opencode/droidtrace-mon/backup-run-report.json` | 3/3 scheduled-runner backups verified |
| `/tmp/opencode/droidtrace-mon/worker-drain-report.json` | SIGTERM in-flight completion |
| `/tmp/opencode/droidtrace-mon/worker-kill-report.json` | SIGKILL lease expiry/requeue |
| `/tmp/opencode/droidtrace-mon/db-interruption-report.json` | 9/9 DB stop/start visibility and recovery |
| `/tmp/opencode/droidtrace-mon/queue-backlog-report.json` | 8/8 queue depth/oldest wait and drain |
| `/tmp/opencode/droidtrace-mon/worker-isolation-check.txt` | current worker restrictions/egress |
| `/tmp/opencode/droidtrace-mon/regression-backend.txt` | 941 passed, 8 skipped |
| `/tmp/opencode/droidtrace-mon/regression-worker.txt` | 175 passed, 1 skipped |
| `/tmp/opencode/droidtrace-mon/regression-frontend.txt` | 108 tests, contract, contrast |
| `/tmp/opencode/droidtrace-mon/regression-python-lint.txt` | ruff lint/format clean |
| `/tmp/opencode/droidtrace-mon/regression-mypy.txt` | 92 + 70 files, 0 issues |
| `/tmp/opencode/droidtrace-mon/regression-alembic.txt` | single head |
| `/tmp/opencode/droidtrace-mon/supply-chain/` | SBOMs, scans, digests, consolidated summary (2026-10-23 drill; artifacts may be pruned by /tmp retention) |
| `/tmp/opencode/phase16-secrets/*.json` | Trivy 0.76.1 secret scan of the six current images: 0 secrets / 13 targets |
| `/tmp/opencode/trivy/trivy` | Scanner binary used for the freeze re-check (v0.76.1) |

---

*Report version 1.1 — 2026-10-26. Phase 16 closed PASS (limited); external
deployment, Helm/Vault, signing/provenance, VEX and the disk-pressure drill
remain owner-accepted exceptions. No production-readiness, remote-deployment,
vulnerability-free or signed-release claim is made.*
