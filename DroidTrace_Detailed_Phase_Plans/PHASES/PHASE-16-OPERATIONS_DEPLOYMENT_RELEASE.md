# Phase 16: Operational Maturity, Deployment and Release Engineering

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P16`
- **Status:** **PARTIAL — verified operations-hardening slice; closure withheld** (see `docs/reports/PHASE-16-REPORT.md`). Executed: fresh Compose deployment, monitoring stack, backup/restore drill, worker/DB/queue fault drills, container SBOM/scans. Not evidenced: Kubernetes/Helm, Vault/sealed-secrets, sigstore/SLSA, actual disk-pressure injection, container-layer secret scan, remote public-TLS `.env.hosted` deployment, tagged/signed release, CI replay (workspace is not a Git repository). Phases 13 and 14 closed PASS on 2026-10-26; Phase 15 remains PARTIAL. The Phase 16 status above is otherwise unchanged.
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 5, 6, 10, 14, 16 (Phase 16), 23–25.
- **Prerequisites:** Phase 1 baseline; hardening grows as services appear. Full release gate depends on the core product and Phase 15 review.

## 1. Target outcome

A reproducible deployment and recovery posture with monitored jobs, verified backups, controlled secrets, supply-chain evidence and documented operations.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 16 — Operational maturity and deployment

**Goals**
- Validate deployment profiles, TLS, secret management, durable storage, backups, restore, migrations and service readiness.
- Add structured logs, metrics, job observability, worker heartbeats, timeout/queue monitoring and safe alerts.
- Verify graceful restarts, stale-job recovery, DB migration upgrades and storage reconciliation.
- Implement SBOM, license/NOTICE checks, vulnerability scans and release versioning.
- Scale storage to S3-compatible object storage and add orchestrator-level controls only when the operational need is measured.

**Exit gate**: A fresh environment can be deployed from documentation, restore a real test case, recover from worker failure, and provide useful health/diagnostic information without exposing secrets.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define supported deployment profiles (local single-user, private team/hosted) and explicitly list security differences. Do not present a dev Compose file as production-ready.
2. Use TLS/reverse-proxy guidance for hosted profiles, secret-manager/environment injection, least-privilege service accounts, separate internal/public ports, network segmentation and deny-by-default worker egress.
3. Add structured logs, metrics, worker heartbeat, queue depth, job durations, failure reasons, DB/storage health, disk free space and safe alerts. Redact secrets, bearer tokens, sample strings and sensitive path details.
4. Create backup and restore runbooks covering database and artifact object store together; perform a restore drill and verify digests. Document RPO/RTO only after the drill/architecture establishes credible values.
5. Test graceful restarts, DB migrations/rollbacks where supported, stale job recovery, worker draining, artifact-store reconciliation, orphan cleanup and partial storage failure.
6. Generate an SBOM for the application/deployment, validate licences/NOTICE obligations, scan dependencies and container images, and document patch/release policy. Avoid bundling restricted/licensed datasets or tools without approval.
7. Pin container bases by controlled release policy, use non-root runtime, read-only root filesystem where feasible, drop capabilities, limit memory/CPU/PIDs/storage and run containers with minimal network routes.
8. Implement release versioning, migration notes, signed/verified artifacts where infrastructure supports it, health checks and rollback guidance. Maintain a release checklist and provenance of build artifacts.
9. Add storage reconciliation and capacity alarms so disk-full conditions do not silently lose evidence or produce successful-looking empty results.
10. Document operational threat boundaries and incident response: leaked key, corrupt evidence store, suspicious upload, compromised worker, external provider outage, DB restore and unauthorized access.
11. Only add orchestration/S3-compatible deployment complexity when the requirements and measured operational need warrant it; retain the storage interface and a tested local profile.

## 4. Expected deliverables

- [x] `docs/OPERATIONS.md` and deployment profiles — written; executed markers for monitoring, backup/restore, scheduled runner and fault drills; local/hosted security differences and the monitoring egress trade-off documented.
- [x] Secure Compose/deployment config and secret guidance — hosted overlay + Caddy TLS guidance, file secrets/`_FILE` injection, non-root/read-only/cap-drop/limits, deny-by-default worker egress; `docker compose config --quiet` passes for the full set.
- [x] Observability/health metrics and alerting — authenticated `/internal/metrics`, admin operations status/reconcile, 8 real-family alert rules, 13-panel Grafana dashboard; static 4/4 and live 11/11 PASS (two vantages).
- [x] Backup/restore and recovery scripts/runbooks — `backup_drill.py` PASS 9/9, `backup_run.py` 3/3, systemd units prepared (not enabled), worker drain/SIGKILL, DB-interruption and queue-backlog drills PASS; disk-pressure not fault-injected.
- [x] SBOM, licence/NOTICE report, vulnerability scan report — application SBOM/licence inventory plus Syft container SBOMs and Trivy scans for all five images; findings and caveats consolidated (not patched; no VEX/policy gate).
- [ ] Release checklist, version/migration/rollback procedures — migration single-head and rollback guidance exist, but no tagged/signed release, provenance or CI replay; kept open.

## 5. Verification and acceptance checklist

- [x] Fresh deploy works from docs; core workflow and health checks are demonstrated. (Disposable `droidtrace-mon` project: documented Compose file set, 9 containers up — 8 healthy health checks plus the Caddy proxy running without a health check; case → upload → harness job; health/ready, metrics and Grafana datasource exercised. Caveat: local disposable environment, not remote public-TLS `.env.hosted`.)
- [x] A restore drill reconstructs a case and verifies original and derived object hashes. (PASS 9/9: create → verify → destroy (404) → restore → both artifacts reconstructed with matching byte-level SHA-256; tampered copy refused; tombstoned restore refused.)
- [ ] Worker death, DB interruption, disk-pressure and queue backlog are visible/recoverable. (**PARTIAL:** SIGTERM drain, SIGKILL lease reclaim, DB stop/start and queue backlog all PASS with evidence; disk pressure was **not fault-injected** — the absolute/percentage alert decision is unit-tested only. This item stays open until a safe disk-pressure exercise exists.)
- [ ] Secrets are not present in repository, container layers or logs. (**PARTIAL:** file/compose/token-leak checks and 401/401/200 probes pass; no dedicated container-layer secret scan was run, so the "container layers" clause is not evidenced.)
- [x] Service boundaries, worker restrictions and egress are verified in running configuration. (Current `droidtrace-mon` worker: read-only root, cap_drop=ALL, no-new-privileges, PIDs limit, internal-only network, TCP/DNS egress blocked, `/etc` write denied, no Docker socket; hosted public proxy refuses internal routes from prior live checks.)
- [ ] Licence, SBOM and vulnerability review results are retained for each release. (**PARTIAL:** SBOM/scans are retained for the drill images under `/tmp/opencode/droidtrace-mon/supply-chain/`; there is no tagged/signed release, so "for each release" is not claimed.)

## 6. Risks and non-negotiable guardrails

- “Containerized” does not equal “secure sandbox”.
- Backup success without a restore test is not proof of recoverability.
- Never log raw suspicious strings or evidence content for operational convenience.

Common project-wide invariants also apply:

- Preserve raw evidence; normalization, display, AI narrative and scores never overwrite source data.
- Unknown, partial, skipped, failed and not-applicable states remain distinguishable.
- No uploaded APK is executed in the API process.
- No shell command uses user-derived interpolation; no automatic full-binary transfer to a third party.
- No detector is complete without positive, negative and edge-case tests and documented limitations.
- No UI control is treated as complete unless it performs a real action or is explicitly disabled with a reason.
- Do not claim tests passed unless the command actually ran successfully. Do not claim detection rates without a fit-for-purpose labelled corpus.

## 7. OpenCode prompt for this phase

Copy the prompt below into OpenCode. Keep the master dossier and project-root `AGENTS.md` available in the repository. The prompt instructs OpenCode to stop at this phase’s gate rather than generate all future phases at once.

> {p['prompt']}

## 8. Phase completion report template

When the work is finished, require OpenCode to report:

1. **Outcome:** pass, partial, blocked, or fail—with a brief evidence-based reason.
2. **Files changed:** source, tests, migrations, config and docs.
3. **Contracts changed:** schema/API/data model and backward-compatibility impact.
4. **Verification run:** exact commands and actual result; clearly label not-run tests.
5. **Security/forensics:** integrity, privacy, provenance, authorization and error-state implications.
6. **Known limitations:** unsupported inputs, remaining false-positive risks, unverified assumptions and operational constraints.
7. **Exit-gate table:** each checklist item marked pass/fail/blocked with evidence.
8. **Handoff:** next dependency and any follow-up work required before the next phase.

## 9. Decision rule

Do not mark this phase complete because code was generated or the UI looks finished. Mark it complete only when every required exit criterion has evidence. If a blocker depends on a real product decision, document it and ask one concise question; otherwise choose the safest reversible approach and record the ADR.
