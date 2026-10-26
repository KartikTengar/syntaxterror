# Open Source Tools and Verification — DroidTrace

**Version:** 1.0  
**Date:** 2026-10-26  
**Scope:** The open-source analysis engines, libraries, and infrastructure components DroidTrace integrates, their versions, licences, integration modes, and the verification evidence for each.

---

## 1. Integrated Static Analysis Engines (Phase 04)

DroidTrace uses three real, pinned static analysis engines. Each is invoked as a **separate subprocess** under a resource-limited supervisor inside the worker container. The worker has **no network egress** (ADR-007) and **no Docker socket access**; engines are pre-installed in the image at build time.

| Engine | Version | Licence | Integration Mode | How Verified |
|--------|---------|---------|------------------|--------------|
| **Androguard** | 3.3.5 | Apache-2.0 | Library (Python import) executed via runner program `/app/engines/droidtrace-androguard` | Live end-to-end run produced 14 findings from synthetic APK; unit tests over captured real reports (26 tests); `worker/scripts/fetch_quark_rules.py` validates digest |
| **APKiD** | 2.1.3 | GPL-3.0 (or commercial) | Executable at `/app/engines/apkid` (wrapper) | Live run produced 1 finding; unit tests validate adapter mapping; APKiD's own JSON preserved byte-for-byte |
| **Quark Engine** | 26.10.1 | GPL-3.0 | Executable in isolated venv `/app/engines/quark-venv` at `/app/engines/quark` | Live run produced 6 findings; isolated environment verified (`androguard==4.1.4` conflict resolved); 280 vendored rules pinned by commit + content digest |

### 1.1 Verification Evidence (Phase 04 Live Run)

```
$ python scripts/live_phase04_check.py
the job finished with the status: succeeded
the coverage of the job: {'manifest': 1.0, 'dex_classes': 1.0, 'dex_strings': 1.0,
                          'permissions': 1.0, 'archive_members': 1.0, 'behavioural_rules': 1.0}
  androguard  succeeded  succeeded_with_findings  findings=14  tool=3.3.5   format=droidtrace.androguard.report/1.0
  apkid       succeeded  succeeded_with_findings  findings=1   tool=2.1.3   format=apkid.json/1.0
  quark       succeeded  succeeded_with_findings  findings=6   tool=26.10.1 format=quark.json/1.0
```

- **Worker isolation verified inside container:**
  - `uid=1000(appuser)` — non-root
  - `CapEff: 0000000000000000` — all capabilities dropped
  - `NoNewPrivs: 1` — no privilege escalation
  - `/var/run/docker.sock` — **not present**
  - `network_mode: "none"` — no DNS, no egress

### 1.2 Quark Rule Set

| Property | Value |
|----------|-------|
| Repository | `quark-engine/quark-rules` |
| Commit | `80c902f420cf0b7d70ef9e41a9095e445171d01e` |
| Rule count | 280 files |
| Content SHA-256 | `80f76e698e74bf144d1803cc833924d0e75edb6fff3d38b0f5b18e94bae99207` |
| Licence | **No upstream licence file** — distributed under Quark project's GPL-3.0 |
| Vendored at | Image build time (never at runtime) |

---

## 2. Core Infrastructure Components

| Component | Version | Licence | Role |
|-----------|---------|---------|------|
| **PostgreSQL** | 16 | PostgreSQL Licence | Structured data (cases, artifacts, findings, graph, audit) |
| **Redis** | 7 | BSD-3-Clause | Job queue, caching, rate limiting, worker coordination |
| **MinIO / RustFS** | S3-API compatible | AGPL-3.0 (MinIO) / Apache-2.0 (RustFS) | Artifact storage (originals, derived, raw outputs) |
| **FastAPI** | 0.110+ | MIT | REST API framework |
| **SQLAlchemy** | 2.0 | MIT | Async ORM |
| **Alembic** | 1.13+ | MIT | Database migrations |
| **MinIO Python SDK** | 7.2+ | AGPL-3.0 | S3 client |
| **httpx** | 0.27+ | BSD-3-Clause | HTTP client (provider calls) |
| **Pydantic / Pydantic Settings** | 2.7+ | MIT | Configuration validation |
| **structlog** | 24.1+ | Apache-2.0 | Structured logging |
| **cryptography** | 42+ | Apache-2.0 / BSD | Encryption (cache tokens, signatures) |
| **reportlab** | 5.1+ | BSD-3-Clause | PDF generation |
| **Next.js** | 16.4 | MIT | Frontend framework |
| **React** | 18 | MIT | UI library |
| **TypeScript** | 5 | Apache-2.0 | Type system |
| **Tailwind CSS** | 3 | MIT | Styling |
| **Radix UI** | Latest | MIT | Accessible primitives |
| **TanStack Query** | Latest | MIT | Server state |
| **Vitest** | Latest | MIT | Unit testing |
| **Playwright** | Latest | Apache-2.0 | E2E testing |
| **pytest** | 8.2+ | MIT | Python testing |
| **ruff** | Latest | MIT | Python lint/format |
| **mypy** | Latest | MIT | Python type checking |
| **uv** | Latest | MIT | Python package manager |

---

## 3. Evidence Contract (First-Party)

| Property | Value |
|----------|-------|
| Package | `droidtrace_evidence` |
| Contract version | `1.0` (shape of normalized finding; MAJOR = breaking, MINOR = additive) |
| Normalizer versions | `1.0.0` (current), `1.1.0` (mapping versions; never overwrite) |
| Raw report formats | `droidtrace.androguard.report/1.0`, `apkid.json/1.0`, `quark.json/1.0`, `droidtrace.generic.stdout/1.0` |
| Schema | `shared/evidence-contracts/evidence-contract-v1.schema.json` (generated from models) |
| Location | `shared/evidence-contracts/python/droidtrace_evidence/` (source of truth); generated into `backend/src/droidtrace_evidence/` and `worker/src/droidtrace_evidence/` |
| Licence | First-party (MIT) |

### 3.1 Key Contract Properties

- **Stable fingerprint**: `sha256("droidtrace-finding-v1" ␟ normalize(rule_id) ␟ subject_sha256 ␟ normalize(issue_key) ␟ location_key)` — excludes non-deterministic fields
- **Grouping kinds**: `same_rule_duplicate`, `cross_engine_agreement`, `similar`, `correlated` — `constitutes_confirmation = False` (corroboration ≠ proof)
- **Re-normalization**: `POST /api/v1/analysis/engine-runs/{id}/renormalize` reads stored raw report, applies new normalizer version, preserves prior representation
- **Coverage map**: Per-surface (manifest, dex_classes, dex_strings, permissions, archive_members, behavioural_rules) with `1.0` = full, `0.0` = none, absent = not analysed

---

## 4. AI / LLM Providers (Phase 13, Opt-In)

| Provider | Mode | Configuration | Verification |
|----------|------|---------------|--------------|
| **Ollama (local)** | Local-first, default | `AI_PROVIDER=ollama`, `AI_PROVIDER_BASE_URL=http://ollama:11434`, `AI_PROVIDER_MODEL=qwen2.5:0.5b`, `EXTERNAL_CALLS_ENABLED=false` | Live verified 2026-10-25: health, brief generation, assessment passed with `external_transfer=false`; stopping Ollama produced `AI_UNAVAILABLE` with no fallback; restart recovered |
| **OpenAI-compatible** | External, opt-in | `AI_EXTERNAL_PROVIDER_ENABLED=true`, `AI_PROVIDER_API_KEY`, per-request `consent=true` + reference | One opt-in NVIDIA endpoint verified 2026-10-25 (ADR-023); other providers fake-tested |
| **Disabled** | Default | `AI_BRIEF_ENABLED=false` | Capability status returns `enabled=false` with reason |

### 4.1 AI Safety Guarantees (Verified)

- **No canonical mutation**: Regression test `test_the_brief_cannot_modify_canonical_findings_or_scores` — service has no update path to findings, scores, coverage, opacity, graph, artifacts
- **Citation checking**: Claims must cite finding IDs in report context; unknown/missing/classification-incompatible citations rejected → `rejected_claims` with reason; text withheld from ordinary responses
- **Status labelling**: Passing check = `citation_resolved` (structural, not semantic); `insufficient_evidence` is first-class; pre-2026-10-25 `supported` coerced on read
- **Prompt injection defence**: Artifact-visible strings delimited and labelled untrusted; no model instructions executed server-side
- **Privacy**: Local-only by default; external requires separate config + per-request consent + reference; context = finding metadata only (no artifact bytes, evidence payloads, provenance)

---

## 5. Threat Intelligence Providers (Phase 14, Opt-In)

| Provider | Query Types | Endpoint | Verification |
|----------|-------------|----------|--------------|
| **MalwareBazaar** | `sha256` (artifact_hash) | `https://mb-api.abuse.ch/api/v1/` | Fixed endpoint, `Auth-Key` header, request body validated; fake transport asserts URL/header/body |
| **URLhaus** | `url`, `domain`, `ipv4` (host) | `https://urlhaus-api.abuse.ch/v1/` | Host lookup + URL lookup; IPv6 refused locally; fake transport validates shape |

### 5.1 Provider Safety

- **Fixed endpoints**: Hardcoded in code; caller-supplied URLs rejected
- **Credential binding**: Cache tokens bound to `case_id/provider/query_type/digest` context; cross-case decryption fails
- **Rate limiting**: 429 → `rate_limited` status (not a miss); recorded with HTTP status
- **Disabled provider**: Returns `stale` cache (if fresh) or `disabled` — never contacts provider
- **Consent required**: Every lookup requires `consent=true` + reference; audit event recorded

---

## 6. Verification Methodology

### 6.1 What "Verified" Means Here

| Claim Level | Standard |
|-------------|----------|
| **Implemented** | Code exists, compiles, type-checks, lints |
| **Tested** | Unit/integration tests pass (backend 89% coverage gate, frontend 70%+) |
| **Live verified** | Executed against running Docker Compose stack; exact commands and outputs recorded |
| **UNVERIFIED** | Explicitly not run in this environment (e.g., GitHub Actions, MinIO product image, real malware samples) |

### 6.2 Live Verification Commands (Reproducible)

```bash
# 1. Start stack (uses verified RustFS S3 fallback)
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait

# 2. Verify all services healthy
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml ps
# postgres, redis, minio (RustFS), api, frontend => healthy; worker => healthy

# 3. Verify worker isolation
docker exec droidtrace-worker id                    # uid=1000(appuser)
docker exec droidtrace-worker ls /var/run/docker.sock  # No such file
docker exec droidtrace-worker grep -E "CapEff|NoNewPrivs" /proc/self/status
# CapEff: 0000000000000000
# NoNewPrivs: 1

# 4. Run live end-to-end Phase 04 check
python scripts/live_phase04_check.py
# Verifies: case creation → artifact upload → job submission → 3 engines → findings → re-normalization

# 5. Verify AI local path (Phase 13)
# Requires Ollama container on private bridge with cloud disabled
curl -X POST http://localhost:8000/api/v1/ai/status       # {"enabled":true,"provider":"ollama",...}
curl -X POST http://localhost:8000/api/v1/cases/{id}/generate ...
curl -X POST http://localhost:8000/api/v1/cases/{id}/briefs ...

# 6. Run test suites
npm run ci              # All lint/typecheck/test (frontend + backend + worker)
cd backend && uv run pytest tests -q --cov=src/droidtrace --cov-fail-under=80
cd worker && uv run pytest tests -q
cd frontend && npm run test && npm run typecheck && npm run lint
```

### 6.3 What Was NOT Verified (Explicitly UNVERIFIED)

| Item | Reason |
|------|--------|
| **GitHub Actions CI** | No remote repository in this environment; commands run locally instead |
| **MinIO product image** | Registry denies pull; S3 wire protocol verified against live RustFS |
| **Real malware samples** | Corpus is synthetic (purpose-built insecure + benign APKs); no detection rate claimed |
| **Worker coverage gate** | Measurement unreliable (tracer loses async frames); project gate = backend 80% |
| **MobSF integration** | Evaluated, deliberately not integrated (separate service, network path forbidden by ADR-007) |
| **External AI providers (other than one NVIDIA run)** | Fake-tested; no DPA/data-transfer review recorded |
| **Hosted multi-tenant deployment** | Local workstation is primary target; Kubernetes/Helm are future evolution |

---

## 7. Licence Compliance Status

| Component | Licence | Obligation | Status |
|-----------|---------|------------|--------|
| Androguard | Apache-2.0 | Reproduce licence + attribution | ✅ Recorded in `THIRD_PARTY_NOTICES.md` |
| APKiD | GPL-3.0 (or commercial) | Reproduce GPL + source offer **or** use commercial licence | ⚠️ **Open**: commercial licence not obtained; GPL obligations apply if distributed |
| Quark Engine | GPL-3.0 | Reproduce GPL + source offer | ⚠️ **Open**: same as APKiD |
| Quark rules | No upstream licence | Ambiguity recorded as open question | ⚠️ **Open**: clarification needed from upstream |
| MinIO | AGPL-3.0 | Source offer if modified/distributed | ✅ Using RustFS (Apache-2.0) fallback for local; MinIO path for production |
| FastAPI, SQLAlchemy, etc. | MIT/BSD/Apache-2.0 | Attribution | ✅ Standard |

> **Note**: The copyleft engines (APKiD, Quark) are invoked as **separate programs** via subprocess; DroidTrace does not link their code. On a common reading of the GPL this is "mere aggregation" and the worker image does not become a GPL work. However, **distribution of the worker image must still reproduce the GPL text and offer corresponding source**. This is a product decision (see `THIRD_PARTY_NOTICES.md` §4).

---

## 8. Security Verification Summary

| Property | Verification |
|----------|--------------|
| **Immutable evidence** | SHA-256 on ingest → verified on commit → re-verified on read; original APKs never overwritten |
| **Worker isolation** | `network_mode: none`, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs, tmpfs `/tmp`, no Docker socket |
| **No APK execution in API** | API only streams uploads; worker executes engines via `subprocess.run(args_list, timeout, capture_output=True)` |
| **Subprocess safety** | Fixed engine paths (`/app/engines/*`); no `shell=True`; args never user-controlled |
| **Zero egress default** | Worker `network_mode: none`; API external calls opt-in per operation with consent |
| **Secrets management** | Docker secrets (`_FILE` suffix); never in env, logs, Git; `.env` gitignored |
| **Audit trail** | Immutable append-only table with hash chain (ADR-014); every operation audited |
| **AI grounding** | Citations mandatory; `citation_resolved` ≠ supported; `insufficient_evidence` first-class; rejected claims withheld |

---

## 9. Version Pinning and Reproducibility

| File | Purpose |
|------|---------|
| `backend/pyproject.toml` + `backend/uv.lock` | Backend dependencies (pinned, hashed) |
| `worker/pyproject.toml` + `worker/uv.lock` | Worker dependencies (pinned, hashed) |
| `worker/Dockerfile` | Engine versions, Quark rule commit + digest, isolated venv |
| `frontend/package.json` + `frontend/package-lock.json` | Frontend dependencies |
| `infra/docker-compose.yml` | Service images (PostgreSQL 16, Redis 7, MinIO/RustFS) |
| `shared/evidence-contracts/` | Contract v1.0, normalizer v1.0.0/1.1.0, raw report formats |
| `docs/third-party/inventory.json` | Machine-readable third-party inventory |

All versions are **pinned**; no floating dependencies. Builds are reproducible given the lockfiles and Dockerfile.

---

## 10. References

- `THIRD_PARTY_NOTICES.md` — Full licence notices and integration details
- `docs/third-party/inventory.json` — Machine-readable inventory
- `docs/reports/PHASE-04-REPORT.md` — Phase 04 verification evidence (engines, contract)
- `docs/reports/PHASE-13-REPORT.md` — Phase 13 verification evidence (reports, packages, AI briefs)
- `docs/reports/PHASE-14-REPORT.md` — Phase 14 verification evidence (threat intel, YARA, retention)
- `docs/decisions/ADR-003.md` — Artifact storage (interface-first, content-addressed)
- `docs/decisions/ADR-005.md` — Evidence contract (versioned, loss-aware)
- `docs/decisions/ADR-007.md` — Network policy (zero egress, opt-in)
- `docs/decisions/ADR-010.md` — AI grounding (citations mandatory, no canonical mutation)
- `docs/decisions/ADR-011.md` — Worker isolation (no DB/OS credentials, internal API only)
- `docs/decisions/ADR-016.md` — Backward-slice deferred
- `docs/decisions/ADR-017.md` — Packages explicitly unsigned
- `AGENTS.md` — Engineering invariants and phase operating rules

---

*Document version: 1.0 | Generated from live verification evidence | DroidTrace PS-02*