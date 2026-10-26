# DroidTrace User Guide

**Version:** 1.0  
**Date:** 2026-10-26  
**Audience:** Security analysts, forensics examiners, AppSec engineers  
**Scope:** End-to-end usage of the DroidTrace analyst workbench

---

## 1. Getting Started

### 1.1 What is DroidTrace?

DroidTrace is an **AI-assisted Android application security and forensic analysis platform**. It accepts Android application packages (APKs), preserves originals immutably, runs isolated static/dynamic analysis engines, and presents evidence-grounded findings, investigation graphs, and explainable triage scores in an analyst workbench — with a **local-first, zero-egress-by-default** privacy posture.

### 1.2 Key Principles

| Principle | What it means for you |
|-----------|----------------------|
| **Evidence integrity** | Original APKs are never modified; analysis runs on derived copies; SHA-256 verified at every step |
| **Honest states** | No "clean" results — engine failure = `FAILED`, not "clean"; distinct states: `UNKNOWN`, `PARTIAL`, `SKIPPED`, `FAILED`, `NOT_APPLICABLE` |
| **No silent execution** | Uploaded APKs are never executed in the API process; engines run in isolated worker containers |
| **Opt-in external calls** | Threat intel, AI briefs, vulnerability lookups require **explicit per-operation consent** |
| **Local-first** | Zero network egress by default; local Ollama for AI; air-gap capable |

---

## 2. Quick Start

### 2.1 Launch the Platform

```bash
cd infra
cp .env.example .env          # adjust if needed (optional; defaults work)
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait
```

### 2.2 Access the Workbench

| Service | URL |
|---------|-----|
| **Frontend (Analyst Workbench)** | http://localhost:3000 |
| **API Health** | http://localhost:8000/health |
| **API Docs (dev only)** | http://localhost:8000/docs |

### 2.3 Sign In

1. Open http://localhost:3000
2. Click **Sign In** (top right)
3. Enter your API key (or use local mode if configured)
4. The key is validated by the server and kept there — never in the browser

> **Local mode**: If no `API_KEYS` are configured, the API accepts requests without credentials (development only). See `docs/DEVELOPMENT.md`.

---

## 3. Core Workflows

### 3.1 Create a Case

Cases are the **unit of ownership** — every artifact, analysis, and finding belongs to a case.

1. Navigate to **Cases** → **New Case** (or click **+** on Dashboard)
2. Fill in:
   - **Name** (required): e.g., "Suspicious Banking APK - 2026-10-26"
   - **Description** (optional): Context for collaborators
   - **Tags** (optional): e.g., `malware`, `banking`, `triage`
   - **Retention Policy** (optional): e.g., `30d` for auto-archive
   - **Legal Hold** (optional): Prevents deletion
3. Click **Create Case**
4. You're redirected to the **Case Overview**

### 3.2 Upload an Artifact (APK)

1. In the case, go to **Artifacts** tab
2. Click **Upload Artifact**
3. Select APK file (drag & drop or browse)
4. Watch the **real-time progress** (streaming upload, SHA-256 computation)
5. On success: artifact appears with:
   - **SHA-256** (content-addressed identity)
   - **Size**, **MIME type**, **original filename**
   - **Source**: `upload` (or `derived` for engine outputs)
   - **Status**: `committed` (integrity verified)

> **Verification**: Click **Verify** on any artifact to recompute SHA-256 and compare with stored digest.

### 3.3 Start an Analysis

1. Go to **Analysis** tab
2. Click **New Analysis Job**
3. Select:
   - **Artifact** to analyze (from this case)
   - **Engines**: Androguard (manifest/DEX), APKiD (packer/obfuscator), Quark (behavioural rules), Certificates (planned)
   - **Engine versions** (pinned in deployment)
4. Click **Start Analysis**
5. Watch the **job progress** (polled from API):
   - `queued` → `running` → `succeeded` / `failed` / `timed_out`
   - Per-engine task status visible
6. On completion: **Findings** tab populates

> **Idempotency**: Submitting the same artifact + engine set returns the **existing job** — no duplicate work.

### 3.4 Explore Findings

The **Findings** tab is your main working surface.

| Column | Meaning |
|--------|---------|
| **Title / Rule ID** | What the engine observed |
| **Severity** | Normalized: `critical` / `high` / `medium` / `low` / `info` |
| **Confidence** | Engine's own confidence (0–1) or "not reported" |
| **Engine** | Which engine produced it (androguard, apkid, quark) |
| **Evidence Classification** | `observed` / `inferred` / `heuristic` / `ai_interpretation` |
| **Evidence Strength** | `confirmed` / `corroborated` / `single_source` / `weak` / `unknown` |
| **Disposition** | Your conclusion: `accepted` / `rejected` / `investigating` |

**Filters** (server-side):
- **Run**: Which analysis job
- **Engine**: Filter by engine
- **Severity**: Filter by normalized severity

**Finding Detail** (click any row):
- What the engine observed
- Rule title, version, issue key
- Confidence (or "not reported")
- Source artifact SHA-256
- Source location (or reason unavailable)
- Supporting evidence excerpts with IDs/locations
- Remediation (if engine provided)
- Raw output digest, contract/normalizer versions
- Disposition history

**Record a Disposition** (triage action):
1. Click **Set Disposition** on a finding
2. Choose: `accepted` / `rejected` / `investigating`
3. **Required**: Enter a justification (API refuses empty)
4. The finding is **never rewritten** — disposition stored beside it

### 3.5 Coverage & Opacity

Go to **Coverage** tab to understand what was (and wasn't) analyzed.

| Metric | Meaning |
|--------|---------|
| **Triage Priority** | 0–100 composite score (separate from engine scores) |
| **Opacity** | Gaps in analysis (what couldn't be analyzed) — higher = more blind spots |
| **Coverage** | Surface analyzed (manifest, DEX classes, strings, permissions, archive, behavioural) |
| **Contributions** | Breakdown of what drove the triage score (click to expand) |

> **Key insight**: Triage priority, opacity, and coverage are **three separate values** — never merged into one number. A high triage with high opacity means "suspicious but we couldn't see everything."

### 3.6 Evidence Graph

The **Graph** tab shows the investigation graph built from findings.

- **Nodes**: Indicators (URLs, domains, file hashes), artifacts, observations
- **Edges**: Relationships between nodes (e.g., "artifact contains URL", "indicator matches artifact")
- **Filter by relationship type**: `contains`, `matches`, `correlates`, etc.
- **Click an edge** → see the evidence behind it (caveats included)

> **Graph is immutable** — built from a terminal analysis run; `POST /graph/cases/{id}/build` creates a snapshot.

### 3.7 Dynamic Traces (Phase 08+)

If you have dynamic analysis JSONL traces:

1. **Traces** tab → **Upload Trace**
2. Select `.jsonl` file (bounded, digested)
3. View **Timeline** tab for event sequence with origins and limitations
4. **Replay** a committed trace (initiates re-execution)

> **Note**: Live capture (Phase 08) is PARTIAL — not verified in this release.

### 3.8 Threat Intelligence Matching (Phase 14)

#### Import a STIX Snapshot (Admin)

1. **Intelligence** → **Snapshots** → **Import**
2. Upload STIX 2.1 bundle (JSON)
3. Fill: Name, Source, Source Version, License, Redistribution Notes
4. Optionally: **Activate immediately**
5. Snapshot appears as **inactive** (or active if checked)

#### Activate Snapshot

- Only **one snapshot active at a time**
- Click **Activate** on an inactive snapshot → becomes active, previous deactivated

#### Run Re-Check (Matching)

1. In a case with artifacts/analysis: **Intelligence** → **Re-check**
2. Matches latest graph's indicator digests against active snapshot
3. Results show:
   - **Status**: `hit` / `miss` / `not_queried` / `stale`
   - **Matches**: Indicator value, type, name, STIX ID, artifact ID (if hash match)
   - **Provenance**: Full traceability to snapshot and indicator

> **Zero-match honesty**: `not_queried` = "no graph data to match" (not a negative result); `miss` = "queried, no match"; `stale` = "snapshot expired".

#### Provider Lookups (Opt-In)

For deeper enrichment on specific indicators:

1. **Intelligence** → **Lookup** (or from finding detail)
2. Choose provider: **MalwareBazaar** (SHA-256) or **URLhaus** (URL/domain/IPv4)
3. **Required**: Check consent, enter consent reference (ticket ID)
4. Results cached (encrypted, case-scoped); subsequent lookups use cache
4. Cache expiry → `stale` status; disabled provider → `disabled` (never a miss)

### 3.9 YARA Packs (Phase 14)

1. **Intelligence** → **YARA Packs** → **Create Pack**
2. Provide: Name, Version, Source, License, Rules text
3. **Activate** a pack → becomes the single active pack for workers
4. Workers automatically fetch active pack via internal API

### 3.10 Reports & Evidence Packages (Phase 13)

#### Generate a Report

1. **Reports** tab → **Generate Report**
2. Select a **terminal analysis run** (completed job)
3. Report built from **persisted evidence only** — immutable, versioned
4. Report gets a **SHA-256 digest** over canonical content

#### View Saved Reports

- List shows: digest, triage, coverage, opacity, generation time, generating actor
- Click to view full report (findings, engine outcomes, graph, caveats)

#### Download PDF

- Click **Download PDF** on any report
- Rendered by ReportLab from report model (no HTML/browser engine)
- Bounded: 50 MiB, 50 pages, 200 findings — omissions stated in PDF
- Every download audited

#### Create Evidence Package

1. Click **Create Package** on a report
2. Package includes: `report.json`, `report.pdf`, all case artifacts, `manifest.json`
3. **Deterministic ZIP**: fixed timestamps, sorted inventory, manifest digest
4. Package **self-verifies** before storage; download re-verifies recorded digest

#### Verify Package (Offline)

```bash
# No database, network, or case access needed
python -m droidtrace.tools.verify_package package.zip
# Exit codes: 0=verified, 1=failed, 2=unreadable
```

> **Packages are unsigned** — digest establishes integrity relative to recorded package digest, not authenticity/signer identity (ADR-017).

### 3.11 AI Brief (Phase 13, Opt-In)

If enabled (`AI_BRIEF_ENABLED=true`):

1. On a report: **Generate Brief**
2. **Local Ollama** (default): Runs on private Docker bridge, cloud disabled
   - No external transfer; `external_transfer=false`
   - Stopping Ollama → `AI_UNAVAILABLE` (no fallback); restart recovers
3. **External provider** (opt-in): Requires `EXTERNAL_CALLS_ENABLED=true`, `AI_EXTERNAL_PROVIDER_ENABLED=true`, per-request consent + reference
4. Brief shows:
   - **Claims** with citations to finding IDs
   - **Status**: `citation_resolved` (structural, not semantic fact-check) / `insufficient_evidence` / `rejected`
   - **Rejected claims**: Reason, claimed type, citations (model text withheld)
   - **Recommendations** (may cite findings; not evidence)

> **Safety**: AI cannot modify canonical findings, scores, coverage, graph, or artifacts. Citation checking is structural — a claim citing a real finding of compatible classification can still misdescribe it.

### 3.12 Retention & Backup

#### Set Retention Policy

1. **Provenance** → **Retention Policy** (or case settings)
2. Set policy (e.g., `30d` = soft-delete after 30 days)
3. Admin can run retention: **Operations** → **Retention Preview** → **Run Retention**
4. Soft-deleted cases: stop being listed, evidence preserved, restorable

#### Backup a Case

1. **Provenance** → **Backup** → **Create Backup**
2. Bundle includes: case data, all artifacts, manifest
3. **Restore**: From backup bundle (case's own identity preserved; never hands to restorer)

#### Export Case

- **Reports** → **Export STIX**: Intelligence matches as STIX 2.1 bundle
- **Artifacts** → **Manifest**: Detached manifest with all object digests

---

## 4. Understanding States (No Fake Data)

Every screen uses **13 honest states** — no placeholders, no fake metrics:

| State | Meaning | What You See |
|-------|---------|--------------|
| `loading` | Request in flight | Polite spinner |
| `empty` | API answered, nothing there | Way forward (e.g., "No artifacts yet — upload one") |
| `error` | Operation failed | Retry button **only if API said retryable** |
| `partial` | Some data, some missing | Context explaining what's missing |
| `offline` | Request didn't reach API | Retry (never shown as failed *operation*) |
| `unauthorized` | You may not do this | Sign in link or way back |
| `not_found` | Object doesn't exist or belongs to another case | Back to list |
| `unavailable` | Not computed or doesn't exist | Reason why (e.g., "No active snapshot") |
| `not_implemented` | Feature in later phase | What does exist instead |
| `stale` | Data older than you think | Its age (e.g., "Snapshot expired 2 days ago") |

> **Dashboard shows "Unavailable"** rather than zero for metrics the endpoint cannot supply.

---

## 5. API Reference (For Automation)

### 5.1 Authentication

```bash
# Header-based API key
curl -H "X-API-Key: your-key" http://localhost:8000/api/v1/cases
```

### 5.2 Key Endpoints

| Operation | Method + Path | Notes |
|-----------|---------------|-------|
| List cases | `GET /api/v1/cases` | Your cases only; `limit`/`offset` |
| Create case | `POST /api/v1/cases` | `{name, description?, tags?}` |
| Upload artifact | `POST /api/v1/artifacts/upload` | Multipart: `file`, `case_id` (query) |
| Start analysis | `POST /api/v1/analysis/jobs` | `{case_id, artifact_id, engines[]}` |
| List findings | `GET /api/v1/analysis/jobs/{id}/findings` | Filter: `engine`, `severity` |
| Set disposition | `POST /api/v1/analysis/jobs/{id}/findings/{fid}/disposition` | `{disposition, reason}` |
| Get coverage | `GET /api/v1/scoring/cases/{id}` | Triage, opacity, coverage |
| Compute score | `POST /api/v1/scoring/cases/{id}/compute` | Expensive; audited |
| Graph | `GET /api/v1/graph/cases/{id}` | Stored snapshot |
| Import snapshot | `POST /api/v1/intel/snapshots/import` | Multipart: `file`, metadata; admin only |
| Activate snapshot | `POST /api/v1/intel/snapshots/{id}/activate` | Admin only |
| Case matches | `GET /api/v1/cases/{id}/intel/matches` | Latest graph vs active snapshot |
| Provider lookup | `POST /api/v1/cases/{id}/intel/lookup` | Consent required |
| Generate report | `POST /api/v1/cases/{id}/generate` | From terminal run |
| AI brief | `POST /api/v1/cases/{id}/briefs` | Consent if external |

> Full OpenAPI spec: `GET /api/v1/openapi.json` (dev only)

---

## 6. Common Tasks (Cheat Sheet)

### 6.1 "I want to scan an APK and see what's suspicious"

```bash
# 1. Create case
curl -X POST http://localhost:8000/api/v1/cases \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"name": "Scan: sample.apk"}'
# → { "id": "case-uuid", ... }

# 2. Upload APK
curl -X POST "http://localhost:8000/api/v1/artifacts/upload?case_id=case-uuid" \
  -H "X-API-Key: $KEY" -F "file=@sample.apk"
# → { "sha256": "...", "id": "artifact-uuid", ... }

# 3. Start analysis (all engines)
curl -X POST http://localhost:8000/api/v1/analysis/jobs \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"case_id": "case-uuid", "artifact_id": "artifact-uuid",
       "engines": [{"engine":"androguard"},{"engine":"apkid"},{"engine":"quark"}]}'
# → { "id": "job-uuid", ... }

# 4. Poll for completion
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/analysis/jobs/job-uuid
# → wait for "status": "succeeded"

# 5. Get findings
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/analysis/jobs/job-uuid/findings
```

### 6.2 "I want to check if any of my artifacts match known threats"

```bash
# 1. Import & activate a STIX snapshot (admin)
curl -X POST http://localhost:8000/api/v1/intel/snapshots/import \
  -H "X-API-Key: $ADMIN_KEY" \
  -F "file=@threat-intel.json" -F "name=Daily Feed" -F "source=vendor" \
  -F "source_version=2026-10-26" -F "license=proprietary" -F "redistribution_notes=internal" \
  -F "activate=true"

# 2. Run matching on a case
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/cases/case-uuid/intel/matches
# → { "status": "hit", "matches": [...], "snapshot": {...} }
```

### 6.3 "I want to enrich a specific hash via MalwareBazaar"

```bash
curl -X POST http://localhost:8000/api/v1/cases/case-uuid/intel/lookup \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "provider": "malwarebazaar",
    "query_type": "sha256",
    "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "consent": true,
    "consent_reference": "ticket-12345"
  }'
# → { "status": "hit", "summary": {"family": "FakeFamily", "tags": ["apk"]}, "cache_hit": false }
```

### 6.4 "I want to generate a report and share it"

```bash
# 1. Generate report from terminal run
curl -X POST http://localhost:8000/api/v1/cases/case-uuid/generate \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"analysis_run_id": "run-uuid"}'
# → { "report_id": "report-uuid", "digest": "sha256...", ... }

# 2. Download PDF
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/cases/case-uuid/reports/report-uuid/pdf \
  -o report.pdf

# 3. Create evidence package
curl -X POST http://localhost:8000/api/v1/cases/case-uuid/reports/report-uuid/package \
  -H "X-API-Key: $KEY"
# → { "package_id": "pkg-uuid", ... }

# 4. Download package
curl -H "X-API-Key: $KEY" \
  http://localhost:8000/api/v1/cases/case-uuid/reports/report-uuid/package/download \
  -o evidence-package.zip
```

---

## 7. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|--------------|------------|
| `401 Unauthorized` | Missing/invalid API key | Check `X-API-Key` header; verify key in `API_KEYS` |
| `403 Forbidden` | Role lacks permission | Admin required for snapshot import, retention run, destructive ops |
| `404 Not Found` | Case/artifact doesn't exist or belongs to another principal | Cases are isolated — you only see your own |
| `422 Validation Error` | Request body invalid | Check required fields (e.g., `file` for upload, `consent` for lookup) |
| Job stuck `queued` | Worker not picking up | Check worker logs: `docker compose logs worker`; verify Redis connectivity |
| Job `failed` | Engine error | Check task history: `GET /analysis/jobs/{id}/history`; `tool_failure` = engine crashed |
| `503 Service Unavailable` | Dependency down | Check `/health/ready`; DB/Redis/MinIO must be healthy |
| AI brief: `AI_UNAVAILABLE` | Ollama not running / external disabled | Start Ollama container; check `AI_BRIEF_ENABLED`, `EXTERNAL_CALLS_ENABLED` |
| Matching: `not_queried` | No graph data | Build graph: `POST /graph/cases/{id}/build` (needs analysis run with findings) |
| Matching: `stale` | Snapshot expired | Check `valid_until`; import fresh snapshot or extend validity |

---

## 8. Security & Privacy Checklist

Before using DroidTrace with sensitive data:

- [ ] **Local mode only** — No `API_KEYS` configured (dev) OR proper API keys with roles set
- [ ] **Worker isolation verified** — `docker exec droidtrace-worker grep CapEff /proc/self/status` shows `0000000000000000`
- [ ] **No Docker socket** — `docker exec droidtrace-worker ls /var/run/docker.sock` → not found
- [ ] **Network egress disabled** — Worker `network_mode: "none"` confirmed
- [ ] **Secrets in Docker secrets** — Not in `.env`, not in logs, not in Git
- [ ] **External calls disabled** — `EXTERNAL_CALLS_ENABLED=false` (default); `AI_BRIEF_ENABLED=false` (default)
- [ ] **Consent workflow understood** — Every external call requires explicit per-request consent
- [ ] **Retention policy set** — Cases auto-archive per policy; legal hold for evidence preservation
- [ ] **Backup tested** — Run backup/restore drill before relying on it

---

## 9. Limitations & Known Gaps

| Area | Limitation |
|------|------------|
| **Dynamic analysis** | Live capture (Phase 08) PARTIAL — replay works, live not verified |
| **Certificate analysis** | Planned adapter — not yet integrated |
| **MobSF** | Not integrated (separate service, network path forbidden) |
| **Real malware detection rates** | No labelled corpus; synthetic fixtures only |
| **AI brief** | Single local model verified (`qwen2.5:0.5b`); citation checking structural, not semantic |
| **Packages** | Unsigned — integrity only, not authenticity |
| **Coverage gate** | Worker coverage measurement unreliable; backend gate = 80% |
| **Hosted CI** | Not evidenced in this environment (no git remote) |
| **MinIO product** | Image not pullable; RustFS S3 fallback used for local |

---

## 10. Further Reading

| Document | Purpose |
|----------|---------|
| `DROIDTRACE_ARCHITECTURE.md` | System context, components, trust zones, data flows |
| `OPEN_SOURCE_TOOLS_AND_VERIFICATION.md` | Engines, licences, verification evidence |
| `docs/DEVELOPMENT.md` | Local development, testing, troubleshooting |
| `docs/FEATURE_STATUS.md` | Honest status per phase |
| `docs/reports/PHASE-XX-REPORT.md` | Phase completion reports with executed commands |
| `docs/api/api-reference.md` | Complete API reference with policies |
| `docs/frontend/PAGES.md` | Every workbench screen, what it reads, what it can do |
| `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md` | Data classes C0–C4, consent, retention |
| `AGENTS.md` | Engineering invariants (for contributors) |

---

## 11. Support & Feedback

- **Issues**: GitHub Issues (when repository is public)
- **Documentation**: This guide + `docs/` directory
- **Architecture decisions**: `docs/decisions/ADR-XXX.md`
- **Phase reports**: `docs/reports/PHASE-XX-REPORT.md` (evidence-based)

> **Remember**: DroidTrace is a **forensic analysis platform**, not an antivirus. It presents **evidence-grounded observations** for **analyst judgment** — the triage score is a priority signal, not a calibrated malware probability (AGENTS.md §1.4).

---

*User Guide version: 1.0 | DroidTrace PS-02 | Local-first, evidence-grounded, analyst-centric*