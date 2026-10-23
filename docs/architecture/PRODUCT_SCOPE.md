# DroidTrace Product Scope

**Version:** 1.0
**Date:** 2026-10-18
**Phase:** 00 — Authoritative Requirements and Product Scope
**Status:** Draft — Pending stakeholder review

---

## 1. Intended Users

| Persona | Description | Primary Workflows |
|---------|-------------|-------------------|
| **Security Analyst / Malware Reverse Engineer** | Professional analyst investigating suspicious Android applications. Needs deep static/dynamic evidence, provenance, and reproducible findings. | Upload APK → review static findings → examine certificates/SBOM → inspect evasion indicators → correlate via graph → generate report |
| **Digital Forensics Examiner** | Law enforcement or corporate investigator preserving evidence chain of custody. Requires immutable originals, audit trails, and court-ready exports. | Create case → ingest artifacts with integrity verification → document analysis steps → export evidence package with manifests |
| **Application Security Engineer** | Developer/security team assessing first-party or third-party Android apps for risk. Needs triage scoring, vulnerability matching, and CI/CD integration. | Batch upload → review triage scores → drill into CVE matches → export SBOM → track remediation |
| **Threat Intelligence Researcher** | Researcher correlating indicators across campaigns. Needs graph comparison, indicator normalization, and offline operation. | Import multiple APKs → compare graphs → enrich with TI (opt-in) → export indicators |

**Non-Users (Explicit Non-Goals):**
- End users seeking "is this app safe?" consumer verdicts
- Automated app store scanning at massive scale (no horizontal scaling design in Phase 0–2)
- Runtime protection / RASP / on-device agent

---

## 2. Core Investigator Workflow

```mermaid
flowchart TD
    A[Create Case] --> B[Ingest Artifact(s)]
    B --> C{Validate & Preserve}
    C -->|SHA-256, immutability| D[Static Analysis Pipeline]
    C -->|derived artifacts| D
    D --> E[Manifest / Resources / Bytecode]
    D --> F[Certificates / SCA / SBOM]
    D --> G[Evasion / Nested / Native]
    E --> H[Normalized Findings + Evidence]
    F --> H
    G --> H
    H --> I[Optional: Dynamic Evidence Import]
    I --> J[Investigation Graph]
    J --> K[Triage Score + Opacity + Coverage]
    K --> L[Report / Evidence Package / AI Brief]
    L --> M[Export / Handoff]
```

**Key Principles:**
- **Evidence-first**: Every finding references immutable evidence (file, offset, rule, engine output).
- **Provenance always**: Tool version, rule version, config digest, timestamps recorded for every analysis step.
- **Honest states**: `UNKNOWN`, `PARTIAL`, `SKIPPED`, `FAILED`, `NOT_APPLICABLE` are first-class — never collapsed to "clean".
- **Local-first**: No network egress without explicit user consent per operation.
- **Reproducibility**: Same inputs + same versions → identical outputs.

---

## 3. Principal Capabilities

### 3.1 Artifact Ingestion & Preservation (Phase 2)
- Streamed upload with size/timeout limits
- SHA-256 computed on ingest; verified on commit
- Original artifacts stored immutably (write-once semantics)
- Derived artifacts (decompiled, repaired, carved) linked to parent with transform metadata
- Pluggable `ArtifactStore`: local filesystem (Phase 2), S3-compatible (future)
- Detached manifest + integrity verification endpoint

### 3.2 Static Analysis (Phases 4–7)
| Engine / Capability | Output | Evidence Model |
|---------------------|--------|----------------|
| **Androguard** | Manifest parsing, resource enumeration, DEX structure, basic bytecode patterns | Normalized findings with file/offset/rule refs |
| **Quark Engine** | Behavioral rules, taint-style data flows, crypto/API misuse | Rule-matched findings with call graphs |
| **APKiD** | Packer/obfuscator/compiler identification | Packer tags + confidence |
| **Custom Rules (YARA/JSON)** | Manifest permissions, component exposure, certificate patterns, native libs | User-extensible rule packs with versioning |
| **Certificate Analysis** | Chain extraction, validity, self-signed detection, known CA mapping | Certificate objects linked to artifact |
| **SCA / SBOM** | Declared dependencies (from build metadata if present) + inferred from bytecode | SPDX / CycloneDX export; provenance tier labeled |
| **Vulnerability Matching** | CVE/OSV lookup against SBOM components (offline DB + opt-in online) | Match records with evidence provenance |
| **Evasion Detection** | ZIP structure anomalies, extra fields, overlapping entries, nested APK/DEX/ELF, string decoding | Indicator findings with severity + evidence |

### 3.3 Dynamic Evidence (Phase 8)
- **Replay-first**: Import Frida/ADB traces (JSON/protobuf) → deterministic replay in UI
- **Live capture (gated)**: Authorized lab devices/emulators only; explicit consent; separate sandbox decision
- Event schema: syscalls, network, IPC, file ops, crypto, reflection, native loads

### 3.4 Correlation & Reasoning (Phases 9–10)
- **Investigation Graph**: Nodes = artifacts, findings, certificates, indicators, dynamic events. Edges = observed (extraction, call, flow) vs inferred (heuristic, TI enrichment). Provenance on every edge.
- **APK Comparison**: Side-by-side diff of manifests, certificates, findings, graph neighborhoods.
- **Triage Score**: Deterministic, versioned formula. Contributions: finding severity × confidence, evasion indicators, certificate anomalies, opacity (unknowns), coverage (analyzed surface). **Not a malware probability.**

### 3.5 Reporting & AI Assistance (Phase 13)
- **Formats**: JSON (machine-readable), PDF (human-readable), Portable Case Export (manifest + all artifacts + findings + graph)
- **AI Brief**: Opt-in, evidence-grounded narrative. Every claim cites finding/evidence ID. Never modifies canonical findings or score. Local LLM default; external provider opt-in with consent.

### 3.6 Threat Intelligence (Phase 14)
- Offline-first: bundled indicator sets, local matching
- Opt-in external lookups (VT, Maltiverse, etc.) with per-request consent dialog
- Full lifecycle: retention policies, legal hold, secure deletion, audit trail

---

## 4. Deployment Assumptions & Operating Modes

| Mode | Description | Status |
|------|-------------|--------|
| **Local Workstation (Primary)** | Docker Compose: PostgreSQL, Redis, API, Frontend, Worker. Single user or small team. Air-gapped capable. | **Target for Phase 1–2** |
| **Hosted / Server (Future)** | Kubernetes deployment with horizontal worker scaling, object storage, managed DB. Multi-tenant with RBAC. | Deferred — ADR required |
| **Air-Gapped / Classified** | No external network access. All TI/AI/vuln DBs pre-loaded. Hardware-bound licensing if needed. | Design for from start |

**Infrastructure Baseline (Phase 1):**
- PostgreSQL 16+ (structured data, audit, case metadata)
- Redis 7+ (queue, caching, rate limiting)
- MinIO or local filesystem (artifact storage)
- Docker Compose for dev; Helm charts for prod (future)

---

## 5. Data Sensitivity & Privacy Expectations

| Data Class | Sensitivity | Default Handling | External Transfer |
|------------|-------------|------------------|-------------------|
| **Original APK / Artifact** | HIGH — may be malware, proprietary, PII | Local encrypted storage; never executed | **Never** without explicit per-case consent |
| **Extracted Files (DEX, resources, native libs)** | HIGH — same as original | Derived artifact store; immutable parent link | **Never** without explicit consent |
| **Static Findings (normalized)** | MEDIUM — analysis results | Database; versioned with engine/rule provenance | Opt-in for TI enrichment only |
| **Runtime Traces (dynamic)** | HIGH — may contain runtime PII, keys | Local only; replay-only by default | **Never** without explicit consent |
| **Raw Engine Outputs** | MEDIUM — verbose, may contain paths/strings | Stored as raw reports (blob) with digest | **Never** |
| **Case Metadata (names, tags, analysts)** | LOW-MEDIUM | Database; RBAC-protected | Only in hosted multi-tenant mode |
| **Reports / Exports** | MEDIUM-HIGH | Generated on demand; not auto-stored externally | User-controlled |
| **Credentials / API Keys** | CRITICAL | `.env` / secrets manager; never in logs/DB | **Never** |
| **Model Prompts / AI Context** | MEDIUM — may contain case details | Local LLM: never leaves. External: opt-in, redacted per policy | Opt-in only; data handling agreement required |

**Privacy Rules:**
1. **Local-by-default**: Zero network egress in default configuration.
2. **Explicit consent per external call**: No background TI lookups, no auto-update checks that leak case metadata.
3. **Secrets never logged**: Structured logging redacts Authorization headers, file paths, digests in sensitive contexts.
4. **Retention & deletion**: User-initiated purge removes artifacts, derived files, raw reports, DB records, audit entries (with legal-hold exception).
5. **No telemetry**: No usage analytics, crash reporting, or phone-home without explicit opt-in.

---

## 6. Major System Boundaries

```
┌─────────────────────────────────────────────────────────────────┐
│                        DROIDTRACE SYSTEM                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   FRONTEND   │  │     API      │  │   ANALYSIS WORKER    │  │
│  │  (Next.js)   │◄─┤  (FastAPI)   │◄─┤  (Python, isolated)  │  │
│  │  Port 3000   │  │  Port 8000   │  │  No network egress   │  │
│  └──────────────┘  └──────┬───────┘  └──────────┬───────────┘  │
│                           │                       │             │
│                    ┌──────▼───────┐       ┌──────▼────────┐    │
│                    │  POSTGRESQL  │       │  ARTIFACT     │    │
│                    │  (Metadata,  │       │  STORE        │    │
│                    │   Audit,     │       │  (Local FS /  │    │
│                    │   Findings)  │       │   S3-compat)  │    │
│                    └──────────────┘       └───────────────┘    │
│                           │                       │             │
│                    ┌──────▼───────────────────────▼────────┐   │
│                    │            REDIS QUEUE                │   │
│                    │  (Job scheduling, idempotency, locks) │   │
│                    └───────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
       ┌────────────┐  ┌────────────┐  ┌────────────┐
       │  THREAT    │  │   AI/LLM   │  │  VULN DB   │
       │  INTEL     │  │  PROVIDER  │  │  (OSV/NVD) │
       │  PROVIDERS │  │  (OPT-IN)  │  │  (OPT-IN)  │
       └────────────┘  └────────────┘  └────────────┘
              │               │               │
              └───────────────┴───────────────┘
                         │
              EXPLICIT USER CONSENT REQUIRED
              PER OPERATION, PER PROVIDER
```

**Trust Zones:**
- **Zone 0 (Trusted)**: API, Frontend, DB, Queue — authenticated, authorized, audited
- **Zone 1 (Semi-Trusted)**: Worker — processes untrusted files; no network egress; no Docker socket; resource-limited containers
- **Zone 2 (Untrusted/External)**: Threat Intel, AI, Vuln DB — opt-in only; data minimized; egress logged

---

## 7. Explicit Non-Goals

| Non-Goal | Rationale |
|----------|-----------|
| **Real-time/on-device protection** | Different threat model; requires agent architecture |
| **Massive-scale app store scanning** | Horizontal scaling, multi-tenancy, and SLA requirements out of scope for PS-02 |
| **Automated malware verdict / "clean" certification** | Scientifically unsupported; DroidTrace provides evidence and triage priority only |
| **Binary execution / dynamic analysis in API process** | Security invariant: uploaded code never runs in trusted process |
| **Proprietary engine lock-in** | All adapters implement common evidence contract; engines swappable |
| **Consumer-facing "safety score"** | Triage score is for analyst prioritization, not end-user decision |
| **Cloud-only deployment** | Local-first is primary; hosted is optional extension |
| **Automatic evidence upload to cloud sandboxes** | Violates local-first, consent, and chain-of-custody principles |

---

## 8. Unresolved Decisions Requiring Confirmation

| Decision | Options | Impact | Blocking Phase |
|----------|---------|--------|----------------|
| **Official PS-02 requirements** | Retrieve from source vs. proceed with dossier baseline | Scope validity | All |
| **Monorepo vs. multi-repo** | Single repo (frontend/backend/worker) vs. separate repos | CI/CD, versioning, team workflow | P01 |
| **Authentication model** | None (local single-user), OIDC, custom JWT, mTLS | API design, RBAC, hosted mode | P01, P11 |
| **Artifact storage backend** | Local FS only vs. S3/MinIO abstraction from start | P02 implementation complexity | P02 |
| **Dynamic analysis sandbox** | Frida on rooted device, emulator farm, cloud sandbox (Cuckoo/mobSF) | P08 architecture, hardware needs | P08 |
| **AI/LLM provider** | Local (Ollama, llama.cpp) vs. API (OpenAI, Anthropic) vs. both | P13 cost, privacy, offline capability | P13 |
| **Vulnerability database** | OSV (Google), NVD (NIST), GitHub Advisory, local mirror | P06 freshness, licensing, air-gap | P06 |
| **Report templating** | Jinja2/WeasyPrint (PDF), custom React-to-PDF, Pandoc | P13 maintenance, formatting fidelity | P13 |

---

## 9. Assumptions

1. **Python 3.11+** and **Node.js 20+** are available in target environments.
2. **Docker / Podman** and **Docker Compose** for local development.
3. **PostgreSQL 16** and **Redis 7** are acceptable dependencies.
4. **Androguard**, **Quark Engine**, **APKiD** are installable via pip with compatible versions (to be verified in P01).
5. **YARA** and **yara-python** available for custom rules.
6. **Frida** tools available for dynamic trace generation (not necessarily in worker container).
7. Team has authority to make technical decisions; no external mandate overrides security invariants.

---

*Document version: 1.0 | Phase 00 deliverable | Next review: Phase 01 kickoff*