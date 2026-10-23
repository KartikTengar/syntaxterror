# ADR-007: External Network Policy — Local-First, Opt-In Only

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 01/14 — Network Policy, Threat Intelligence

## Context

DroidTrace processes potentially sensitive artifacts (malware, proprietary apps, PII). Network egress creates risk:
- **Data exfiltration**: APKs, findings, traces sent to external services
- **Supply chain**: Dependency downloads, container base images
- **Telemetry**: Unwanted usage reporting
- **AI/LLM prompts**: Case context sent to external models
- **Threat intelligence**: Hash/file upload to VT, Maltiverse, etc.
- **Vulnerability databases**: OSV/NVD queries leaking package names

**Principle**: *No network egress without explicit, per-operation user consent.*

## Decision

### 1. Default Network Posture

| Component | Network Access | Enforcement |
|-----------|----------------|-------------|
| **Frontend** | Browser-only (user's machine) | N/A — runs on analyst workstation |
| **API** | Ingress only (port 8000); **no egress** | Docker network: no gateway; egress firewall rule |
| **Worker** | **None** (`network_mode: "none"`) | Docker `--network=none`; no loopback to API |
| **PostgreSQL** | Internal only | Docker network internal; no port mapping |
| **Redis** | Internal only | Docker network internal; no port mapping |
| **MinIO** | Internal only (API ↔ MinIO) | Docker network internal |

**Docker Compose Network Topology:**
```yaml
networks:
  internal:
    driver: bridge
    internal: true      # No gateway → no internet
  frontend:
    driver: bridge      # Only frontend + API ingress
services:
  api:
    networks: [internal, frontend]
  worker:
    network_mode: "none"  # Or internal only, no gateway
  postgres:
    networks: [internal]
  redis:
    networks: [internal]
  minio:
    networks: [internal]
  frontend:
    networks: [frontend]
    ports: ["3000:3000"]
```

### 2. Opt-In External Calls (Consent-Gated)

| Service | Purpose | Consent Model | Data Sent | Default |
|---------|---------|---------------|-----------|---------|
| **Vulnerability DB (OSV/NVD)** | CVE lookup for SBOM | Per-case toggle + per-scan confirm | Package names/versions (PURL) | **Offline**: local OSV mirror / grype DB |
| **Threat Intelligence (VT, Maltiverse, AlienVault)** | Indicator enrichment | Per-indicator confirm dialog | File hash, IP, domain, URL | **Disabled** |
| **AI/LLM Provider (OpenAI, Anthropic, Ollama)** | Investigation brief | Per-brief confirm; provider select | Finding summaries, evidence refs (no raw APK) | **Local only** (Ollama) |
| **Dependency Updates** | `pip`/`npm` audit, Renovate | Manual admin action | Package names | **Disabled** in prod |
| **Container Base Images** | `docker pull` | Build time only (CI) | None at runtime | **Build-time only** |

**Consent UX:**
- **No background/automatic calls** — every external request triggered by explicit user action
- **Consent dialog** shows: target service, data to be sent, purpose, retention policy
- **Audit log** records every external call with consent timestamp
- **Config**: `EXTERNAL_CALLS_ENABLED=false` by default; enable per-service via env

### 3. Local-First Alternatives (Default)

| Capability | External Dependency | Local Alternative |
|------------|---------------------|-------------------|
| Vulnerability matching | OSV API, NVD API | `grype` DB (updated manually), local OSV mirror |
| Threat intelligence | VT, Maltiverse APIs | Bundled indicator sets (YARA, MISP); manual import |
| AI brief | OpenAI, Anthropic | `ollama` / `llama.cpp` local models |
| Dependency updates | GitHub Dependabot, Renovate | Manual `pip-audit` / `npm audit` in CI |

### 4. Build-Time vs Runtime

- **Build time (CI)**: Network allowed for `pip install`, `npm ci`, `docker pull` — pinned digests in lockfiles
- **Runtime (production)**: **No network egress** except explicitly consented operations
- **Development**: `docker compose.override.yml` may add egress for convenience (documented, not default)

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Allow egress by default, block per-service** | Convenience | Violates local-first; hard to audit | Rejected |
| **Proxy all egress (e.g., Squid)** | Visibility, caching | Adds complexity; still needs consent | Deferred — if egress grows |
| **Egress firewall (Cilium, Calico)** | Kubernetes-native | Overkill for Docker Compose | Deferred — Phase 16 |

## Consequences

### Positive
- **Data sovereignty**: APKs, traces, findings never leave without consent
- **Air-gap ready**: Default deployment works in isolated networks
- **Compliance**: GDPR, ITAR, classified — no surprise data flows
- **Trust**: Analysts see exactly what leaves their environment

### Negative
- **Manual updates**: Vulnerability DB, TI feeds require admin action — *documented runbooks*
- **Local AI quality**: Smaller models less capable — *acceptable tradeoff; external opt-in available*
- **Offline CI**: Dependency updates need manual process — *documented; not a runtime concern*

### Risks
- **Accidental egress**: Library calls home (telemetry, update check) — *audit dependencies; `pip-audit`; block in worker*
- **DNS leakage**: Hostname resolution = metadata — *worker `network_mode: none` prevents even DNS*
- **Side channels**: Timing, error messages — *generic error responses; no external service names in logs*

## Validation

- [ ] `docker compose up` → `docker exec worker ping 8.8.8.8` → fails (no network)
- [ ] `docker exec api curl http://example.com` → fails (no gateway on internal network)
- [ ] Frontend → API → Worker flow works entirely on internal network
- [ ] Opt-in flow: Enable TI → consent dialog → API call logged → audit entry created
- [ ] Local vulnerability scan: `grype` runs without internet; finds CVEs in test SBOM
- [ ] Local AI: Ollama container added to Compose → AI brief works without internet

## References

- Phase 01 plan: `PHASE-01-ARCHITECTURE_REPOSITORY_DEVEX.md` §4 (config validation)
- Phase 14 plan: `PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md` §3–5
- Phase 13 plan: `PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md` (AI brief consent)
- ADR-004: Worker Isolation (no network)
- ADR-006: Auth Model (OIDC = external call, opt-in)
- ADR-008: Deployment Mode (local-first)

---

*Decision recorded during Phase 00. **Non-negotiable invariant** — any change requires security review and ADR update.*