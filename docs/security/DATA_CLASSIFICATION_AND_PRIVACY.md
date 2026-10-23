# DroidTrace Data Classification and Privacy Rules

**Version:** 1.0
**Date:** 2026-10-18
**Phase:** 00 — Authoritative Requirements and Product Scope
**Status:** Draft — Pending security review

---

## 1. Data Classification Taxonomy

| Class | Label | Description | Examples |
|-------|-------|-------------|----------|
| **C0** | **PUBLIC** | No sensitivity; safe for public disclosure | Documentation, generic architecture diagrams, public threat intel feeds |
| **C1** | **INTERNAL** | Operational data; not secret but not for public | Configuration (non-secrets), system metrics, anonymized usage stats (if opted in) |
| **C2** | **SENSITIVE** | Business/analysis data; disclosure could aid attacker or violate privacy | Case metadata, finding summaries, triage scores, graph topology, SBOM component lists |
| **C3** | **HIGHLY SENSITIVE** | Forensic evidence; direct artifact content or derived detail | Original APKs, extracted DEX/resources/native libs, raw engine outputs, dynamic traces, certificates, private keys |
| **C4** | **RESTRICTED** | Secrets, credentials, PII, legal hold material | API keys, database passwords, TLS certs, analyst PII, legal hold tags, AI prompts with case context |

---

## 2. Data Inventory and Handling Rules

| Data Category | Class | Storage | Retention | Encryption | Access Control | External Transfer |
|---------------|-------|---------|-----------|------------|----------------|-------------------|
| **Original APK / Artifact** | C3 | ArtifactStore (immutable, content-addressed) | User-defined + legal hold | At-rest (FS encryption / MinIO SSE) | Case RBAC + artifact ownership | **NEVER** without explicit per-case consent |
| **Extracted Files (DEX, res, native)** | C3 | ArtifactStore (derived, parent link) | Same as parent | At-rest | Case RBAC | **NEVER** without explicit consent |
| **Static Findings (normalized)** | C2 | PostgreSQL (findings table) | Case retention | At-rest (PG TDE) + column-level for sensitive fields | Case RBAC | Opt-in for TI enrichment only (hashes, not content) |
| **Raw Engine Outputs** | C3 | ArtifactStore (derived artifact) | Same as parent analysis run | At-rest | Case RBAC + engine run ownership | **NEVER** |
| **Runtime Traces (dynamic)** | C3 | ArtifactStore (imported trace) | Case retention | At-rest | Case RBAC | **NEVER** without explicit consent |
| **Certificates / Keys** | C3/C4 | PostgreSQL (certs table) + ArtifactStore (full chain) | Case retention | At-rest + column encryption for private keys | Case RBAC + key custodian role | **NEVER** |
| **SBOM / Dependency Data** | C2 | PostgreSQL (sbom_components) | Case retention | At-rest | Case RBAC | Opt-in for vuln matching (PURLs only) |
| **Vulnerability Matches** | C2 | PostgreSQL (vuln_matches) | Case retention | At-rest | Case RBAC | Opt-in for TI enrichment |
| **Evasion Indicators** | C2 | PostgreSQL (findings (category=evasion)) | Case retention | At-rest | Case RBAC | Opt-in for TI enrichment |
| **Investigation Graph** | C2 | PostgreSQL (graph_nodes, graph_edges) | Case retention | At-rest | Case RBAC | **NEVER** (graph structure reveals case internals) |
| **Triage Scores** | C2 | PostgreSQL (analysis_runs.score) | Case retention | At-rest | Case RBAC | **NEVER** |
| **Case Metadata** | C2 | PostgreSQL (cases) | Case retention + 1 year | At-rest | Case RBAC + admin | **NEVER** |
| **Audit Events** | C2 | PostgreSQL (audit_events, append-only) | 7 years / compliance | At-rest + hash chain | Admin only | **NEVER** |
| **Reports / Exports** | C2/C3 | Report snapshot in PostgreSQL (`reports.payload`); PDF and evidence package in the artifact store | Case retention | At-rest | Case RBAC; every PDF/package download audited | No automatic transfer; an authorized reader controls the download |
| **Credentials / API Keys** | C4 | `.env` / Docker secrets / Vault | Rotated per policy | At-rest (secrets manager) + in-memory only | Service accounts only | **NEVER** |
| **AI Prompts / Responses** | C3 | PostgreSQL (`ai_briefs`: response content, prompt and response digests; the full prompt is not stored) | Case retention | At-rest | Case RBAC + brief ownership | Opt-in only; provider DPA required. The prompt contains bounded finding metadata, not artifact bytes or evidence payloads |
| **Offline TI Snapshots / Indicators** | C1/C2 | PostgreSQL (`intel_snapshots`, `intel_indicators`) | Deployment-global until explicitly replaced; indicators carry validity dates | At-rest | Authenticated read; import/activate is admin-only | **NEVER**; imported from an operator-supplied bundle |
| **Provider Query History** | C2 | PostgreSQL (`intel_provider_queries`) | Case retention/cascade | At-rest; the raw lookup value is not stored, only its type and SHA-256 digest | Case read for history; admin for provider configuration | Only the canonical indicator and credential leave the deployment, after per-lookup consent |
| **Provider Response Cache** | C2 | PostgreSQL (`intel_provider_cache`) | `INTEL_CACHE_TTL_SECONDS` (default 24h), or explicit case purge | At-rest plus AES-256-GCM application encryption under `INTEL_CACHE_ENCRYPTION_KEY` | Case-scoped; no cross-case reuse | Nothing leaves; the cache holds a bounded provider summary, not a raw third-party document |
| **YARA Rule Packs** | C2/C3 | PostgreSQL (`yara_packs`), exact rule text plus digest | Deployment-global; one active at a time. This release has no delete route, so replaced packs remain stored and inactive | At-rest | Admin create/activate; worker reads via its internal token | **NEVER**; no runtime download |
| **Deletion Tombstones** | C2 | PostgreSQL (`data_tombstones`) | Retention/compliance period; no case FK | At-rest | Internal/administrative | **NEVER** |

---

## 3. Privacy Rules by Deployment Mode

### 3.1 Local Workstation (Default)

- **Zero network egress** by default (ADR-007)
- All C2–C4 data remains on analyst's machine
- No telemetry, no update checks, no phone-home
- Backups: `docker compose exec pg_dump` → local encrypted archive
- Deletion: `docker compose down -v` destroys all data (with warning)

### 3.2 Hosted / Team Server (Future)

- TLS everywhere (mTLS for service-to-service)
- Database encryption at rest (PG TDE or LUKS)
- Secrets in Vault / Docker secrets / SealedSecrets
- Network policies: API ingress only; worker/db/internal no egress
- Audit logs forwarded to SIEM (configurable)
- Multi-tenant: Case-level RBAC + row-level security
- Data residency: Single-region deployment; no cross-region replication without consent

### 3.3 Air-Gapped / Classified

- All external transfers **technically impossible** (no network path)
- Local vulnerability DB (grype/OSV mirror updated via sneakernet)
- Local AI (Ollama/llama.cpp) only
- Threat intel: Manual MISP/STIX import via USB-diode
- Hardware-bound licensing if required
- TEMPEST/EMSEC considerations for display/print — *out of scope for software*

---

## 4. Consent and Authorization for External Transfers

### 4.1 Consent Model

| Transfer Type | Consent Required | Granularity | Revocation |
|---------------|------------------|-------------|------------|
| **Vulnerability lookup (OSV/NVD)** | Per-case toggle + per-scan confirm | Case-level | Disable toggle → no future lookups |
| **Threat intelligence enrichment** | Per-indicator confirmation plus a free-text consent reference | Indicator-level, case-scoped | Disable the provider or purge the case cache; query history remains the audit record |
| **AI brief (external LLM)** | Per-brief confirm dialog | Brief-level | Per-brief; previous briefs retained |
| **Dependency update check** | Manual admin action | Instance-level | N/A (manual) |
| **Anonymous usage telemetry** | Explicit opt-in at setup | Instance-level | Disable in config → immediate stop |

### 4.2 Consent Record (Immutable)

```json
{
  "consent_id": "uuid",
  "case_id": "uuid|null",
  "user_id": "uuid",
  "service": "osv|virustotal|maltiverse|openai|anthropic|custom",
  "purpose": "vuln_match|ti_enrichment|ai_brief|dependency_audit",
  "data_categories": ["package_names", "finding_summaries", "evidence_refs"],
  "data_sample_hash": "sha256:...",
  "granted_at": "ISO8601",
  "revoked_at": "ISO8601|null",
  "ip_address": "192.168.x.x",
  "user_agent": "..."
}
```

---

## 5. Secrets and Credential Handling

### 5.1 Secret Categories

| Secret | Storage | Rotation | Access |
|--------|---------|----------|--------|
| **PostgreSQL password** | Docker secret / `.env` (dev) | 90 days | API, Worker (read-only) |
| **Redis password** | Docker secret | 90 days | API, Worker |
| **MinIO root credentials** | Docker secret | 90 days | API, Worker (via API) |
| **JWT signing key** | Docker secret / Vault | 180 days | API (sign/verify) |
| **OIDC client secret** | Docker secret / Vault | Per provider policy | API |
| **External API keys (VT, OpenAI)** | Vault / Docker secret (never `.env` in prod) | Per provider | API (only during consented call) |
| **TLS certificates** | cert-manager / Let's Encrypt / manual | Auto (LE) / 1 year | Ingress controller |

### 5.2 Secret Handling Rules

1. **Never in Git** — `.env` in `.gitignore`; `.env.example` with placeholders only
2. **Never in logs** — Structured logging redacts `Authorization`, `Cookie`, `X-API-Key`, password fields
3. **Never in DB** — Except hashed API keys (Argon2) for automation accounts
4. **Memory only** — Worker receives secrets via environment; not written to disk
5. **Rotation** — Automated where possible; manual runbook for others
6. **Compromise response** — Revoke → rotate → audit access logs → notify

---

## 6. Data Lifecycle Operations

### 6.1 Retention Policies (Default)

| Data | Default Retention | Configurable | Legal Hold |
|------|-------------------|--------------|------------|
| Original artifacts | Indefinite | Yes (per case) | Yes |
| Derived artifacts | Same as parent | Yes | Yes |
| Findings/evidence | Same as case | Yes | Yes |
| Raw engine outputs | Same as analysis run | Yes | Yes |
| Dynamic traces | Same as case | Yes | Yes |
| Audit events | 7 years | Yes (compliance) | Yes |
| AI briefs | Same as case | Yes | Yes |
| Offline TI snapshots and YARA packs | Deployment-global until replaced | No per-case policy | N/A (not case-owned) |
| Provider response cache | 24 hours (`INTEL_CACHE_TTL_SECONDS`) | Yes (deployment) | N/A (cache, not evidence) |
| Case metadata | Case retention + 1 year | Yes | Yes |

### 6.2 Deletion Operations

| Operation | Scope | Verification |
|-----------|-------|--------------|
| **Soft delete case** | Marks case `deleted_at`; hides from UI; retains data | API: `GET /cases/{id}` → 404; `GET /cases/{id}?include_deleted` → 200 |
| **Hard delete case** | Removes case-owned artifacts, findings, graph, reports, briefs, intelligence queries/cache and derived bytes; writes durable tombstones. The case-delete/retention audit event survives with `case_id = NULL`, and bytes shared with another artifact record are preserved. | Manifest verification: deleted object ids gone from ArtifactStore + DB; shared bytes still resolve; backup restore is refused by tombstone |
| **Purge artifact** | Removes specific artifact + derived children (if force) | Integrity manifest shows missing; DB references cleaned |
| **Retention preview/run** | Admin-only dry-run (`/retention/preview`) and explicit run (`/retention/run`); legal hold excludes a case; a scheduled invocation is deployment tooling, not built in | Preview changes nothing; run is audited per case (`retention_pruned`) and as `case_delete`; failures are reported by case id |

### 6.3 Backup and Restore

- **Backup**: `pg_dump --format=custom` + ArtifactStore filesystem snapshot (rsync / MinIO replication)
- **Restore**: New DB → `pg_restore` → ArtifactStore sync → integrity verification manifest
- **Test**: Monthly automated restore to staging; verify 10 random cases end-to-end
- **Encryption**: Backup archives encrypted (age/GPG); keys in Vault

---

## 7. Incident Response for Data Exposure

| Scenario | Detection | Containment | Notification | Recovery |
|----------|-----------|-------------|--------------|----------|
| **Artifact exfiltration** | Egress firewall alert / audit log | Block network; revoke API keys | Admin + case owner (within 1h) | Rotate secrets; verify integrity; forensic image |
| **Secret leakage in logs** | Log scanner (CI/grep) | Rotate secret; purge logs | Admin (immediate) | New secret; verify no unauthorized access |
| **AI prompt leakage** | Consent audit / provider notification | Revoke provider key; disable AI | Admin + case owner | Regenerate briefs locally; audit prompt hashes |
| **Database breach** | IDS / audit anomaly | Read-only mode; isolate network | Admin + legal (per compliance) | Restore from backup; verify integrity; rotate all secrets |

---

## 8. Compliance Considerations

| Regulation | Applicable Data | Controls |
|------------|-----------------|----------|
| **GDPR** | Analyst PII (audit logs, user table) | Right to access/erase; DPA for processors; 72h breach notice |
| **CCPA** | California analyst data | Opt-out of sale (N/A — no sale); access/deletion rights |
| **ITAR/EAR** | Malware samples, technical data | Air-gap deployment; no foreign person access without license |
| **ISO 27001** | All C2–C4 | A.8 asset management; A.12 logging; A.13 comms security |
| **SOC 2 Type II** | Audit events, access controls | CC6.1–CC6.8 logical access; CC7.2 monitoring |

---

## 9. Privacy by Design Checklist (Per Feature)

- [ ] **Data minimization**: Only collect/process data necessary for function
- [ ] **Purpose limitation**: Data used only for declared analysis purpose
- [ ] **Storage limitation**: Retention policies defined and enforced
- [ ] **Integrity/confidentiality**: Encryption at rest + in transit; access controls
- [ ] **Accountability**: Audit logs for all access/modification/deletion
- [ ] **Transparency**: User sees what data exists, where, retention
- [ ] **User control**: Export, delete, restrict processing per case
- [ ] **No surprise egress**: Every external call requires explicit consent

---

## 10. Unresolved Privacy Questions

| Question | Impact | Status |
|----------|--------|--------|
| **Legal hold implementation** | Case deletion blocked; audit trail preserved | **Implemented (Phase 14)**: a held case is excluded from retention and refuses soft/permanent deletion; the flag is set through the Phase 2 retention API |
| **Cross-border data transfer (hosted mode)** | EU/US data residency | Deferred to Phase 16 |
| **Analyst PII in audit logs** | GDPR right to erasure vs. audit integrity | Pseudonymization design needed |
| **AI prompt retention vs. model training** | Provider may retain for training | Require provider DPA; local-only default |
| **Forensic chain of custody** | Hash verification + custody log | Phase 02 artifact manifest + Phase 11 audit |

---

*Document version: 1.1 | Phase 00 deliverable; Phase 14 update (offline snapshots, case-scoped provider cache, YARA packs, tombstones, legal hold). Next review: Phase 16 hosted deployment and DPA review*