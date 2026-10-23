# ADR-010: AI-Generated Explanations — Evidence Grounding and Non-Modification

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 13 — Reports, Evidence Package, AI Brief

## Context

DroidTrace includes an AI-assisted investigation brief (Phase 13) to help analysts understand findings. Risks:
- **Hallucination**: AI invents findings, misstates evidence, hallucinates code
- **Authority confusion**: AI narrative mistaken for canonical finding
- **Data leakage**: Case details sent to external LLM without consent
- **Score manipulation**: AI modifies triage score or finding severity
- **Audit gap**: AI output not traceable to evidence

## Decision

### 1. Core Invariants (Non-Negotiable)

| Invariant | Enforcement |
|-----------|-------------|
| **AI never modifies canonical data** | AI writes only to `ai_brief` table; never to `findings`, `evidence`, `scores`, `graph` |
| **Every AI claim cites evidence** | Brief schema requires `evidence_refs` per paragraph; UI shows citation links |
| **AI is opt-in, off by default** | Feature flag `AI_BRIEF_ENABLED=false`; per-case enable; per-brief consent |
| **Local-first LLM** | Default: Ollama/llama.cpp on localhost; external provider requires explicit selection |
| **No APK content in prompts** | Prompts use finding summaries, evidence refs, metadata — never raw bytes, DEX, strings |
| **Prompt/response audited** | Full prompt + response logged (redacted) with hash; retained per data lifecycle policy |

### 2. AI Brief Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    AI BRIEF GENERATION                      │
├─────────────────────────────────────────────────────────────┤
│ 1. Analyst clicks "Generate Brief" for Case                 │
│ 2. Backend assembles CONTEXT (no raw artifact data):        │
│    - Case metadata (name, tags, analyst)                    │
│    - Artifact list (SHA-256, package name, size)            │
│    - Top-N findings by severity × confidence (configurable) │
│    - Score breakdown (P10) with contributing factors        │
│    - Graph summary: key nodes, clusters, cross-references   │
│    - Certificate/SBOM highlights                            │
│    - Dynamic trace summary (if available)                   │
│ 3. Prompt template (versioned, in repo):                    │
│    "You are a senior Android malware analyst. Given the     │
│    following structured analysis results, write a concise   │
│    investigation brief. Every factual claim MUST include    │
│    a citation like [FINDING:uuid] or [EVIDENCE:uuid].      │
│    Do not speculate beyond the evidence. Note gaps."        │
│ 4. LLM call (local Ollama or external with consent)         │
│ 5. Response parsed → structured brief:                      │
│    {sections: [{title, content, evidence_refs[]}], ...}    │
│ 6. Stored in `ai_briefs` table (immutable, versioned)       │
│ 7. UI renders with clickable citations → finding/evidence   │
└─────────────────────────────────────────────────────────────┘
```

### 3. Data Sent to LLM (Minimized)

| Included | Excluded |
|----------|----------|
| Finding titles, descriptions, severity, confidence | Raw engine output, full stack traces |
| Evidence references (IDs, types) | File contents, strings, decompiled code |
| Score components, opacity, coverage | Raw dynamic events (summary only) |
| Certificate subject/issuer, validity | Private keys, full cert chains |
| SBOM component names, versions, CVE IDs | Full dependency trees |
| Graph clusters, key indicators | Full graph topology |

**Redaction**: Any field marked `sensitive: true` in finding/evidence schema excluded from prompt.

### 4. External Provider Policy

| Provider | Data Handling | Consent Required | Default |
|----------|---------------|------------------|---------|
| **Ollama (local)** | Never leaves host | Implicit (local) | **Enabled** |
| **llama.cpp (local)** | Never leaves host | Implicit (local) | **Enabled** |
| **OpenAI API** | Retains per policy (30d default) | Explicit per-brief | Disabled |
| **Anthropic API** | Retains per policy | Explicit per-brief | Disabled |
| **Custom endpoint** | Unknown | Explicit + DPA review | Disabled |

**Consent Dialog Shows:**
- Provider name, data handling link
- Exact prompt size (tokens), data categories included
- "This case's findings will be sent to [Provider]. Continue?"

### 5. Brief Schema (v1.0)

```json
{
  "brief_id": "uuid",
  "case_id": "uuid",
  "version": 1,
  "model": "llama3.1:8b|gpt-4o|claude-3.5-sonnet",
  "model_version": "2024-10-15",
  "prompt_template_version": "1.0",
  "prompt_hash": "sha256:...",
  "response_hash": "sha256:...",
  "sections": [
    {
      "section_id": "uuid",
      "title": "Executive Summary",
      "content": "The artifact [EVIDENCE:abc123] exhibits... [FINDING:def456]",
      "evidence_refs": ["abc123", "def456"],
      "confidence": 0.9
    }
  ],
  "generated_at": "ISO8601",
  "generated_by": "user_id",
  "consent_record_id": "uuid",
  "status": "generated|regenerated|archived"
}
```

### 6. UI Rendering

- **Citation chips**: `[FINDING:uuid]` → click → opens finding detail
- **Evidence chips**: `[EVIDENCE:uuid]` → click → opens evidence viewer
- **Disclaimer banner**: "AI-generated brief. Verify all claims against cited evidence. Not a substitute for analyst judgment."
- **Regenerate button**: New brief version; previous versions retained
- **No "accept" button** — brief is advisory only; never becomes finding

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **AI modifies findings** | "Auto-triage" | Unverifiable; hallucination becomes truth | **Rejected** — invariant violation |
| **AI-only mode (no evidence refs)** | Simpler prompt | Useless for forensics; no auditability | Rejected |
| **Always-on background AI** | Proactive insights | Data leakage; cost; surprise | Rejected — explicit per-brief only |

## Consequences

### Positive
- **Trustworthy**: Analyst sees exactly what evidence supports each claim
- **Safe**: No canonical data mutation; no raw artifact leakage
- **Flexible**: Local LLM for air-gap; external for capability (with consent)
- **Auditable**: Prompt/response hashes + consent record = full trace

### Negative
- **Manual step**: Analyst must click "Generate Brief" — *intentional; prevents automation bias*
- **Local LLM quality**: Smaller models may miss nuance — *prompt engineering; structured context helps*
- **Prompt engineering maintenance**: Templates versioned; test with regression corpus — *Phase 13 task*

### Risks
- **Prompt injection**: Malicious finding description → prompt injection — *sanitize finding text; length limits; structured context not raw text*
- **Citation hallucination**: AI cites non-existent UUID — *post-process: validate all cited UUIDs exist in case; flag broken refs*
- **Context window overflow**: Large cases → prompt too big — *top-N findings; summarization; configurable budget*

## Validation

- [ ] AI disabled by default: `AI_BRIEF_ENABLED=false` → no brief button in UI
- [ ] Local Ollama: `docker compose --profile ai up` → brief generates without internet
- [ ] External provider: Consent dialog shows provider, data categories; cancel = no call
- [ ] Citation validation: All `evidence_refs` in brief resolve to case artifacts/findings
- [ ] Non-modification: Generate brief → verify `findings`, `evidence`, `scores` tables unchanged
- [ ] Audit log: `ai_brief_generated` event with prompt_hash, response_hash, consent_record_id
- [ ] Redaction: Finding with `sensitive: true` → not in prompt (verify via prompt_hash diff)

## References

- Phase 13 plan: `PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md` §3–6
- ADR-005: Evidence Contract (citations reference finding/evidence IDs)
- ADR-007: Network Policy (external LLM = opt-in egress)
- ADR-014: Data Classification (AI prompts = derived data, retention policy)

---

*Decision recorded during Phase 00. **Invariants are non-negotiable** — any change requires security review and ADR update.*