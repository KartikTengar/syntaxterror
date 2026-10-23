# ADR-009: Static vs Dynamic Analysis Boundaries

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phases 04–08 — Analysis Pipeline Architecture

## Context

DroidTrace performs both static and dynamic analysis. The boundary between them must be clear for:
- **Isolation**: Static = safe (no execution); Dynamic = risky (code execution)
- **Reproducibility**: Static = deterministic; Dynamic = environment-dependent
- **Evidence model**: Different provenance, coverage, and trust levels
- **Workflow**: Static always runs; Dynamic opt-in, controlled, replay-first

## Decision

### 1. Static Analysis (Phases 4–7) — Always On, Deterministic

| Property | Requirement |
|----------|-------------|
| **Execution** | No code execution from artifact. Parsing, disassembly, pattern matching only. |
| **Isolation** | Worker subprocess; no network; resource limits; read-only artifact access. |
| **Determinism** | Same artifact + same engine/rule versions → identical findings. |
| **Coverage** | Measured per surface (manifest, DEX, resources, native, certs). |
| **Provenance** | Engine version, rule version, config digest, timestamps, raw output hash. |
| **Trust Level** | High — observed evidence (parser output, rule match). |

**Engines:** Androguard, Quark Engine, APKiD, custom YARA, certificate parser, SCA/SBOM, evasion heuristics.

**Output:** Normalized findings (ADR-005) + raw engine output (artifact store).

### 2. Dynamic Analysis (Phase 8) — Opt-In, Replay-First, Controlled

| Property | Requirement |
|----------|-------------|
| **Execution** | Artifact code **executes** on device/emulator (Frida, ADB, sandbox). |
| **Isolation** | **Never in worker/API process**. Separate controlled environment. |
| **Replay-First** | Primary workflow: import trace (JSON/protobuf) → deterministic UI replay. |
| **Live Capture** | Gated: authorized lab devices only; explicit consent; separate sandbox decision. |
| **Determinism** | Replay = deterministic. Live capture = non-deterministic (recorded as such). |
| **Coverage** | Measured: syscalls, network, IPC, file, crypto, reflection, native loads. |
| **Provenance** | Device/emulator fingerprint, Frida script version, capture config, timestamps. |
| **Trust Level** | Medium — observed runtime events; environment may differ from target. |

**Trace Schema (v1.0):**
```json
{
  "trace_id": "uuid",
  "artifact_id": "uuid",
  "capture_mode": "replay|live",
  "environment": {
    "type": "emulator|physical_device|sandbox",
    "os_version": "14",
    "api_level": 34,
    "architecture": "arm64",
    "rooted": true,
    "frida_version": "16.5.0",
    "script_version": "droidtrace-capture:v1.0"
  },
  "events": [
    {
      "event_id": "uuid",
      "timestamp": "ISO8601",
      "type": "syscall|network|ipc|file|crypto|reflection|native_load",
      "thread_id": 1234,
      "data": {},
      "stack_trace": []
    }
  ],
  "provenance": {
    "captured_by": "user_id",
    "captured_at": "ISO8601",
    "consent_record_id": "uuid"
  }
}
```

### 3. Boundary Enforcement

| Boundary | Enforcement |
|----------|-------------|
| **Static → Dynamic** | Static findings can *suggest* dynamic capture (e.g., "encrypted payload at offset X") but never trigger it automatically. |
| **Dynamic → Static** | Dynamic events enrich graph (ADR-005) but don't modify static findings. |
| **Worker** | Static only. Dynamic trace *import* runs in worker (parsing JSON); live capture **never** in worker. |
| **API** | Accepts trace imports; validates schema; stores as derived artifact. Live capture orchestrated via separate admin API (Phase 16). |

### 4. Evidence Model Distinction

| Aspect | Static Finding | Dynamic Event |
|--------|----------------|---------------|
| **Source** | Engine parse/rule match | Runtime observation |
| **Reproducibility** | Deterministic (given versions) | Replay = deterministic; Live = single-run |
| **Completeness** | Coverage map per surface | Coverage = executed paths only |
| **False Positives** | Rule-dependent (documented) | Low (observed), but environment-specific |
| **Graph Node Type** | `finding.static.*` | `event.dynamic.*` |
| **Scoring Weight** | Higher (broader coverage) | Contextual (confirms static indicators) |

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Unified analysis pipeline** | Simpler orchestration | Blurs safety boundary; dynamic risks leak into static | Rejected |
| **Dynamic in worker (gVisor/Firecracker)** | Self-contained | Complex; still executes artifact code; resource heavy | Deferred — Phase 17 research |
| **Cloud sandbox (Cuckoo, mobSF)** | Managed | Violates local-first; data egress; cost | Rejected for core; optional integration |

## Consequences

### Positive
- **Clear safety line**: Static = no execution risk; Dynamic = explicit, controlled
- **Reproducible core**: Static findings are deterministic; dynamic is opt-in enrichment
- **Replay-first**: Dynamic UI works offline with imported traces; no device needed for demo
- **Evidence honesty**: Dynamic events labeled with capture mode, environment, provenance

### Negative
- **Two pipelines**: More code, different models — *mitigated: shared evidence contract (ADR-005)*
- **Live capture complexity**: Device management, authorization, sandboxing — *deferred to Phase 16 decision*
- **Coverage gap**: Dynamic only sees executed paths — *explicit in coverage map; not a "clean" result*

### Risks
- **Trace import format fragmentation**: Frida, ADB, sandbox all different — *define DroidTrace trace schema v1; adapters for each source*
- **Frida script maintenance**: OS/app version changes break hooks — *versioned scripts; test corpus*
- **Live capture scope creep**: "Just run it in emulator" → becomes default — *enforce: replay-first; live requires admin enable + consent*

## Validation

- [ ] Static pipeline: 10 test APKs → identical findings on 3 runs (engine versions pinned)
- [ ] Dynamic replay: Synthetic trace → UI renders timeline, stack traces, network flows
- [ ] Trace import: Frida JSON → DroidTrace schema → stored as derived artifact → graph edges created
- [ ] Boundary: Static adapter never calls Frida; dynamic importer never runs Androguard
- [ ] Coverage: Static coverage map populated; dynamic coverage = executed/total (estimated)

## References

- Phase 04 plan: `PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md` (static adapters)
- Phase 05 plan: `PHASE-05-STATIC_MANIFEST_RESOURCE_BYTECODE.md`
- Phase 08 plan: `PHASE-08-DYNAMIC_EVIDENCE_REPLAY_CAPTURE.md` §3–5
- Phase 09 plan: `PHASE-09-GRAPH_INDICATORS_COMPARISON.md` (graph consumes both)
- ADR-004: Worker Isolation (static only)
- ADR-005: Evidence Contract (shared schema)
- ADR-007: Network Policy (dynamic capture = external)

---

*Decision recorded during Phase 00. Implementation: Static in Phases 4–7; Dynamic replay in Phase 8; Live capture gated by Phase 16 decision.*