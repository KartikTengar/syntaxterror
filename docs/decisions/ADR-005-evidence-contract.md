# ADR-005: Normalized Evidence Contract and Engine Adapters

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 04 — Evidence Contract & Engine Adapters

## Context

Multiple static analysis engines (Androguard, Quark Engine, APKiD, custom rules) produce heterogeneous outputs. DroidTrace needs:
- **Common finding schema** — normalized across engines for UI, graph, scoring, reporting
- **Loss awareness** — track what each engine *did not* or *could not* analyze
- **Source attribution** — every finding traces to engine, version, rule, raw output location
- **Versioning** — contract evolves; findings carry contract version
- **Extensibility** — new engines/adapters plug in without schema migration

## Decision

### 1. Evidence Contract Versioning

- **Contract version** in every finding: `evidence_contract_version: "1.0"`
- **Semantic versioning**: MAJOR = breaking change (migration required); MINOR = additive fields; PATCH = bugfix
- **Registry**: `backend/src/droidtrace/evidence/contract/v{major}/` — frozen schemas per major version
- **Adapters target specific contract version**; migration scripts for old → new

### 2. Normalized Finding Schema (v1.0)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "required": [
    "finding_id", "evidence_contract_version", "engine", "engine_version",
    "rule_id", "rule_version", "category", "severity", "confidence",
    "evidence_refs", "status", "created_at"
  ],
  "properties": {
    "finding_id": { "type": "string", "format": "uuid" },
    "evidence_contract_version": { "type": "string", "pattern": "^\\d+\\.\\d+$" },
    "engine": { "type": "string", "enum": ["androguard", "quark", "apkid", "certificates", "sca", "evasion", "custom"] },
    "engine_version": { "type": "string" },
    "rule_id": { "type": "string" },
    "rule_version": { "type": "string" },
    "category": { "type": "string", "enum": ["manifest", "permission", "component", "api_usage", "crypto", "network", "evasion", "certificate", "dependency", "native", "dynamic", "other"] },
    "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"] },
    "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
    "title": { "type": "string" },
    "description": { "type": "string" },
    "evidence_refs": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["type", "identifier"],
        "properties": {
          "type": { "type": "string", "enum": ["file_offset", "dex_method", "manifest_element", "certificate", "string_match", "call_graph_edge", "dynamic_event", "nested_artifact"] },
          "identifier": { "type": "string" },
          "location": { "type": "object" },
          "raw_output_object_id": { "type": "string", "format": "uuid" }
        }
      }
    },
    "status": { "type": "string", "enum": ["observed", "inferred", "heuristic", "false_positive_candidate"] },
    "tags": { "type": "array", "items": { "type": "string" } },
    "mitre_attack": { "type": "array", "items": { "type": "string" } },
    "created_at": { "type": "string", "format": "date-time" },
    "raw_finding_ref": { "type": "string", "format": "uuid" }
  }
}
```

### 3. Engine Adapter Interface

```python
# backend/src/droidtrace/adapters/base.py
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterator
from droidtrace.evidence.contract.v1 import NormalizedFinding

@dataclass(frozen=True)
class AdapterResult:
    findings: list[NormalizedFinding]
    raw_output_object_id: str  # ArtifactStore object_id for full engine output
    coverage: dict[str, float]  # e.g., {"manifest": 1.0, "dex_methods": 0.87}
    errors: list[str]           # Non-fatal: partial analysis, unsupported features
    skipped_reasons: list[str]  # e.g., ["no_dex_found", "unsupported_dex_version"]

class EngineAdapter(ABC):
    ENGINE_NAME: str
    SUPPORTED_VERSIONS: list[str]
    
    @abstractmethod
    def analyze(self, artifact_path: Path, config: dict) -> AdapterResult:
        """Run engine on artifact; return normalized findings + raw output ref."""
    
    @abstractmethod
    def get_capabilities(self) -> dict:
        """Return {categories: [...], supported_file_types: [...], limitations: [...]}"""
    
    @abstractmethod
    def validate_config(self, config: dict) -> list[str]:
        """Return validation errors; empty = valid."""
```

### 4. Adapter Implementation Strategy

| Engine | Adapter Approach | Raw Output Format | Key Limitations |
|--------|------------------|-------------------|-----------------|
| **Androguard** | Python API directly in worker | JSON (custom serializer) | DEX parsing failures on obfuscated; no decompilation |
| **Quark Engine** | Subprocess `quark -j` → parse JSON | JSON | Rule set versioning; heavy memory; slow |
| **APKiD** | Subprocess `apkid -j` → parse JSON | JSON | Packer detection only; no behavioral rules |
| **Certificates** | Custom (apksigner, pyasn1) | JSON (cert chain + metadata) | Requires original APK (not derived) |
| **SCA/SBOM** | Custom (syft/grype via subprocess) | SPDX/CycloneDX JSON | Inferred deps from bytecode = low confidence |
| **Evasion** | Custom (zipfile, lief, custom heuristics) | JSON | Heuristic = status "heuristic"; documented false positive rates |
| **Custom Rules (YARA)** | `yara-python` | JSON (match offset, rule, meta) | Rule authoring burden; maintenance |

### 5. Loss Awareness & Coverage

Each `AdapterResult` includes `coverage` map:
- Keys: analysis surface areas (e.g., `manifest`, `permissions`, `components`, `dex_classes`, `dex_methods`, `native_libs`, `resources`, `certificates`)
- Values: 0.0–1.0 fraction of surface analyzed
- **Unknown/unsupported surfaces** = omitted from coverage (not 0.0)
- **Failed surfaces** = noted in `errors` with `status: "failed"` finding

### 6. Raw Output Preservation

- **Every adapter run** writes full engine output to ArtifactStore as derived artifact
- `raw_output_object_id` in `AdapterResult` and each `NormalizedFinding.raw_finding_ref`
- Raw output **never parsed lazily** — parsed once in adapter; raw preserved for re-normalization

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Engine-specific finding tables** | No normalization loss | Query complexity; no cross-engine correlation; UI fragmentation | Rejected |
| **STIX/MAEC/CYBOX** | Standardized | Overhead; not designed for static APK analysis; mapping loss | Rejected — internal contract first; export to STIX later |
| **Single unified engine** | Simplicity | No engine diversity; single point of failure; vendor lock-in | Rejected |

## Consequences

### Positive
- **Cross-engine queries**: "Show all crypto findings" works across Androguard + Quark + custom
- **Graph edges**: Normalized findings → common node types → investigation graph
- **Scoring**: Deterministic formula over normalized severity/confidence/category
- **Re-normalization**: Raw output preserved → re-run adapter v2 on old artifacts
- **Loss honesty**: Coverage map + errors + skipped_reasons = known unknowns

### Negative
- **Adapter maintenance**: Each engine upgrade may need adapter update — *pinned versions + contract tests*
- **Schema evolution**: Contract v1 → v2 requires migration — *versioned schemas + migration scripts*
- **Information loss**: Normalization discards engine-specific detail — *raw output preserved; engine-specific fields in `tags`*

### Risks
- **Quark Engine memory**: May exceed worker limits — *subprocess with memory limit; streaming JSON parse*
- **Androguard DEX errors**: Obfuscated DEX crashes parser — *try/except per method; record as `skipped_reasons`*
- **Rule version drift**: Quark rules update without version bump — *ruleset hash in config_digest*

## Validation

- [ ] Contract v1.0 schema published; TypeScript types generated; Python models generated (Pydantic)
- [ ] Each adapter: unit tests with positive/negative/edge fixtures; coverage map verified
- [ ] AdapterResult.roundtrip: findings → JSON → parse → equals original
- [ ] Raw output: artifact store object exists; digest matches; re-parseable
- [ ] Cross-engine query: API returns merged findings from multiple adapters for same artifact
- [ ] Contract migration: v1.0 → v1.1 (additive field) — existing findings readable without migration

## References

- Phase 04 plan: `PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md` §3–5
- Phase 05 plan: `PHASE-05-STATIC_MANIFEST_RESOURCE_BYTECODE.md` (custom rules use same contract)
- Phase 10 plan: `PHASE-10-SCORING_OPACITY_COVERAGE.md` (scoring consumes normalized findings)
- ADR-003: Artifact Storage (raw output persistence)
- ADR-004: Job Queue (adapters run in worker)

---

*Decision recorded during Phase 00. Implementation in Phase 04. Contract v1.0 frozen before adapter implementation begins.*