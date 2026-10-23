# ADR-016: Backward-Slice Context Is Deferred; the Brief Stays Bounded to Persisted Finding Metadata

- **Status:** Accepted
- **Date:** 2026-10-22
- **Phase:** 13 closure
- **Technical Story:** Phase 13 evidence retrieval and AI context; Phase 17 advanced research
- **Related:** ADR-010 (AI grounding), ADR-005 (evidence contract), Phase 09 graph, Phase 17 plan

## Context

The Phase 13 plan asks for a bounded evidence-retrieval service that supplies persisted findings and, "where available, backward slices of the call/reference graph around the relevant suspicious API or sink." It also warns that backward slicing is meaningful only when the call/reference graph exists and its coverage is recorded.

The current repository does not contain such a graph:

1. **The DroidTrace static API-reference extractor reports references, not flows.** `worker/src/droidtrace/static/apiref.py` explicitly says it reports the invoked method reference and the caller class/method, and that there is no call graph, no taint analysis and no claim that a value at a sensitive sink came from an untrusted source.
2. **The Phase 09 evidence graph is a record-relationship graph.** Its exact edge types are artifact identity, package identity, certificate fingerprint, network indicator, library coordinate, vulnerability reference, finding identity, file path, derivation, analysis containment, evidence support, observation and trace membership. It has no method-call or data-flow edge and its own contract says a graph edge never establishes causation, attribution or malicious behavior.
3. **Quark findings are behavioural rule observations.** The Quark adapter preserves native rule evidence and classifies the normalized finding as `inferred`; it does not compute or persist a source-to-sink path. The normalizer records matched permissions, native APIs, combinations, sequences and registers, not a call chain.
4. **The AI context builder sends bounded report metadata only.** It selects findings by severity and confidence and includes titles, rule identity, categories, evidence classes, locations and short descriptions. It does not retrieve a graph slice.
5. **The full official PS-02 statement is unavailable (OQ-001).** No available official source mandates backward slicing. The Phase 17 plan lists backward-slicing/call-graph context as an advanced research extension, not a Phase 13 prerequisite.

A second relationship graph or a synthetic "slice" would duplicate Phase 09 and would imply an analysis that no engine performed. That would violate the project rule against inventing unsupported paths.

## Decision

**Backward-slice context is not required to close the Phase 13 core.** The AI brief remains explicitly bounded to persisted finding metadata and report summaries. It must not claim to perform call-graph, taint or source-to-sink reasoning.

Implementing method-level backward slicing is deferred to a separately gated advanced extension, provisionally Phase 17. Any future implementation must satisfy all of the following before it is enabled:

1. A real method-level call/reference graph exists, with a versioned schema and deterministic build.
2. The producing engines, artifact coverage and unresolved/parse-failure states are recorded.
3. A slice is derived only from observed edges and never fills gaps with assumed calls.
4. Every edge and path carries provenance and an uncertainty/caveat.
5. The context builder records which slice was sent and what was omitted.
6. Tests cover missing graph, partial coverage, disconnected methods and adversarial graph text.
7. A human-reviewed evaluation demonstrates that slice-grounded claims improve support without introducing unsupported paths.

The current brief context and capability status must state the absence plainly. Documentation and UI must not imply that source-to-sink reasoning is present.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Build backward slices from the Phase 09 record graph | It has no method-call edges. Treating artifact, indicator or evidence-support edges as calls would fabricate a path. |
| Treat the API-reference extractor as a call graph | It records an invoked reference and caller method only. It does not resolve a callee body, build a call chain or track data values. |
| Use Quark's native evidence as a source-to-sink slice | Quark reports rule evidence, not a normalized method-level call path, and its finding classification is `inferred`. |
| Add a second generic graph for AI | It would duplicate Phase 09 without adding call semantics and would invite unsupported conclusions. |
| Block Phase 13 until a call graph exists | The Phase 13 core does not require it, the brief makes no call-graph claim, and the required graph is a separate research capability. |

## Consequences

### Positive

- The brief cannot imply a capability the evidence does not support.
- The Phase 13 deliverable becomes honest and bounded instead of partially fabricated.
- Phase 17 receives a clear prerequisite list and acceptance gate.
- No unsafe path inference is added to the AI attack surface.

### Negative

- The brief has less structural context for multi-step behaviour.
- Analysts must follow citations to inspect the underlying evidence themselves.
- A future backward-slice implementation remains substantial work.

### Risks

- A future contributor might mistake the Phase 09 graph or API-reference facts for a call graph. ADR-016 and the explicit context limitation are the guardrail.
- A future model may infer a source-to-sink story from finding prose. The prompt and UI already state that the brief has no call graph; the output remains advisory and citation-checked.

## Validation

- `ai_capability_status()` and the brief context name the absence of a call/reference graph and backward slice.
- A test asserts the limitation is present in the context/capability metadata.
- The Phase 13 report and feature status link this ADR and no longer leave the omission as an undecided item.
- No package, report or UI text claims source-to-sink analysis.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md` §2–6
- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md` §2–6
- `worker/src/droidtrace/static/apiref.py`
- `shared/evidence-contracts/python/droidtrace_evidence/graph.py`
- `worker/src/droidtrace_evidence/normalizers/quark.py`
- `backend/src/droidtrace/services/brief_service.py`
