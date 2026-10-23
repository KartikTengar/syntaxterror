# Phase 17 Research Cards

One card per advanced research extension, as required by
`DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md` §3.1.
Each card records: problem statement, user value, dependency graph, evidence
produced, false-positive modes, resource budget, upstream/literature review,
licences, dataset requirements, test plan and acceptance threshold.

## Status vocabulary

| Status | Meaning |
|---|---|
| `implemented` | Built, tested and evidenced in this phase; acceptance threshold met for the *narrow, stated* claim only. |
| `deferred` | Viable future work; a named prerequisite (corpus, dataset, evaluation programme, approval) is missing. No accuracy or capability claim is made. |
| `blocked` | A hard external dependency (e.g. an approved isolation boundary) is absent; do not build. |

"Deferred" and "blocked" cards are **planning documents**, not results. Their
acceptance thresholds describe what evidence would be required; none of it has
been produced. Sections marked *not evaluated* have not been measured.

## Index

| Card | Extension | Status | Decision record |
|---|---|---|---|
| [RESEARCH-CARD-001](RESEARCH-CARD-001-stix-export.md) | STIX 2.1 subset export (YARA/STIX interoperability) | implemented | [ADR-022](../decisions/ADR-022-stix-export-profile.md) |
| [RESEARCH-CARD-002](RESEARCH-CARD-002-detached-package-signatures.md) | Detached evidence-package signatures | implemented (production signing blocked) | [ADR-021](../decisions/ADR-021-detached-package-signatures.md) |
| [RESEARCH-CARD-003](RESEARCH-CARD-003-fuzzy-dex-similarity.md) | Fuzzy DEX/opcode similarity | deferred | this card |
| [RESEARCH-CARD-004](RESEARCH-CARD-004-native-arm64-analysis.md) | Deeper native-code/ARM64 analysis | deferred | this card |
| [RESEARCH-CARD-005](RESEARCH-CARD-005-payload-carving-deobfuscation.md) | Payload carving / string decoding / unpacking | deferred | this card |
| [RESEARCH-CARD-006](RESEARCH-CARD-006-sandbox-orchestration.md) | Optional live sandbox orchestration | blocked | this card |
| [RESEARCH-CARD-007](RESEARCH-CARD-007-attack-mapping.md) | ATT&CK Mobile mapping | deferred | this card |
| [RESEARCH-CARD-008](RESEARCH-CARD-008-ml-calibrated-scores.md) | Research-grade ML / calibrated scores | deferred | this card |
| [RESEARCH-CARD-009](RESEARCH-CARD-009-library-identification.md) | Obfuscation-resilient third-party library identification | deferred | this card |
| [RESEARCH-CARD-010](RESEARCH-CARD-010-ai-backward-slicing.md) | AI backward-slice context + supported-claim metric | deferred | this card |
| [RESEARCH-CARD-011](RESEARCH-CARD-011-plugin-cli.md) | Plugin / CLI integration | deferred | this card |
| [RESEARCH-CARD-012](RESEARCH-CARD-012-dag-caching-replay.md) | Analysis workflow DAG caching/replay | deferred | this card |
| [RESEARCH-CARD-013](RESEARCH-CARD-013-analyst-feedback.md) | Collaborative analyst feedback | deferred | this card |


The cross-extension ranking and the reasoning that selected cards 001–002 for
implementation this phase is
[DECISION-MATRIX-PHASE-17.md](DECISION-MATRIX-PHASE-17.md).

## Prioritization rule

From the phase plan §3.2: prioritize by **dependency readiness and evidentiary
value rather than novelty**. The two implemented extensions were selected
because they (a) needed no external corpus, (b) consumed only in-repo
contracts, (c) had licence-clean prerequisites, and (d) produce evidence whose
semantics can be stated precisely. Every other stream fails at least one of
those tests today; each card names the specific missing prerequisite.
