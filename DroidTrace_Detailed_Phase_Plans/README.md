# DroidTrace — Detailed Phase Plan Pack

This folder contains the individual Markdown implementation plans for the DroidTrace PS-02 Android security and forensic analysis platform. It is derived from the **DroidTrace PS-02 Master Research Dossier v5**. The master dossier remains the full product and research reference; this pack turns its 18 roadmap phases into detailed, execution-oriented instructions for OpenCode.

## How to use this pack

1. Put `README.md`, the `PHASES/` folder, `DroidTrace_PS02_Master_Dossier_v5.md`, and the project-root `AGENTS.md` in or alongside the DroidTrace repository.
2. Ask OpenCode to read `AGENTS.md`, the master dossier, and `PHASES/PHASE-00-...md` before it starts coding.
3. Run phases in dependency order unless the phase file explicitly allows parallel work. Do not skip prerequisites because the user has no fixed development timeline.
4. For each phase, make OpenCode inspect the repository and Git state first; have it plan, implement in small slices, test, inspect the diff, update docs, and report actual test results.
5. Do not prompt OpenCode to execute all 18 phases as a single giant code-generation task. Complete and verify one phase, then provide the next phase file.
6. Mark checkboxes only after there is evidence. A generated file, green-looking dashboard, passing type checker alone, or mocked screen is not sufficient proof.

## Phase index

| Phase | Plan file | Primary outcome | Depends on |
|---:|---|---|---|
| 0 | [`PHASE-00-REQUIREMENTS_AND_SCOPE.md`](PHASES/PHASE-00-REQUIREMENTS_AND_SCOPE.md) | A verified, testable statement of what DroidTrace must do, what it will not do, who it serves, and how every requirement will be demonstrated. | None. This is the entry gate for all implementation work. |
| 1 | [`PHASE-01-ARCHITECTURE_REPOSITORY_DEVEX.md`](PHASES/PHASE-01-ARCHITECTURE_REPOSITORY_DEVEX.md) | A reproducible developer environment with a documented architecture, locked compatible dependencies, a working minimal frontend/API/worker/database stack, and automated checks. | Phase 0 accepted. Repository audit must precede scaffolding. |
| 2 | [`PHASE-02-CASES_ARTIFACT_STORE_PROVENANCE.md`](PHASES/PHASE-02-CASES_ARTIFACT_STORE_PROVENANCE.md) | A durable case/artifact foundation that accepts files safely, verifies their identity, preserves originals, and records reproducible provenance. | Phase 1 accepted. Use the architecture and threat model; DB migrations and persistence must be in place. |
| 3 | [`PHASE-03-SAFE_ANALYSIS_ORCHESTRATION.md`](PHASES/PHASE-03-SAFE_ANALYSIS_ORCHESTRATION.md) | A resilient, isolated execution pipeline that records queued/running/partial/failed/succeeded states honestly and bounds untrusted-file processing. | Phase 2 accepted. Jobs must reference immutable artifacts and provenance records. |
| 4 | [`PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md`](PHASES/PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md) | A versioned, loss-aware common finding contract plus reliable adapters for Androguard, Quark Engine, and APKiD. | Phases 2 and 3 accepted. Evidence IDs and raw-report persistence must exist. |
| 5 | [`PHASE-05-STATIC_MANIFEST_RESOURCE_BYTECODE.md`](PHASES/PHASE-05-STATIC_MANIFEST_RESOURCE_BYTECODE.md) | A versioned static analysis layer for manifest, resources, selected bytecode patterns and indicators with defensible evidence and false-positive notes. | Phases 2–4 accepted. Rule contract and engine execution are stable. |
| 6 | [`PHASE-06-CERTIFICATES_SCA_SBOM_VULNERABILITY_MATCHING.md`](PHASES/PHASE-06-CERTIFICATES_SCA_SBOM_VULNERABILITY_MATCHING.md) | Defensible signer analysis and two-tier SCA/SBOM with a clear separation between declared build provenance and uncertain inference from compiled APKs. | Phases 2–5 accepted; normalized evidence/rules and persistent provenance exist. |
| 7 | [`PHASE-07-EVASION_ZIP_NESTED_ARTIFACTS_NATIVE.md`](PHASES/PHASE-07-EVASION_ZIP_NESTED_ARTIFACTS_NATIVE.md) | Bounded, read-only analysis for archive anomalies, packed/obfuscated content, nested APK/DEX/ELF payloads, string decoding and basic native metadata. | Phases 2–5 accepted; add SCA/signature information only when Phase 6 is already stable. |
| 8 | [`PHASE-08-DYNAMIC_EVIDENCE_REPLAY_CAPTURE.md`](PHASES/PHASE-08-DYNAMIC_EVIDENCE_REPLAY_CAPTURE.md) | A versioned dynamic-trace pipeline where imported/replayed evidence works deterministically before optional live ADB/Frida capture or sandbox orchestration. | Phases 2–4 accepted. Only controlled, authorized lab devices/emulators; sandboxing requires a separate readiness decision. |
| 9 | [`PHASE-09-GRAPH_INDICATORS_COMPARISON.md`](PHASES/PHASE-09-GRAPH_INDICATORS_COMPARISON.md) | A provenance-aware graph and side-by-side comparison that distinguish exact observations from inferences and avoid false campaign attribution. | Phases 2–5 accepted; dynamic edges become available after Phase 8. |
| 10 | [`PHASE-10-SCORING_OPACITY_COVERAGE.md`](PHASES/PHASE-10-SCORING_OPACITY_COVERAGE.md) | A deterministic, versioned triage priority with explainable contributions, separated from opacity and analysis completeness. | Phases 4–5 accepted; stable finding groups, evidence references and module coverage records exist. |
| 11 | [`PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md`](PHASES/PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md) | A documented API that supports real workflows, consistent errors, object-level authorization, stable pagination and auditability. | Phases 2–5 accepted; score/graph/report routes may be added as their contracts stabilize. |
| 12 | [`PHASE-12-FRONTEND_ANALYST_WORKBENCH.md`](PHASES/PHASE-12-FRONTEND_ANALYST_WORKBENCH.md) | A clean, accessible enterprise forensic UI with end-to-end workflows and honest states—not a static mock dashboard. | Phases 1, 2, 4 and 11 accepted; core API contracts exist. Individual graph/report views can follow the corresponding backend phases. |
| 13 | [`PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md`](PHASES/PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md) | Reproducible JSON/PDF and portable case exports, plus a strictly evidence-grounded AI narrative that cannot modify the canonical findings or score. | Phases 2–5 and 10–12 accepted; graph/comparison data is consumed only if available. AI is optional and must never be a core scan dependency. |
| 14 | [`PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md`](PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md) | Offline-first, consent-aware threat intelligence and complete lifecycle controls for sensitive artifacts and derived data. | Phase 2 retention/storage foundations accepted; authorization/API and provenance must be used for provider clients. |
| 15 | [`PHASE-15-SECURITY_VALIDATION_BENCHMARK_QUALITY.md`](PHASES/PHASE-15-SECURITY_VALIDATION_BENCHMARK_QUALITY.md) | A reproducible evaluation programme that tests correctness, robustness, security, false positives, performance and known limitations without unsupported accuracy claims. | Testing begins in Phase 1 and continues continuously; this phase formalizes cross-system validation after core flows exist. |
| 16 | [`PHASE-16-OPERATIONS_DEPLOYMENT_RELEASE.md`](PHASES/PHASE-16-OPERATIONS_DEPLOYMENT_RELEASE.md) | A reproducible deployment and recovery posture with monitored jobs, verified backups, controlled secrets, supply-chain evidence and documented operations. | Phase 1 baseline; hardening grows as services appear. Full release gate depends on the core product and Phase 15 review. |
| 17 | [`PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md`](PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md) | Additional high-effort capabilities shipped only when each has a testable hypothesis, evidence semantics, a bounded implementation, and a representative benchmark. | Only start an extension after its prerequisites and the cross-phase gates relevant to it are accepted. The phase is a portfolio of isolated experiments, not a single all-at-once implementation. |

## Dependency guide (not a calendar schedule)

- **Foundation:** P0 → P1 → P2 → P3 → P4.
- **Static core:** P4 → P5; P6 and P7 build on the stable evidence/provenance foundations.
- **Dynamic evidence:** P2/P3/P4 → P8. Use controlled devices and replay-first development.
- **Correlation and reasoning:** P4/P5 plus available dynamic evidence → P9; P4/P5 → P10.
- **Product workflow:** P2/P4 plus relevant service contracts → P11 → P12. P13 depends on persisted evidence and should not make AI mandatory.
- **Cross-cutting trust:** P14 uses storage/auth/provenance foundations; P15 is continuous but formalizes validation across the system; P16 begins early and matures with deployment complexity.
- **Research:** P17 is an extension portfolio. Each research feature starts only when its own dependencies and evaluation corpus are ready.

These relationships are dependency guidance, not rigid waterfall scheduling. Independent work may proceed in parallel if contracts are stable and quality gates are preserved. No calendar dates, durations, or deadline-based scope cuts are assigned.

## Global completion requirements

Every phase must leave behind tested code or reviewed documents, source/contract updates, fixture coverage, a known-limitations record, and a factual completion report. Keep source evidence immutable, track tool/rule/config versions, expose partial failures, keep external transfers opt-in, and make every important finding/edge/score/report claim traceable to its evidence.

## Included files

- `PHASES/PHASE-00-...md` through `PHASES/PHASE-17-...md`: 18 individual phase plans.
- This README: instructions and dependency index.
- `CHECKLIST.md`: cross-phase completion tracker.
- `SOURCE_AND_SCOPE.md`: provenance and how this pack relates to the v5 master dossier.
