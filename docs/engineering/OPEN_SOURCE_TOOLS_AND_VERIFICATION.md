# DroidTrace — Open-Source Tools, Dependencies, Licensing, and Verification Ledger

**Repository:** [`KartikTengar/syntaxterror`](https://github.com/KartikTengar/syntaxterror) (private)  
**Project:** DroidTrace — AI-assisted Android application security and forensic analysis platform  
**Document date:** 26 October 2026  
**Primary sources:** `THIRD_PARTY_NOTICES.md`, `docs/third-party/inventory.json`, `docs/FEATURE_STATUS.md`, `docs/decisions/ADR-002-technology-stack.md`, `docs/reports/PHASE-04-REPORT.md` through `PHASE-20-REPORT.md`, and the pinned dependency manifests.

> **Purpose.** This document explains which third-party and open-source components DroidTrace actually integrates, what each component does, why it was selected, how it is isolated, what evidence verifies it, and what licensing or environment limitations remain. It is deliberately an implementation-and-verification ledger, not an advertisement. A component mentioned in a roadmap is not automatically an installed dependency or a finished capability.

## 1. Executive summary

DroidTrace combines several specialist analysis engines with a first-party evidence, provenance, correlation, triage, reporting, and analyst-workbench layer. It does not attempt to reproduce all Android analysis algorithms itself, and it does not treat an AI model as the authority for whether an APK is malicious.

The core integrated analysis engines recorded in the worker registry and phase reports are:

- **Androguard** — Android package, DEX, manifest, and resource inspection.
- **APKiD** — packer, obfuscator, compiler, and related APK fingerprinting.
- **Quark Engine** — behavior-oriented rule matching over Android application structures.
- **`droidtrace-static`** — first-party static checks for manifest, resources/network security configuration, DEX API references, indicators, and selected security-sensitive patterns.
- **Certificate analysis** — bounded APK signer and certificate metadata inspection.
- **SCA runner** — build-metadata parsing, DEX-inferred library inventory, tracker/library fingerprints, CycloneDX-shaped inventory, and optional offline OSV matching.
- **Phase 07 analyzers** — ZIP inventory/anomalies, nested artifacts, entropy signals, packer signals, and native ELF/JNI metadata.
- **YARA engine** — versioned rule-pack scanning through a supervised worker path.
- **Dynamic trace replay** — validates and replays imported, versioned runtime traces; live capture is performed by an authorized external ADB/Frida lab workflow, not by executing the APK inside the API process.
- **Harness engine** — an internal test/self-check capability, not a malware detector.

These engines are supervised as separate processes, normalized into a shared evidence contract, and their raw reports are preserved with provenance. The case graph, deterministic triage priority, opacity, coverage, report generation, and AI advisory features are first-party DroidTrace subsystems.

## 2. How to read status labels

| Label | Meaning |
|---|---|
| **Integrated** | The component is registered and connected to the application's engine or service interface. |
| **Verified** | The corresponding report records actual tests or a live workflow for the stated scope. This does not imply every possible APK or environment is supported. |
| **PASS (limited)** | The locally executable acceptance gates passed; one or more external, licensed-data, infrastructure, or production-scope limitations remain documented. |
| **Configured, not verified** | Configuration or code exists, but the intended live workflow has not been shown to succeed in the relevant environment. |
| **Roadmap/research candidate** | Mentioned in design or research material, but not represented here as an active dependency or shipped capability. |
| **N/A** | The acceptance condition does not apply to the implemented scope, with a documented reason. |

Verification is a point-in-time statement. A test result does not certify all provider configurations, all Android versions, all APK formats, or production readiness.

## 3. Integrated analysis tools

### 3.1 Androguard

- **Pinned package version:** `androguard==3.3.5` in `worker/pyproject.toml` / `worker/uv.lock`.
- **Upstream:** <https://github.com/androguard/androguard>
- **License recorded by the repository:** Apache License 2.0.
- **Integration:** Python package used by the worker runner in a subprocess supervised by the analysis orchestrator.
- **Role:** Provides Android APK, DEX, manifest, resource, and bytecode-level structural information used by downstream analyzers and normalizers.
- **Why it is used:** Android-specific parsing is complex. Integrating an established parser gives DroidTrace structured information to build its evidence layer around rather than relying on fragile ad hoc binary parsing for every format.
- **Evidence:** `docs/reports/PHASE-04-REPORT.md` records the real pinned engine adapter, raw output storage, normalizer and live Compose verification. `docs/reports/PHASE-05-REPORT.md` records the first-party static runner's use of DEX and manifest facts.
- **Important limit:** A successful parse does not prove the application is benign, and a failed/partial parse must be reported as a coverage limitation rather than an empty clean result.

### 3.2 APKiD

- **Pinned package version:** `apkid==2.1.3` in the worker dependency manifest.
- **Upstream:** <https://github.com/rednaga/APKiD>
- **License recorded in `THIRD_PARTY_NOTICES.md`:** GPL-3.0 or commercial licensing, at the user's choice. The notice states that a commercial license has **not** been obtained for this release.
- **Integration:** Executable called through a fixed wrapper and supervised subprocess. Its native JSON output is preserved before normalization.
- **Role:** Identifies packer/obfuscator/compiler and related signatures that can help an analyst understand how an APK was built or transformed.
- **Why it is used:** Packer and obfuscation clues are useful context for analysis coverage and follow-up, but are not themselves a malware verdict.
- **Evidence:** Phase 04 live engine-adapter tests; Phase 07 adds its own bounded packer-signal analysis separately.
- **Important licensing action:** Before redistributing a release containing APKiD, resolve whether the distribution will comply with GPL-3.0 obligations or obtain a suitable commercial license. Do not assume commercial rights exist.

### 3.3 Quark Engine

- **Pinned version:** `26.10.1`, installed into an isolated environment in the worker image.
- **Upstream:** <https://github.com/quark-engine/quark-engine>
- **License recorded in the repository:** GPL-3.0.
- **Integration:** Fixed wrapper and supervised subprocess; its raw JSON report is retained unchanged and converted by a versioned normalizer.
- **Role:** Applies Android behavior-oriented rules and produces findings tied to the evidence that triggered those rules.
- **Why it is used:** It complements structural parsing and first-party checks with a separate rule-engine perspective. Agreement between independent observations can strengthen an investigation, while disagreement or unavailable engines remain visible.
- **Why it has an isolated environment:** Quark Engine 26.10.1 requires a different Androguard version than the worker's pinned Androguard package. Its dedicated virtual environment avoids forcing conflicting dependency versions into the same interpreter.
- **Evidence:** Phase 04 records real-engine execution and normalization; Phase 06/07 closure notes record integrated, supervised runners and live job results.
- **Important licensing action:** GPL-3.0 obligations apply to redistributing the isolated environment. Review the full license and distribution method before packaging.

### 3.4 Quark rules

- **Pinned source:** commit `80c902f420cf0b7d70ef9e41a9095e445171d01e`, with 280 rule files as recorded in `THIRD_PARTY_NOTICES.md`.
- **Upstream:** <https://github.com/quark-engine/quark-rules>
- **Integration:** Vendored into the worker image at build time and pinned by commit and content digest; no runtime rule download is required. The worker's network-isolation policy means it cannot fetch changing rules while scanning an APK.
- **Why pinned:** Reproducibility requires knowing which exact rule set produced a finding.
- **License caution:** The current notice records that the upstream repository lacks an explicit license file/repository license declaration and treats this as an open question. The notice also records a GPL association with Quark; that alone should not be taken as definitive rights clearance for every rule file. Obtain a proper licensing decision before redistribution.

### 3.5 `droidtrace-static` — first-party static rule engine

- **Ownership:** First-party DroidTrace code, using established parsers such as Androguard.
- **Catalogue:** The repository documents 20 rules across four categories (manifest, resource, indicator, bytecode) and 10 registered detectors in the static runner.
- **Core implementation:** `worker/src/droidtrace/static/`, `worker/src/droidtrace/engines/programs/static_runner.py`, `worker/src/droidtrace/engines/adapters/static.py`, and `shared/static-rules/`.
- **Role:** Checks selected Android security-relevant configurations and code references, extracts indicators, and emits findings with source locations, rule IDs, evidence references, and tags such as CWE/MASVS/MASTG only where the mapping is justified.
- **Why it is used:** This is where DroidTrace can express project-specific checks in a consistent schema instead of forcing every domain-specific check into a third-party tool.
- **Verification:** `docs/reports/PHASE-05-REPORT.md` records the runner/normalizer integration and live job. The report also describes a prior integration defect that was fixed: an API reference detector had to match the actual invoked constant to avoid false positives such as safe AES/SHA-256 references.
- **Limit:** The rule catalogue is not a complete Android security standard and does not prove that an APK is safe when it produces no findings.

### 3.6 Certificate analysis

- **Integration:** `worker/src/droidtrace/engines/programs/certificate_runner.py` and `worker/src/droidtrace/engines/adapters/certificate.py`.
- **Role:** Parses supported APK signing structures and records signer/certificate metadata, certificate fingerprints, and applicable Android network-security-configuration observations.
- **Why it is used:** Signer identity and trust configuration are useful for package comparison, signer-lineage drift review, and explaining an app's security configuration.
- **Implementation detail:** The report describes a bounded parser for v1 PKCS#7 signatures and v2/v3/v3.1 APK Signing Blocks, using `apksigner` when available and the parser otherwise.
- **Important limit:** The current live deployment's Phase 06 report explicitly records a v1 signer read with `signature_verified=false` when `apksigner` was not present. Do not describe extracted signer information as a fully cryptographically verified Android signature unless the verification path actually ran and passed. Certificate parsing, signature verification, and trust-anchor validation are distinct operations.

### 3.7 Software Composition Analysis (SCA) and CycloneDX-shaped inventory

- **Implementation:** `worker/src/droidtrace/engines/programs/sca_runner.py`, its adapter, and `worker/src/droidtrace/engines/adapters/cyclonedx_generator.py`.
- **Tier A:** Parses available build metadata/lockfiles and preserves whether a dependency was declared/resolved and whether it is direct/transitive, where the source supports those distinctions.
- **Tier B:** Infers likely libraries from compiled DEX structures and fingerprints. This is a lower-confidence evidence tier than a source lockfile.
- **Output:** The current Phase 06 report describes a deterministic CycloneDX 1.4-shaped component inventory. It is a component inventory, not a complete build-provenance SBOM, and is not claimed to have been validated against every external CycloneDX schema/tool.
- **Vulnerability matching:** The offline OSV matcher exists and is tested, but the current deployment has no configured offline OSV snapshot (`X-02`). Accordingly, a live SCA job can report `not_configured` / partial for vulnerability matching and must not claim that it has checked every component for known vulnerabilities.
- **Why this design:** It avoids converting a likely library fingerprint or unknown version into an invented package/version/CVE claim.

### 3.8 Phase 07 ZIP, nested-artifact, entropy, packer, and native signals

The Phase 07 implementation uses one mode-driven supervised runner, `worker/src/droidtrace/engines/programs/phase07_runner.py`, with five registered adapters/normalizers:

| Engine capability | What it inspects | What it does not prove |
|---|---|---|
| `zip_inventory` | ZIP/APK entry inventory and structural inconsistencies | A malformed/odd archive is not automatically malware. |
| `nested_artifacts` | Bounded nested ZIP/APK/DEX-style artefact candidates | Finding a nested payload does not prove that it executes. |
| `entropy_analysis` | Bounded entropy measurements over selected content | High entropy can come from compression or encryption; it is not a malware verdict. |
| `packer_signals` | Packer/obfuscation-related signals | Obfuscation alone is not maliciousness. |
| `elf_jni` | Native ELF/JNI metadata and related static clues | Metadata inspection is not full native-code reverse engineering or runtime analysis. |

- **Why separated:** Different analyzers have different limits and meanings. A mode-driven runner reduces duplicated process plumbing while each engine retains its own output contract and normalizer.
- **Safety:** The archive and nested-artifact paths are bounded and preserve the immutable original. Derived artefacts carry parent/transform provenance.
- **Verification:** `docs/reports/PHASE-07-REPORT.md` records that the five engines were connected to the supervisor, normalized, and exercised in a live job. The phase is `PASS (limited)` for its defined heuristic scope; it makes no universal detection-rate claim.

### 3.9 YARA and rule-pack lifecycle

- **Worker dependency:** `yara-python-dex==1.1.0` is pinned in `worker/pyproject.toml`.
- **Integration:** `worker/src/droidtrace/engines/programs/yara_runner.py`, `worker/src/droidtrace/engines/adapters/yara.py`, and the Phase 14 intelligence/YARA service.
- **Rule lifecycle:** Admin-published packs have version/digest and activation state. The API stores and validates rule text but does not import/compile arbitrary YARA rules in the API process. The supervised worker fetches the active pack through the authenticated internal channel, verifies its digest, and compiles with includes disabled.
- **Why:** The rule set is versionable and auditable; compiling/scanning happens away from the API's trust boundary.
- **Important limit:** No active pack is an `unsupported_capability`/not-configured state, not a clean scan. Rule content and its upstream licence must be reviewed separately from the engine's licence; rule repositories do not all share the same terms.

### 3.10 Dynamic trace replay and live ADB/Frida capture

- **Trace intake/replay:** `backend/src/droidtrace/api/v1/dynamic_traces.py`, `worker/src/droidtrace/engines/programs/dynamic_trace_runner.py`, and the dynamic-trace normalizer.
- **Role:** Accepts a versioned JSONL/NDJSON trace, preserves its digest, and schedules a replay job that derives evidence from recorded observations. Imported/replayed traces are distinct from observations captured live.
- **Live capture tools:** ADB/Android Debug Bridge and Frida are used from a controlled lab capture workflow, not from the static analysis worker. The worker remains isolated and does not execute APKs.
- **Recorded live check:** The Phase 08 report records an Android API 33 AVD (`droidtrace_live`), Frida 17.24.3, ADB/logcat/screenshot collection, 14 imported events (13 Frida and one logcat event), and 20 replay findings. The report notes that the live job's result was `partial` while all six represented event categories were covered and all findings were bound to the raw report digest. The phase's later summary records the live-capture gate as passed; do not generalize this one controlled test into support for every device or every malicious app.
- **Not included:** This is not a production detonation farm or unrestricted malware sandbox. Phase 17's live detonation environment remains an accepted external limitation.

### 3.11 `harness`

The harness is an internal self-test engine used to exercise task plumbing, result persistence, status transitions, and integration paths. It is not a detection engine and must never be described as one.

## 4. Framework and infrastructure dependencies

Versions below are read from the repository's pinned manifests as of 26 October 2026. Transitive dependencies must be checked in lockfiles and the machine-readable third-party inventory before distributing a build.

### 4.1 Backend and worker

| Dependency | Pinned version in manifest | Purpose in DroidTrace | Why selected |
|---|---|---|---|
| Python | `>=3.11` | Backend and worker language | Broad ecosystem for Android/security parsing and an effective separation between API services and analysis processes. |
| FastAPI | `0.110.1` | Async API routing, request validation, OpenAPI | Typed request/response patterns and generated API schema. |
| Uvicorn | `0.29.0` | ASGI server | Runs the FastAPI application. |
| Pydantic / Pydantic Settings | `2.7.1` / `2.3.3` | DTO validation and environment configuration | Explicit data contracts and configuration validation. |
| SQLAlchemy | `2.0.30` | Async ORM/database operations | Structured persistence and transaction handling. |
| Alembic | `1.13.1` | Database schema migrations | Versioned, reviewable schema evolution. |
| asyncpg | `0.29.0` | PostgreSQL driver | Async PostgreSQL access. |
| redis-py | `5.0.1` | Queue, coordination, caching/rate limiting support | A small shared infrastructure dependency used by the custom state machine. |
| MinIO Python SDK | `7.2.7` | S3-compatible artifact-store client | Supports pluggable S3-style artifact storage. The same client contract is used with the documented RustFS fallback. |
| httpx | `0.27.0` | HTTP client for internal/external connections and tests | Supports bounded async HTTP operations and deterministic mock transports. |
| OpenAI Python SDK | `1.30.1` | Shared OpenAI-compatible AI client | Supports one adapter pattern across Ollama and configured compatible providers. Provider-specific capabilities still require separate verification. |
| cryptography | `42.0.8` | Authenticated encryption and detached signature operations | AES-GCM cache encryption and Ed25519 key-possession signatures where configured. |
| ReportLab / pypdf | `5.1.0` / `6.21.2` | PDF generation and PDF inspection/verification paths | Server-side report generation without relying on a browser-rendered PDF as the authoritative report. |
| structlog / python-json-logger | `24.1.0` / `2.0.7` | Structured logs | Consistent security-conscious logging with redaction rules. |
| pytest / pytest-asyncio / pytest-cov | Pinned in dev groups | Backend and worker tests | Deterministic unit/integration coverage with async test support and coverage gating. |
| Ruff / mypy | Pinned in dev groups | Linting, formatting, static typing | Fast, repeatable Python quality gates. |

The backend and worker are separate Python projects with separate environments and lockfiles. Quark is further isolated inside the worker image because its dependency requirements differ from the main worker environment.

### 4.2 Frontend

| Dependency | Pinned version | Purpose |
|---|---|---|
| Next.js | `16.4.2` | Application routing, server rendering/proxy boundary and analyst workbench. |
| React / React DOM | `18.3.1` | Component model and interactive UI. |
| TypeScript | `5.4.5` | Static typing for frontend code and API contracts. |
| Tailwind CSS | `3.4.19` | Utility-based styling with project design tokens. |
| Radix UI packages | Versions in `frontend/package.json` | Accessible dialogs, dropdowns, labels, scroll areas, selects, separators and tooltips. |
| TanStack Query | `5.28.0` | Server state, requests and cache invalidation. |
| Zustand | `4.5.2` | Focused client-side state where needed. |
| Zod | `3.23.8` | Runtime/client schema validation where used. |
| Vitest | `1.6.1` | Frontend test runner. |
| Testing Library | Pinned in package manifest | Tests accessible user interactions and component states. |
| Playwright | Via the repository's test tooling | Browser-driven integration/E2E checks where configured. |
| ESLint / Prettier | `9.39.5` / `3.2.5` | Linting and formatting. |
| Recharts / Lucide React | `2.12.7` / `0.372.0` | Charts and icons used by the frontend. |

The browser does not receive the backend API key. The Next.js server-side proxy forwards allowed requests to a fixed configured upstream; browser-supplied authorization headers and credentials are not trusted as the authorization boundary. API authorization remains server-side.

### 4.3 Runtime services

| Service | Role | Verified deployment notes |
|---|---|---|
| PostgreSQL 16 | Cases, artefact metadata, findings, graph data, job/engine records, AI assessments, intelligence records, retention and audit data. | Compose service; readiness and migration checks are part of the runbook. |
| Redis 7 | Job queue/state coordination, bounded caches and related runtime coordination. | Compose service; custom job-state/lease/recovery logic is used instead of Celery/Temporal. |
| S3-compatible artifact store | Original APKs, derived artefacts and raw engine output. | The `docker-compose.yml` production-style service names MinIO. The repository documents that its MinIO image could not be pulled in this environment; the verified local/CI path uses `docker-compose.s3-fallback.yml` and RustFS with the same S3 API contract. MinIO should not be described as live-verified here. |
| Docker Compose v2 | Reproducible local services, isolated worker, deployment overlays. | Primary documented local deployment model. |
| GitHub Actions | Lint, type checks, tests, contract/quality checks, image builds and Compose smoke workflow. | Phase reports cite successful six-job runs, while external/production actions are tracked separately. |

## 5. AI providers and threat-intelligence services are integrations, not detector engines

### AI

The shared provider path uses the OpenAI-compatible SDK and one internal adapter. The configured provider choices recorded in ADR-023/feature status are `ollama`, `openai_compatible`, `openrouter`, `nvidia`, and `groq`, with legacy aliases normalized where documented.

Recorded opt-in evidence includes:

- **Local Ollama:** `qwen2.5:0.5b` served by Ollama `v0.40.11` on the private Docker bridge with cloud disabled. Forced health, AI brief, and AI assessment passed. A stopped-server negative control yielded a typed unavailable state, stored no failed result, and did not fall back to a remote provider.
- **Remote NVIDIA-compatible endpoint:** an operator-supplied configuration using model `minimaxai/minimax-m3.1-flash` passed direct provider, HTTP workflow, and real browser UI checks on 25 October 2026. This was one provider/configuration, not verification of every provider or model.

**Why AI is constrained:** it produces advisory explanations and hypotheses, not canonical findings or scores. It receives bounded evidence-derived context, returns structured output, cites valid case finding IDs, and preserves unknowns/limitations. Passing a reference check means citations resolved structurally; it does not prove semantic entailment. Rejected statements are withheld from ordinary user-facing responses and retained only under the documented audit/disclosure rules. The 8-record human-reviewed packet had 6/7 checker agreement with one disclosed mismatch; this is not a model-accuracy benchmark.

### Threat intelligence

- **Offline STIX 2.1 snapshots:** the importer supports a deliberately bounded profile of simple equality patterns. Unsupported compound patterns/object types/algorithms are skipped with warnings rather than approximately interpreted as exact matches.
- **MalwareBazaar:** opt-in SHA-256 lookup against a fixed provider endpoint.
- **URLhaus:** opt-in URL/domain/IPv4 lookups supported by the implementation; IPv6 host lookup is not advertised because the provider rejected it during live validation.
- **YARA packs:** versioned local/admin-published rules with worker-side digest verification and compilation.
- **Cache:** AES-256-GCM with context-bound associated data, per-case cache semantics and bounded TTL as recorded in Phase 14.
- **Consent:** external queries require the relevant deployment switches, provider credentials/cache-key prerequisites, and per-operation consent/reference. The Phase 14 closure report records live tests against both real providers; post-test configuration was disabled and credentials removed from the local env file.

These services enrich local indicators; they do not receive APK bytes. Full-binary upload to threat-intelligence services is not an implemented capability.

## 6. Open-source project references that are not automatically installed components

The research dossier also discusses MobSF, OWASP Mobile Audit, JADX, Apktool, LIEF, FlowDroid, Mariana Trench, DroidBot, MVT, OSV data, NVD, and other tools or corpora. They are useful comparison points or future integration candidates, but **this document does not represent them as active DroidTrace runtime dependencies unless a pinned manifest, engine registry, report, and test prove the integration**.

Examples:

- **MobSF / OWASP Mobile Audit:** reference products for workflow comparisons, not described as the underlying DroidTrace API or as a required runtime service.
- **JADX / Apktool / LIEF:** specialist tools discussed in research. The current integrated runner inventory must be consulted before claiming a specific one is installed and used by the release.
- **OSV:** matcher code exists, but the current deployed profile has no curated offline OSV snapshot (external exception X-02). The application must report the vulnerability data as not configured instead of issuing a vulnerability-free conclusion.
- **Cytoscape.js / React Flow:** proposed options in the original technology ADR; do not state either is used without confirming it in the current `frontend/package.json` and component code.

## 7. Licensing and redistribution checklist

The existence of an open-source repository does not automatically permit every redistribution or commercial deployment. `THIRD_PARTY_NOTICES.md` is the authoritative repository notice, but it explicitly leaves significant questions open.

| Item | Recorded condition | Action before public/binary distribution |
|---|---|---|
| Androguard | Apache-2.0 recorded | Include required license/attribution notices and review transitive dependencies. |
| APKiD | GPL-3.0 or commercial option; commercial license not obtained per current notice | Resolve GPL compliance or obtain the appropriate commercial license. |
| Quark Engine | GPL-3.0 recorded | Review distribution obligations and keep required notices/source correspondence. |
| Quark rules | Upstream repository lacks an explicit license declaration in the notice | Resolve the rights question; do not assume a missing license means unrestricted permission. |
| YARA rule content | Rule content has its own licensing considerations, separate from the scanner package | Record origin, license, pin and digest for each redistributed pack. |
| Full Python/Node dependency graph | Lockfiles and `docs/third-party/inventory.json` are authoritative inputs | Refresh inventory, license scan, SBOM, and notices for every release. |
| DroidTrace source | README states MIT intent/classifier while noting the final license file is pending in that revision | Confirm the actual root `LICENSE` and intended release license before asserting a final repository license. |

The project has an operational dependency/license check in CI and a third-party inventory, but this does not replace a human legal review. See `docs/reports/PHASE-16-REPORT.md` and `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`.

## 8. Verification record (as recorded by the repository)

The following are the key point-in-time results referenced in the phase reports as of 26 October 2026. They are not rerun by this document; re-run the commands before a new release or after source changes.

| Scope | Recorded evidence | Interpretation / limit |
|---|---|---|
| Phase 04 engine adapters | Real Androguard, APKiD and Quark adapters; raw outputs preserved; evidence-contract normalization; live Compose run. | Verifies the adapter workflow and known fixtures, not all APKs. |
| Phase 05 static analyzer | 20-rule catalogue across four categories, supervised `droidtrace-static` runner, normalizer and live job. | A bounded static-rule set, not exhaustive Android security testing. |
| Phase 06 certificates/SCA | Supervised live job; certificate and SCA findings; deterministic CycloneDX 1.4-shaped inventory. | `PASS (limited)`: no deployed offline OSV snapshot (X-02); no vulnerability status claim. |
| Phase 07 archive/native | Five supervised engines integrated and exercised in a live job. | `PASS (limited)`: heuristic scope; no detection-rate claim. |
| Phase 08 dynamic evidence | Real API 33 AVD, Frida 17.24.3 and ADB capture; 14 trace events and 20 replay findings; deterministic replay checks. | Phase report marks live-capture gate passed; one captured replay job returned `partial`, and its actual coverage/output caveats remain relevant. No production detonation farm. |
| Phase 13 reporting/AI | JSON/PDF/portable package verification, claim checking and live local Ollama workflow. | Phase 13 status is PASS in its report; backward-slicing is deferred by ADR-016 and packages are explicitly unsigned by ADR-017. The small human-review packet is not a general model benchmark. |
| Phase 14 threat intel | Offline STIX/YARA/cache/retention tests plus live MalwareBazaar and URLhaus calls and Compose HTTP workflow. | Phase 14 status is PASS in its report; the runtime is disabled by default after the recorded live test. External calls still require deliberate enabling and consent. |
| Phase 15 quality | 36/36 synthetic quality tests; CI workflow run recorded as all six jobs passing; local Ollama negative/no-fallback control. | `PASS (limited)` under X-03–X-05; no licensed real-world corpus, independent external penetration test, or full provider matrix. No accuracy/precision/recall claim. |
| Phase 16 operations | Backup/restore, worker/database/queue drills, monitoring and six-image/13-target Trivy secret scan with zero secrets recorded in the report. | `PASS (limited)` under X-06–X-11; no production-readiness claim, signed release or external hosted-TLS verification. |
| Phase 17 research | STIX export profile, detached Ed25519 signature checks, 20/20 research checks. | `PASS (limited)` under X-12–X-14; no live detonation sandbox, production signing trust root or full deferred research corpora. |
| Phases 18–20 | Traceability, golden-path integration evidence, submission/compliance audit and engineering freeze. | `PASS (limited)` within audit scope. This does not claim that the hackathon portal submission/video/Drive upload occurred or that official PS-02 full text was retrieved. See X-15–X-20 and OQ-001. |

### Examples of recorded checks

Commands available in the repository include:

```bash
# From repository root
npm run ci
npm --prefix frontend run build

# Focused Phase 15 synthetic quality suite; see DEVELOPMENT.md for exact PYTHONPATH
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m pytest tests/quality -q

# Regenerate the deterministic synthetic corpus before the quality tests
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m tests.quality.corpus

# Verify published API contract from the backend tool environment
cd backend
.venv/bin/python scripts/generate_api_contract.py --check
```

`npm run ci` is designed to exercise the component lint/type/test/contract/contrast/coverage gates. The full worker mypy stage, tests requiring a live object store, or services requiring explicit credentials have their own prerequisites. A failed or not-run prerequisite must be recorded rather than bypassed.

## 9. Security rationale for the integration pattern

DroidTrace deliberately uses a small, explicit boundary around external parsers and engines:

1. Upload bytes are size-limited and hashed; the original is preserved as immutable evidence.
2. The orchestrator accepts only named, configured engines—not a user-provided executable path.
3. Each engine runs as a supervised subprocess with timeouts, bounded stdout/stderr, resource limits and worker isolation.
4. The worker has no internet egress in the standard analysis profile and does not receive the Docker socket.
5. The raw output is preserved and hashed before normalization.
6. A versioned normalizer maps engine-native output into the shared evidence contract.
7. Findings preserve provenance, including engine/rule version, run, source location and raw report linkage where available.
8. Engine outcomes such as failed, partial, unsupported, skipped, timed out and no findings stay distinct.
9. External AI and threat-intelligence operations are API-side, separately configured and consent-gated.
10. The LLM cannot edit the canonical findings, investigation graph, artefacts, score, or provenance.

A container is one layer of defence, not a proof of complete sandboxing. Live hostile execution requires separate lab/sandbox architecture and verification.

## 10. How to update this ledger

When a dependency or engine changes:

1. Update the correct pinned manifest and lockfile through the repository workflow.
2. Update `docs/third-party/inventory.json` and `THIRD_PARTY_NOTICES.md` with origin, version/commit, licence, distribution mode, modifications and integration boundary.
3. Update the engine capability declaration and normalizer if behavior/schema changes.
4. Add positive, negative, malformed-input and failure-mode fixtures.
5. Run the component and cross-component quality gates actually affected.
6. Update the relevant phase report and `docs/FEATURE_STATUS.md` with actual results.
7. Revisit license obligations and redistribution rights; do not silently carry forward the previous release's conclusion.

## 11. Related repository documents

- [`README.md`](../../README.md)
- [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md)
- [`docs/third-party/inventory.json`](../third-party/inventory.json)
- [`docs/DEVELOPMENT.md`](../DEVELOPMENT.md)
- [`docs/FEATURE_STATUS.md`](../FEATURE_STATUS.md)
- [`docs/decisions/ADR-002-technology-stack.md`](../decisions/ADR-002-technology-stack.md)
- [`docs/decisions/ADR-005-evidence-contract.md`](../decisions/ADR-005-evidence-contract.md)
- [`docs/decisions/ADR-007-external-network-policy.md`](../decisions/ADR-007-external-network-policy.md)
- [`docs/decisions/ADR-010-ai-grounding.md`](../decisions/ADR-010-ai-grounding.md)
- [`docs/decisions/ADR-016-backward-slice-context.md`](../decisions/ADR-016-backward-slice-context.md)
- [`docs/decisions/ADR-017-package-signing.md`](../decisions/ADR-017-package-signing.md)
- [`docs/decisions/ADR-018-offline-first-threat-intelligence.md`](../decisions/ADR-018-offline-first-threat-intelligence.md)
- [`docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`](../reports/CLOSURE-EXCEPTIONS-2026-10-26.md)
- Phase reports under [`docs/reports/`](../reports/)

---

*This document summarizes the repository state recorded on 26 October 2026. Always confirm the actual current branch, dependency lockfiles, engine registry, licence inventory, and phase report before using it as a release attestation.*