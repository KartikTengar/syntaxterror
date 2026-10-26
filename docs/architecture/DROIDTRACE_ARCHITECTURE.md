# DroidTrace — System Architecture and Engineering Handbook

**Repository:** [`KartikTengar/syntaxterror`](https://github.com/KartikTengar/syntaxterror) (private)  
**Document date:** 26 October 2026  
**Architecture records:** `docs/architecture/ARCHITECTURE.md`, `docs/architecture/PRODUCT_SCOPE.md`, ADR-001 through ADR-023, phase plans, and phase reports.

## 1. Executive overview

DroidTrace is an evidence-centric Android application security and forensic analysis platform. An analyst creates a case, uploads APKs or supported dynamic trace artifacts, preserves immutable originals, executes a bounded set of analysis engines, reviews normalized findings and their provenance, correlates indicators, compares artifacts, evaluates triage priority/opacity/coverage, and produces reports or advisory AI explanations.

The product's core value is not simply invoking multiple scanners. It is the investigation record that surrounds them: raw reports and hashes are retained, normalizers are versioned, findings retain evidence references, duplicate/corroboration grouping does not erase the original observations, graph edges identify their provenance, and incomplete checks remain visible.

DroidTrace is designed for security analysts, malware reverse engineers, application-security engineers, and digital-forensics examiners. It is not intended as a consumer “is this app safe?” verdict service, a runtime protection agent, or a claim of exhaustive malware detection.

## 2. Architectural principles

1. **Evidence before narrative.** The system records the underlying observations first. AI and analyst summaries are downstream explanations, not the source of truth.
2. **Preserve the original.** Original APK bytes are immutable. Decompilation, extraction, repair, trace derivation or analysis output produces separate derived artifacts with parent/transform information.
3. **Verify content identity.** The platform computes SHA-256 during ingestion and uses digest verification for stored objects and exported bundles.
4. **Normalize without losing provenance.** Engine-native output is retained; the shared contract records how observations were translated into normalized findings.
5. **Failure is not “clean.”** Failed, partial, skipped, unsupported, unavailable, timed out, unknown and no-findings outcomes are distinct states.
6. **Keep scoring concepts separate.** Triage priority, analysis opacity and analysis coverage answer different questions and must not be collapsed into one number.
7. **Local-first by default.** Static analysis does not need internet access. AI, threat-intelligence and other external operations require explicit configuration and per-operation consent.
8. **Untrusted input stays untrusted.** APK contents, imported traces, STIX data, YARA rules, engine output and model output are inputs—not instructions or trusted conclusions.
9. **Traceability across components.** OpenAPI and the shared evidence contract prevent the frontend, API and worker from silently disagreeing about data shape.
10. **Honest release scope.** A phase marked PASS (limited) records the gates that were actually executed and keeps external exceptions visible.

## 3. High-level system diagram

```mermaid
flowchart TB
    Analyst[Analyst / Examiner / AppSec Engineer]
    UI[Next.js Analyst Workbench]
    Proxy[Server-side API Proxy]
    API[FastAPI API and Services]
    DB[(PostgreSQL 16)]
    Redis[(Redis 7 Queue / Coordination)]
    Store[(S3-compatible Artifact Store)]
    Worker[Isolated Python Analysis Worker]
    Engines[Named Supervised Engine Runners]
    Evidence[Shared Evidence Contract + Normalizers]
    Graph[Graph / Comparison / Scoring]
    Reports[JSON / PDF / Portable Evidence Package]
    AI[Optional AI Brief / AI Analyst]
    TI[Optional Threat Intelligence Providers]

    Analyst --> UI
    UI --> Proxy
    Proxy --> API
    API --> DB
    API --> Redis
    API --> Store
    Redis --> Worker
    Worker --> Store
    Worker --> Engines
    Engines --> Evidence
    Evidence --> API
    API --> DB
    DB --> Graph
    Graph --> Reports
    Reports --> AI
    API -. consent-gated external call .-> TI
```

**Trust boundary:** the API accepts and authorizes user operations. The analysis worker handles untrusted artifacts under process and container resource controls. External providers are separate, opt-in dependencies. The frontend never acts as the authorization boundary and does not receive server-side credentials.

## 4. Repository layout

| Path | Responsibility |
|---|---|
| `frontend/` | Next.js App Router workbench, React components, API proxy, hooks, UI state and tests. |
| `backend/` | FastAPI REST API, database models/session, authorization, case/artifact/analysis services, report/AI/intelligence APIs and business logic. |
| `worker/` | Queue orchestration and supervised engine runners/adapters. It has a separate Python environment from the API. |
| `shared/api-contracts/` | Generated OpenAPI contract and frontend-facing type alignment. Generated contract files must not be hand-edited. |
| `shared/evidence-contracts/` | Source of truth for shared evidence models, fingerprints, grouping, graph/scoring vocabularies, and generated component copies. |
| `shared/static-rules/` | First-party versioned static-rule catalogue. |
| `infra/` | Docker Compose, environment examples, secret templates, storage fallback, hosted profile and monitoring. |
| `docs/architecture/` | Architecture, product scope, graph/comparison, scoring, API/access-control documentation. |
| `docs/decisions/` | ADRs explaining the major design choices. |
| `docs/reports/` | Phase acceptance reports, live-test evidence indices, closure exceptions, and project-wide audit. |
| `docs/security/` | Threat model, data classification, audit catalogue and residual-risk register. |
| `docs/testing/` | Quality/benchmark protocol and clean-room demo instructions. |
| `DroidTrace_Detailed_Phase_Plans/` | Phase-by-phase engineering plans and acceptance gates. |
| `tests/` | Cross-component integration and Phase 15 quality/security/benchmark suites. |
| `THIRD_PARTY_NOTICES.md` and `docs/third-party/` | Third-party dependency and license inventory. |

## 5. Technology stack and why it was chosen

Exact versions are pinned in the current package manifests and lockfiles. They should be checked before a new release.

### 5.1 Frontend

| Technology | Role | Reason |
|---|---|---|
| Next.js 16.4.2 | App Router, server-side proxy, pages and runtime | Provides a single structured web application and a server-side boundary for API routing. |
| React 18.3.1 | UI composition | Shared component model for case workspace, tables, evidence panels and stateful forms. |
| TypeScript 5.4.5 | Frontend type checking | Helps expose API-contract mismatches during development. |
| Tailwind CSS 3.4.19 | Styling and design tokens | Supports a consistent, restrained analyst interface without needing a separate CSS framework for each page. |
| Radix UI | Accessible interaction primitives | Dialog, select, menu, label, scroll, separator and tooltip behavior. |
| TanStack Query | Server state and request lifecycle | Caches API responses and invalidates/refetches them after changes. |
| Zustand | Focused local state | Holds selected UI state where a server-state cache is not appropriate. |
| Vitest + Testing Library; Playwright where configured | Component and browser tests | Covers page states, user interactions and real workflows. |

The interface is designed as a forensic workbench: status text accompanies colors, evidence is navigable, loading/empty/failure/partial states are explicit, and fabricated metrics or fake buttons are prohibited.

### 5.2 Backend

| Technology | Role | Reason |
|---|---|---|
| Python 3.11+ | API and service implementation | Direct ecosystem support for security tooling and evidence processing. |
| FastAPI | REST endpoints and validation | Async request handling and OpenAPI generation. |
| Pydantic / Pydantic Settings | DTOs and configuration | Explicit validated data shapes and fail-fast environment configuration. |
| SQLAlchemy async | Database access | Structured persistence and transactional service logic. |
| Alembic | Migrations | Versioned, reviewable schema changes. |
| asyncpg | PostgreSQL driver | Async database connectivity. |
| Redis client | Queue, coordination and cache functions | Provides the shared queue/coordination substrate without introducing a separate workflow engine. |
| OpenAI-compatible SDK | Optional AI provider client | One common protocol adapter for configured compatible services. |
| `cryptography` | Authenticated encryption and signature operations | Used for AES-GCM intelligence cache and detached signature operations where configured. |
| ReportLab / pypdf | Report/export operations | Server-side PDF generation and PDF handling. |

### 5.3 Worker and orchestration

The worker is a separate Python project with a separate lockfile and engine runtime. Redis coordinates jobs; custom state-machine and lease/recovery logic owns the lifecycle rather than relying on Celery or Temporal. Engines execute through named adapters and wrappers, not a caller-supplied executable path.

The worker receives no ordinary database credentials and no Docker socket. It accesses assigned artefacts and returns raw output/findings through the internal authenticated API/storage contract. This reduces the blast radius if an APK or parser is hostile, although a container is not an absolute sandbox.

### 5.4 Data and deployment

- **PostgreSQL 16:** structured case, artefact, finding, graph, analysis-run, audit, report, assessment, intelligence, and lifecycle metadata.
- **Redis 7:** queue/state coordination, leases, runtime coordination and related caching/rate-limiting support.
- **S3-compatible object storage:** originals, derived artefacts, raw reports and export objects. The canonical Compose config names MinIO; the verified local/CI path uses the RustFS S3-compatible overlay because the MinIO product image could not be pulled in this environment. That does not make MinIO's own image path live-verified.
- **Docker Compose v2:** reproducible local stack and explicit overlays for fallback/hosted scenarios.
- **GitHub Actions:** CI quality gates, image build and Compose smoke checks.

## 6. Core component responsibilities

### 6.1 Frontend workbench

The main case routes are represented in `frontend/src/app/cases/[caseId]/` and include the case overview, artifacts, analysis, findings, coverage, graph, comparison, traces, intelligence, reports and AI Analyst areas. Some views are case-scoped because analysis state belongs to a particular case; global reports/operations pages have separate scope.

The frontend reads persisted API state. It should not fabricate a case identity, infer roles from a UI label, or display success when the server returned a failure. The server-side proxy holds the configured upstream target; browser-supplied credentials are not forwarded as an authority.

### 6.2 FastAPI API

The API is responsible for:

- Authentication/session interpretation and case/object authorization.
- Upload orchestration, content validation and immutable artifact records.
- Analysis job submission and cancellation/retry where supported.
- Persisting normalized findings and engine-run metadata.
- Graph, comparison and triage/opacity/coverage queries.
- Dynamic trace ingestion and replay scheduling.
- Report generation, PDF/portable export verification and AI advisory routes.
- Threat-intelligence snapshot/provider operations, YARA packs, audit, retention and operational status.
- OpenAPI/contract versioning and safe error envelopes.

The browser is not an authorization boundary: each API operation authorizes the caller and the requested resource server-side. Cross-case references/reads must fail safely.

### 6.3 Analysis worker

The worker claims durable/leased jobs, resolves named registered engines, prepares bounded working directories, invokes engine wrappers under limits, captures bounded output, persists raw reports through the designated interface, and sends a normalized result with per-engine outcome and coverage.

The engine catalogue and capability metadata determine what the deployment can actually run. An engine being mentioned in an allow-list does not prove it is installed/available. Unknown or unsupported capability must be visible.

## 7. Artifact ingestion and provenance

The canonical workflow begins when a user creates or selects a case and uploads an APK:

1. The frontend sends the upload to the API.
2. The API streams the file through size and input checks; it does not execute the APK.
3. The service calculates SHA-256 and records metadata.
4. The original is committed to the internal artifact store under an internal identifier; digest verification is performed as specified by the storage contract.
5. The database stores the artifact/case relationship and integrity metadata.
6. The analyst starts an analysis run with named engine capabilities.
7. Independent engine tasks are placed into the queue and tracked individually.
8. Each runner reads a work copy, performs bounded analysis, and writes a raw report separately from the immutable original.
9. Raw report digests, engine versions and provenance metadata are saved before/with normalization.
10. The UI reads persisted status and evidence; incomplete engines remain visible.

**Integrity distinction:** a SHA-256 digest verifies that bytes match the recorded digest. It does not independently prove who created a file, who collected it, or legal chain-of-custody admissibility. Portable packages are explicitly unsigned under ADR-017 unless a separate signing procedure is actually used.

## 8. Engine adapter and shared evidence contract

The shared evidence contract is the canonical interface between engine output and the rest of the product. It includes models/vocabularies for findings, evidence references, source locations, artefact references, provenance, finding groups and engine-run records. The contract version and the normalizer version are tracked separately.

### Why a contract layer exists

Different engines report different keys, severities, confidence values, identifiers, and native data. Passing native dictionaries straight into the UI would couple every page to every tool and erase semantic differences.

The adapter pattern instead:

1. Declares engine identity and capabilities.
2. Invokes the named tool safely.
3. Captures the native output and tool version.
4. Preserves the raw output and digest.
5. Normalizes known fields into the shared contract with an explicit normalizer version.
6. Retains source/report/artefact references and source locations where available.
7. Represents missing or unknown fields honestly rather than inventing a severity, version, confidence, or location.
8. Groups duplicate/corroborating records without deleting underlying engine observations.

A saved raw report can be re-normalized under a new normalizer version without pretending it was a new scan. Prior results remain traceable and immutable.

## 9. Static and specialist analysis

The integrated registry includes Androguard, APKiD and Quark; the first-party `droidtrace-static` engine; certificate and SCA runners; five Phase 07 modes; YARA; dynamic-trace replay; and a harness/self-check engine. See [`OPEN_SOURCE_TOOLS_AND_VERIFICATION.md`](../engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md) for versions, purposes, license notes and verification context.

### Static baseline

The static engine inspects supported manifest/resource/DEX information and extracts indicators such as domains, URLs, IP addresses and other supported values from observable evidence. Rule outputs should point to supporting structures, locations or report references. It covers a defined set of checks; it is not an exhaustive proof that all security properties of an Android application are correct.

### Certificate/SCA

Certificate parsing records supported signer/certificate facts and Android trust/network-configuration findings. SCA distinguishes build metadata from inferred bytecode libraries. The current live profile has no curated offline OSV snapshot, so a component inventory is not equivalent to a successful vulnerability scan. Unknown versions remain unknown; a CVE is not inferred merely from a guessed library name.

### ZIP, nested artefacts and native signals

The Phase 07 runner covers bounded ZIP inventory, nested artefact analysis, entropy, packer signals, and ELF/JNI metadata. This supports investigation of malformed archives, suspicious file layouts, nested DEX/ZIP/APK candidates and native libraries. These are clues and file-structure observations, not malware attribution. Archive depth, output size and execution time are bounded to reduce denial-of-service risk.

## 10. Dynamic evidence architecture

The dynamic pipeline separates **observation capture**, **trace import**, and **trace replay**:

- A capture helper uses ADB/Frida from an authorized test device/emulator workflow.
- The trace is serialized into the versioned `droidtrace.dynamic-trace/1.0` JSONL contract.
- The API receives the trace as a separate immutable dynamic artifact, computes its digest, and queues the registered dynamic-trace engine.
- The worker validates/replays the trace deterministically and emits dynamic findings with `evidence_source=dynamic`.
- Static and dynamic evidence remain separate so the analyst can distinguish what was inferred from the APK structure from what was actually observed during a particular runtime session.

The 26 October 2026 Phase 08 report records a live AVD API 33 test with Frida 17.24.3 and ADB/logcat/screenshot capture, 14 imported events, and 20 replay findings. It is a controlled-lab test of one workflow, not a general detonation sandbox. The full Phase 08 report retains coverage and replay-outcome caveats.

## 11. Investigation graph, comparison, and scoring

### 11.1 Evidence graph

The graph is built from persisted records. Depending on available evidence, nodes may represent artefacts, findings, certificates, indicators, engine runs, or dynamic events. Edges should encode a defined relationship and retain source/provenance. Exact observed equality and heuristic association are not the same kind of evidence.

Every graph edge should be inspectable and resolve to the source records that produced it. Common hosting infrastructure, a common SDK, or a shared domain alone must not silently become a malware-family conclusion.

### 11.2 APK comparison

Comparison operates on two artefacts in one authorized case and uses saved analysis data. It can compare supported manifest/component/permission/certificate/library/indicator/finding and related evidence, depending on which data is present. Comparisons are derived, versioned content; rerunning after normalization/config changes yields a new comparison rather than editing a prior conclusion.

### 11.3 Three distinct outputs

The scoring API returns these separately and labels them:

- **Triage priority:** a deterministic, bounded operational ranking of the supported evidence, with feature-level contributions. It is not a calibrated malware probability.
- **Analysis opacity:** an indication of how much behavior/content remains difficult to observe, distinguishing concealment from analysis limitations where supported.
- **Analysis coverage:** the matrix of intended analysis surface against checks that actually ran and their outcomes.

A tool failure must not reduce the score silently or be rendered as a clean result. A missing value must say “not computed” or an equivalent explicit state—not zero. Identical evidence plus the same versioned scoring policy should produce deterministic output.

## 12. Reporting and portable evidence packages

The reporting layer assembles a versioned report from persisted data, including available artifact identity, engine outcomes/versions, normalized findings, evidence references/source locations, graph snapshot where available, triage/opacity/coverage and limitations. The report is serialized deterministically and has a SHA-256 digest.

The PDF is generated as a derived artefact from the saved report. The portable case package carries the report, PDF, committed case artefacts and a per-file manifest with digests. Verification checks the archive/manifest and content digests without extracting an untrusted package to a directory first. Stored-package downloads re-verify the recorded digest. A digest verifies integrity relative to a reference; it is not a signature or trusted-origin statement.

Detached Ed25519 package signatures exist as an optional key-possession proof workflow under ADR-021. They are not equivalent to a production trust root or a general statement that all case packages are signed. ADR-017 explicitly records unsigned packages for the ordinary export path.

## 13. AI subsystem architecture

AI is a constrained advisory subsystem, not a scanning engine and not an authority over canonical evidence.

### Provider layer

One OpenAI-compatible client is used behind provider configuration. The documented profiles are `ollama`, `openai_compatible`, `openrouter`, `nvidia`, and `groq`, with legacy aliases where required. Model identifiers and URLs are configuration, not hardcoded product claims. A remote provider must satisfy deployment switches and per-request consent/reference before the call.

### Brief and assessment workflows

- The brief service drafts a narrative from bounded, persisted findings and context.
- The AI Analyst assessment service returns structured sections such as summary, top risks, relationships, root-cause hypotheses, investigation priorities, remediation and unknowns/limitations.
- Claims must use valid finding references for the authorized case.
- A `citation_resolved` status means that the citation structure resolved; it does **not** prove that the source logically entails the prose.
- Unsupported/rejected statement text is withheld from ordinary responses and may only be disclosed where the specifically documented endpoint/permission path permits it.
- `insufficient_evidence` is an acceptable result.
- AI cannot update findings, scores, artifacts, graph or provenance.
- Prompt-injection strings from APKs/tool output are untrusted content, not instructions.

### Verified AI paths and limitations

The repo reports a live local Ollama `qwen2.5:0.5b` path with cloud disabled, including health, brief, assessment, unavailable-server negative control and recovery. It also records a single opt-in NVIDIA-compatible external configuration. Those tests prove the tested configurations and workflows, not all models or all providers. The 8-record claim-review packet has one reviewer, six of seven compared checker decisions in agreement, and one disclosed mismatch; the result is not model accuracy or a representative support metric. Backward-sliced method-level context is deferred by ADR-016 because the current graph does not provide the required method-level call/data-flow graph.

## 14. Threat intelligence and data lifecycle

### Offline snapshots

The STIX 2.1 importer accepts a bounded JSON bundle and supports a documented subset of simple equality patterns for hashes, URLs, domains, IP addresses and email addresses. It does not attempt to approximate compound STIX expressions. Unsupported objects/patterns/algorithms are skipped and counted with warnings. Import is bounded, idempotent by bundle digest, and stores source/version/licence and validity metadata. Import and activation are separate operations; activation is an explicit, audited, transactional administrative action.

Offline matching compares the active snapshot with indicators in the case's latest persisted indicator graph and relevant artifact hashes. Results distinguish not-queried, hit, miss, stale and error states as applicable. A miss means only that the queried indicators were absent from that snapshot; it does not mean the app is benign.

### External providers

MalwareBazaar (SHA-256) and URLhaus (supported URL/domain/IPv4 lookups) are fixed-endpoint connectors. Calls are only allowed when provider/deployment switches, credentials, cache-encryption prerequisites, and per-request consent are satisfied. Responses are bounded while streaming, cached per case with AES-256-GCM and context-bound AAD, and preserve status/freshness. Rate limits and service outages are error/stale states—not negative matches. No APK/DEX/trace/report bytes are sent.

### Retention

Phase 14 records retention preview/run, legal hold, authorised permanent deletion, durable tombstones, shared-byte preservation, tombstone-aware backup restore, and intelligence export. Retention and deletion follow case/object ownership semantics. The feature must not be used to erase shared content still referenced by another authorized case.

The 26 October report records live validation against both MalwareBazaar and URLhaus and subsequent disablement/removal of the temporary credential from the local environment file. Live verification is historical evidence; the default runtime posture remains disabled unless an operator deliberately enables it.

## 15. API contracts, authentication, and authorization

The API uses a versioned `/api/v1` route prefix and publishes OpenAPI. The generated contract is mirrored into the frontend types and checked in CI. Changes should follow the repository's generation scripts; generated files are not to be edited manually.

Every case/object endpoint must enforce authorization on the backend. In hosted mode the API keys/roles determine permissions; the frontend reads safe session/capability information but cannot grant access. The browser proxy uses a server-side fixed upstream, an opaque session cookie and origin checks for state-changing requests. Credentials do not belong in browser bundles, `NEXT_PUBLIC_*` variables, Git, screenshots or logs.

Internal worker routes require the configured worker token and are not meant to be public endpoints. Hosted Compose exposes only the proxy's port; API, worker, database, Redis and artifact store remain on the internal Compose network.

## 16. Deployment topology

### Local/CI stack

From repository root:

```bash
scripts/generate-secrets.sh
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait
```

The fallback profile replaces the MinIO image with RustFS while retaining the service name, hostname, credential contract and S3 API semantics. The repo's documented endpoints are:

- Frontend: `http://localhost:3000`
- API: `http://localhost:8000`
- API liveness: `http://localhost:8000/health/live`
- API readiness: `http://localhost:8000/health/ready`
- API docs in development: `http://localhost:8000/docs`

### Hosted rehearsal profile

`infra/docker-compose.hosted.yml` places Caddy in front of the app. Only the proxy publishes a host port; secrets such as API keys, worker API token and metrics token are environment/secret-file configuration. The hosted profile is a private-team deployment rehearsal. Its completed local drills do not claim public production TLS, Helm/Vault deployment, signed releases, or general production readiness; those are itemized as exceptions in the closure register.

## 17. Test and quality architecture

The repository separates component tests because backend and worker use separate environments.

- **Backend:** `backend/tests`, pytest, coverage; backend coverage threshold is configured in project tooling.
- **Worker:** `worker/tests`, engine fixtures and worker adapter/pipeline tests.
- **Frontend:** Vitest, Testing Library, ESLint, TypeScript, Prettier, contract checker and contrast checker.
- **Cross-component:** `tests/integration/` and `tests/quality/`.
- **Quality corpus:** synthetic artifacts are generated deterministically from source; no real APK sample should be committed. The benchmark explicitly avoids claiming real-malware accuracy.
- **CI:** GitHub Actions runs the component gates, license/dependency checks, image builds and Compose smoke tests.

Typical full local check:

```bash
npm run ci
npm --prefix frontend run build
```

The full check may require a running test Redis/PostgreSQL and a suitable Docker environment. Live object-store tests are skipped unless a test endpoint is intentionally configured. Any skipped or not-run gate must be reported as such.

## 18. Current documented phase and limitation snapshot

`docs/FEATURE_STATUS.md` (26 October 2026) records phases 00–20 as PASS or PASS (limited), with exceptions individually documented. “Limited” is meaningful; it is not a claim that every future deployment condition is satisfied.

Important accepted limitations include:

- The official expanded PS-02 statement behind portal authentication was not retrieved (OQ-001 and X-01/X-15/X-17). The project does not claim verbatim conformance to text it could not inspect.
- The deployed environment has no offline OSV snapshot (X-02), so no CVE-free claim is made by the live job.
- Phase 15 is PASS (limited) with no licensed representative real-world corpus, independent external penetration test, or full external provider matrix (X-03–X-05). No accuracy/precision/recall or production-readiness claim is made.
- Phase 16 is PASS (limited) with external public-TLS, Helm/Vault, signing/SLSA, VEX and disk-pressure items accepted as exceptions (X-06–X-11).
- Phase 17 is PASS (limited), but a live detonation sandbox, production trust root and deferred corpora are not claimed (X-12–X-14).
- The hackathon recording/Drive/portal and collaboration/organizer steps remain recorded as owner-accepted external actions in X-16–X-20; the engineering freeze does not claim that the hackathon was submitted.
- Packages are not ordinarily signed; the optional detached Ed25519 path proves key possession only, not a production trust chain.
- Method-level backward slicing is deferred; the graph is an evidence/relationship graph, not a full program call graph or taint engine.
- The single-reviewer eight-record AI claim review is a small synthetic evaluation, not a broad model-quality benchmark.

## 19. Key architecture decisions

| ADR | Decision summarized |
|---|---|
| ADR-001 | Monorepo structure. |
| ADR-002 | Core stack: Next.js/React/TypeScript, FastAPI/Python, PostgreSQL, Redis, S3-compatible storage, Docker Compose. |
| ADR-003 | Interface-first content-addressed artifact storage. |
| ADR-004 / ADR-011 | Durable job lifecycle, worker interface and isolation. |
| ADR-005 / ADR-012 | Shared versioned evidence contract and isolated engine adapters. |
| ADR-006 / ADR-014 / ADR-015 | Auth model, resource authorization and frontend credential boundary. |
| ADR-007 | External network policy: zero-egress/local-first defaults and consent for each external call. |
| ADR-008 | Local-first/air-gap-capable deployment model. |
| ADR-009 | Static analysis and dynamic evidence remain distinct; trace replay is separate from live capture. |
| ADR-010 / ADR-023 | AI grounding, provider model and local-first AI Analyst. |
| ADR-013 | Triage priority, opacity and coverage are distinct outputs. |
| ADR-016 | Method-level backward-slice context deferred until a real supported call/data-flow graph exists. |
| ADR-017 / ADR-021 | Unsigned standard package path and optional detached signature proof. |
| ADR-018 / ADR-019 | Offline-first threat intelligence and YARA lifecycle. |
| ADR-022 | Bounded STIX 2.1 export profile. |

## 20. Related documents

- [`README.md`](../../README.md)
- [`docs/DEVELOPMENT.md`](../DEVELOPMENT.md)
- [`docs/FEATURE_STATUS.md`](../FEATURE_STATUS.md)
- [`docs/architecture/ARCHITECTURE.md`](ARCHITECTURE.md)
- [`docs/architecture/PRODUCT_SCOPE.md`](PRODUCT_SCOPE.md)
- [`docs/requirements/PS02_TRACEABILITY.md`](../requirements/PS02_TRACEABILITY.md)
- [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md)
- [`docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`](../security/DATA_CLASSIFICATION_AND_PRIVACY.md)
- [`docs/security/RESIDUAL_RISK_REGISTER.md`](../security/RESIDUAL_RISK_REGISTER.md)
- [`docs/engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md`](../engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md)
- [`docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`](../reports/CLOSURE-EXCEPTIONS-2026-10-26.md)

---

*Architecture summary as recorded on 26 October 2026. For a live deployment, verify the configured service profile, engine capability catalogue, current lockfiles, database migrations and phase-specific report before making operational or compliance claims.*