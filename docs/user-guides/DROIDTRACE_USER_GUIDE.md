# DroidTrace — User Guide for Security Analysts and Reviewers

**Repository:** [`KartikTengar/syntaxterror`](https://github.com/KartikTengar/syntaxterror) (private)  
**Document date:** 26 October 2026  
**Audience:** Hackathon reviewers, security analysts, application-security engineers, forensic examiners, developers and anyone onboarding to DroidTrace.

## 1. What DroidTrace does

DroidTrace is an evidence-centric platform for investigating Android APKs. It stores an original artefact with a cryptographic digest, runs available static or supported replay engines, normalizes their output into findings with provenance, relates findings and indicators in an investigation graph, calculates separate triage/opacity/coverage outputs, and generates evidence-oriented reports. Optional AI features can draft a grounded brief or structured advisory assessment. Offline intelligence snapshots and consent-gated provider lookups can enrich indicators.

DroidTrace is designed to help an analyst investigate, not to replace an analyst with a single “safe/malicious” label. A scan with no findings does not prove the app is safe; a missing or failed engine is not a clean result; and a triage score is not a probability of malware.

## 2. Before you begin

### 2.1 Access and local requirements

The GitHub repository is private. A teammate needs repository access before cloning it. The repository was renamed to `syntaxterror`, while the application/project name remains **DroidTrace**.

Minimum documented development prerequisites:

| Requirement | Version/resource |
|---|---|
| Docker Engine | 24+ |
| Docker Compose | v2+ (`docker compose`) |
| Git | 2.40+ |
| Node.js | 20+ (20.9+ for the frontend package) |
| Python | 3.11+ |
| `uv` | Current version for Python project environments |
| Host resources | At least 8 GB RAM and 20 GB free disk in the development guide; more may be needed for Android analysis or extra models. |

### 2.2 Local-first security model

- Treat any APK or imported trace as untrusted.
- Use only samples you are authorized to investigate.
- Do not upload private customer, personal or confidential application bytes to an external provider without the organization's approval and the product's explicit consent flow.
- Do not turn external integrations on simply to remove a “disabled” state.
- Never commit `.env`, keys, access tokens, model credentials, APKs, traces from real devices, or generated reports containing sensitive information.

## 3. Start the local stack

From a machine with repository access:

```bash
git clone https://github.com/KartikTengar/syntaxterror.git
cd syntaxterror

# First launch only. This is idempotent and does not overwrite existing secrets.
scripts/generate-secrets.sh

cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait
```

The MinIO service configuration is retained, but the repository's documented verified local/CI path uses the RustFS S3-compatible fallback because the MinIO product image could not be pulled in that environment. The fallback keeps the same service name/host and S3 API contract. Do not claim that the MinIO image itself was verified by running the fallback.

### 3.1 Check that services are healthy

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml ps

curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready
curl http://localhost:8000/api/v1/health
```

Expected local addresses documented by the project:

| Service | URL | Purpose |
|---|---|---|
| Frontend | `http://localhost:3000` | Analyst workbench |
| API | `http://localhost:8000` | REST API |
| API docs (development only) | `http://localhost:8000/docs` | Swagger/OpenAPI UI |
| Liveness | `http://localhost:8000/health/live` | Is the API process alive? |
| Readiness | `http://localhost:8000/health/ready` | Can required dependencies be reached within the bounded readiness check? |

If the stack fails to start, check the service logs:

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml logs --tail=200 api
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml logs --tail=200 worker
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml logs --tail=200 frontend
```

Common issues include ports already in use, missing generated Docker secrets, an unhealthy database, or insufficient disk space. Avoid destructive cleanup commands until you know which volumes/images are disposable. `docker compose down -v` deletes volumes and can remove case data.

### 3.2 Authentication and access

In a hosted/team profile, the API's configured credentials and roles control access. The frontend may show a sign-in/identity interface backed by a server-side session/proxy. The API remains authoritative; hiding a button does not grant or revoke permission. Ask the repository/deployment administrator for the intended local key or hosted credential setup—never place a server API key in a `NEXT_PUBLIC_*` variable or commit it.

The API documentation and `docs/DEVELOPMENT.md` are the references for the active configuration. The internal worker endpoints are not public user endpoints and require a worker token.

## 4. Main analyst workflow

The exact navigation depends on the routes exposed by the running build, but the intended case workflow is:

1. Create or open a case.
2. Upload an APK through the case's artifact/upload view.
3. Wait for the API to validate and preserve the original bytes and return the artifact identity/digest.
4. Open the analysis workflow and select only engines actually available in that deployment.
5. Monitor the persisted job and per-engine outcomes.
6. Inspect the findings and their supporting evidence.
7. Review coverage and opacity to understand what was not examined or could not be observed.
8. Use the graph and comparison views to investigate relationships and differences.
9. Import a dynamic trace if one has been collected through an authorized lab workflow.
10. Use reports and optional AI features to prepare an evidence-based handoff.
11. Export and verify a report/package when required.

The sequence below explains the meaning of each stage. It does not imply every engine supports every APK or that every route will be enabled in every deployment.

## 5. Cases and artifact preservation

A **case** groups the artifacts, analysis runs, findings, graph records, intelligence context, reports and audit history that belong together.

When an APK is uploaded:

- The API applies size/validation rules and calculates SHA-256.
- The original is stored as an immutable artefact; the API process does not execute the APK.
- Analysis output and any extracted or derived artefacts are stored separately and linked through provenance.
- The same bytes can be recognized by their digest, but a hash alone does not prove the file's creator or a legal chain of custody.

Keep the displayed artifact ID and SHA-256 with case notes if you need to refer to the exact uploaded bytes. If integrity verification fails, stop and investigate instead of re-uploading blindly or treating it as a finding-free result.

## 6. Starting and reading an analysis run

The analysis service schedules tasks against the deployment's engine catalogue. Engine capabilities can differ by image, configuration, dependencies and optional resources. An engine mentioned in a global allow-list is not necessarily executable in the current deployment.

### Engine outcome vocabulary

| State/meaning | How to interpret it |
|---|---|
| Completed with findings | The engine completed the run and emitted normalized findings. Review the evidence before interpreting severity. |
| Completed with no findings | The engine completed its supported checks and returned no findings. This is not a safety certification. |
| Partial | The engine processed only part of the intended surface or encountered an explicitly recorded limitation. |
| Failed / timed out | The engine did not complete successfully. Do not interpret as clean. |
| Skipped / unsupported capability | The run was not performed for the documented reason. |
| Unknown / not computed | The value or status cannot be established from current evidence. |

The analysis API has documented job operations for submitting a job, listing/getting jobs, reading history, cancellation, retry, queue status and worker status. See `docs/DEVELOPMENT.md` for the actual route table and authentication requirements.

## 7. Finding details and evidence

A finding is an analyst-facing normalized observation, not an unsupported narrative. Open the finding detail and inspect, when available:

- The finding/rule identifier and description.
- Severity or triage metadata, with its source and interpretation.
- Confidence/evidence-strength semantics as defined by the contract.
- The source engine and engine version.
- The analysis run and artifact identity.
- Raw-report/evidence references and source location.
- Whether a statement is observed, inferred, heuristic, unknown or limited.
- The reason and coverage state if source information was not available.

Several engines may report similar facts. DroidTrace's grouping can relate duplicate/corroborating observations while preserving their source occurrences. Do not assume that two observations are independent when they come from the same underlying fact.

## 8. Coverage, opacity and triage priority

These are three deliberately separate outputs.

### Triage priority

A deterministic, versioned operational ranking of the available evidence intended to help prioritize investigation. Its score contributions should be inspectable. It is **not** a calibrated malware probability, and a displayed high score is not a verdict by itself.

### Analysis opacity

Describes how much of the artifact's behavior/content could not be observed or confidently interpreted. Obfuscation and a parser limitation are different causes and should not be conflated.

### Analysis coverage

Shows which intended analysis surfaces ran and what their outcomes were. A missing engine, unsupported capability, or failed parse should be visible. Incomplete coverage should not silently lower triage priority or be represented as “no risk.”

A responsible report discusses all three, together with the actual findings and limitations.

## 9. Investigation graph and APK comparison

### Graph

The graph presents persisted nodes and relationships derived from the case's evidence. Depending on the available analysis, this can include artifacts, findings, certificates, indicators and dynamic events. Select an edge and follow its provenance to understand exactly what created the relationship.

Interpret relationships carefully:

- Exact same digest or exact normalized indicator has a more direct meaning than a heuristic similarity.
- Shared hosting, CDN, SDK or a common public domain does not establish common malware authorship/family.
- A relationship may be observed or inferred; read the edge type, evidence and limitations.

### Compare

The comparison view is for two artifacts in the same authorized case. It compares the persisted analysis records available for those artifacts, such as supported manifest/components/permissions/certificates/indicators/findings and the corresponding deltas. It does not automatically rescan everything, and a missing value may reflect missing coverage rather than a proven absence.

## 10. Static engines and what they mean

| Engine/capability | What to use it for | Caution |
|---|---|---|
| Androguard | Structural APK/DEX/manifest/resource parsing. | A parser result is not a verdict. |
| APKiD | Packer/obfuscator/compiler signatures. | Packer indicators can occur in legitimate apps. |
| Quark Engine | Behavior-oriented rule findings. | Interpret the triggered rule and its evidence; rule output is not universal proof. |
| `droidtrace-static` | Selected manifest/resource/DEX API/indicator rules. | The catalogue is bounded and cannot cover every Android weakness. |
| Certificates | Supported signer/certificate metadata and network security configuration checks. | Parsing a signer is not the same as successful cryptographic signature verification. |
| SCA | Dependencies from available metadata and inferred libraries from compiled DEX. | Inferred library versions can be uncertain; the current deployment has no configured offline OSV snapshot, so it must not claim complete CVE matching. |
| ZIP/nested analysis | Archive layout, bounded nested artifacts and structural anomalies. | Do not infer execution or maliciousness from nesting alone. |
| Entropy/packer/native ELF-JNI | Investigate high-entropy content, packer clues and native metadata. | High entropy/obfuscation is not a malware verdict; not full native reverse engineering. |
| YARA | Match a configured, versioned active rule pack. | No active/available pack is not a clean scan. Verify the pack version/digest. |
| Harness | Self-test task orchestration and persistence. | Not a malware detector. |

The current tool versions and their licenses are documented in [`OPEN_SOURCE_TOOLS_AND_VERIFICATION.md`](../engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md) and `THIRD_PARTY_NOTICES.md`.

## 11. Dynamic trace workflow

DroidTrace separates capture from replay.

1. Collect runtime events only on a device/emulator that you are authorized to use.
2. Use the documented ADB/Frida helper and retain capture configuration, device/runtime version, timestamps and source metadata.
3. Build the versioned `droidtrace.dynamic-trace/1.0` JSONL format.
4. Upload the trace using the Dynamic Traces workflow. It is stored as a separate artifact and hashed; it is not treated as an APK.
5. Start the replay job and inspect its status and findings.
6. Review the event timeline and evidence references; record the observation window and missing permissions/capabilities.

The Phase 08 report records a live API 33 AVD validation using Frida 17.24.3 and ADB. That is evidence for the specific controlled workflow—not a claim that DroidTrace includes a production malware detonation service or that all devices/apps are supported. The current worker has no network egress in the standard profile and does not execute the uploaded APK inside the API process.

## 12. Reports, exports and verification

The report workflow builds a versioned JSON report from persisted data. The PDF is a derived, human-readable version. The portable package includes a manifest and content digests for the packaged files.

Recommended process:

1. Wait until the relevant analysis run reaches a terminal state.
2. Generate or open the report for that run.
3. Read the finding list, engine outcomes, score, opacity, coverage and limitation sections.
4. Download the PDF for ordinary reading.
5. Build/download the portable case package when a portable evidence handoff is needed.
6. Run the package verification path and review each manifest/digest outcome.
7. Keep the manifest and verification result with the handoff.

A successful digest check means package bytes match the recorded digest; it does not prove that the source is trusted or that the ordinary package is signed. The standard export path is explicitly unsigned under ADR-017. The optional detached Ed25519 flow is a key-possession proof path, not a production PKI trust-root guarantee.

Do not rely on a PDF screenshot alone as the canonical evidence record. Use the versioned report, raw-report references and package manifest when available.

## 13. AI Brief and AI Analyst

AI is optional and off by default. The current interface exposes a case-scoped AI Analyst page at `/cases/{caseId}/ai`, in addition to the existing brief workflow in the case Reports area.

### AI Brief

The brief drafts a narrative from bounded, persisted findings. It is useful for an initial summary and handoff, but you must review every important statement against its cited evidence.

### AI Analyst assessment

The assessment returns structured advisory material such as:

- Executive summary.
- Top risks linked to findings.
- Related findings and relationships.
- Root-cause hypotheses.
- Investigation priorities.
- Remediation plan.
- Unknowns and limitations.
- Confidence/interpretation note.

### What the AI result means

- A `citation_resolved` result means the cited finding IDs resolved under the structural validator. It does not mean semantic entailment was proven.
- Hypotheses remain hypotheses; model confidence is not automatically a calibrated probability.
- Unsupported/rejected statements are withheld from ordinary views under the project's validation rules.
- `insufficient_evidence` is a legitimate result.
- AI does not change canonical findings, triage scores, artifact bytes, evidence, graph records or provenance.
- If the provider fails, the API must show a typed error; failure must not generate a successful stored assessment.

### Configure providers responsibly

The documented provider options are `ollama`, `openai_compatible`, `openrouter`, `nvidia`, and `groq` through a shared OpenAI-compatible client. Local and remote paths are separate. Ollama should be selected only when the service/model is actually running and reachable from the API runtime. A host `localhost` address is not automatically reachable from inside a container; the proper address depends on the Compose network.

For remote providers, enable only the needed deployment switches, keep credentials server-side or use `_FILE` secret configuration, and supply consent/reference for each eligible external request. Do not put keys in browser code or logs. The live tests recorded in ADR-023 cover one local model and one NVIDIA-compatible configuration; they are not a guarantee for all models/providers.

## 14. Offline intelligence snapshots and provider lookups

### Offline STIX snapshots

Use the case Intelligence tab to import an authorized STIX 2.1 JSON bundle. The form records source, source version, license, redistribution notes, and optional expected SHA-256. The importer supports a bounded subset of simple equality patterns; compound expressions or unsupported objects are skipped with warnings instead of being approximated.

Importing and activating are separate operations. Review the import result, digest, supported indicator count and warnings before explicitly activating an eligible snapshot. Then run the offline indicator re-check for the case. A match should show the source indicator and snapshot provenance; a miss means the snapshot did not contain the queried indicator—not that the app is benign.

### External MalwareBazaar/URLhaus queries

These are optional. The implementation uses fixed provider endpoints and sends only supported canonical indicators (for example a SHA-256 or supported URL/domain/IPv4 lookup), not the APK bytes. The query must satisfy configuration switches, provider credentials, cache encryption key requirements and per-request consent. The UI should distinguish hits, misses, disabled, stale, rate-limited and error states.

The Phase 14 report records genuine live validation against MalwareBazaar and URLhaus. The report also says the provider config/key was removed from the local environment file and threat intel was disabled after the run. Therefore a fresh environment may show external providers disabled until an authorized operator configures them. Do not attempt live lookups just to make the page look populated.

### YARA packs

Review the active pack/version and any warnings. The API does not compile arbitrary YARA rules; the supervised worker validates the fetched pack digest and compiles/scans in the engine process. An unavailable or inactive rule pack must be displayed as unsupported/not configured rather than interpreted as a clean scan.

## 15. Data retention, deletion and audit

The lifecycle subsystem includes retention preview/execution, legal hold, authorized permanent deletion, durable tombstones, backup-restore handling for tombstones and a case intelligence export.

Before deletion:
- Review the retention preview and scope.
- Confirm the case and requested objects are correct.
- Check any applicable legal hold.
- Ensure the operation is authorized for the current role.
- Understand that shared content-addressed bytes may be preserved if another case still references them.

Keep audit records and exported manifests according to the applicable policy. Do not manually delete database or object-store rows as a substitute for the service workflow.

## 16. Operational and development checks

From repository root:

```bash
# Full configured local CI-style suite
npm run ci

# Production frontend build
npm --prefix frontend run build

# Regenerate secrets without overwriting existing secret files
scripts/generate-secrets.sh
```

Backend and worker tests run in separate environments. Follow `docs/DEVELOPMENT.md` for environment-specific setup and test database/Redis prerequisites. Hosted CI and phase reports are the source for recorded CI evidence; don't reuse old counts as if freshly run.

Useful docs:

- [`docs/DEVELOPMENT.md`](../DEVELOPMENT.md) — setup, service routes, test commands and troubleshooting.
- [`docs/FEATURE_STATUS.md`](../FEATURE_STATUS.md) — current recorded phase status.
- [`docs/architecture/DROIDTRACE_ARCHITECTURE.md`](../architecture/DROIDTRACE_ARCHITECTURE.md) — system internals.
- [`docs/engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md`](../engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md) — versions, licenses and verification.
- [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md) — threat model.
- [`docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`](../security/DATA_CLASSIFICATION_AND_PRIVACY.md) — data classes and privacy controls.
- [`docs/security/RESIDUAL_RISK_REGISTER.md`](../security/RESIDUAL_RISK_REGISTER.md) — residual limitations.
- [`docs/reports/PHASE-13-REPORT.md`](../reports/PHASE-13-REPORT.md) and [`PHASE-14-REPORT.md`](../reports/PHASE-14-REPORT.md) — reports/AI and threat intelligence details.
- [`docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`](../reports/CLOSURE-EXCEPTIONS-2026-10-26.md) — accepted external exceptions.

## 17. Troubleshooting

| Symptom | Likely cause | Recommended action |
|---|---|---|
| Frontend does not load | Frontend container/build issue or port 3000 in use | Check `docker compose ps` and frontend logs; do not assume the API is down until `/health/live` is checked. |
| API liveness works but readiness fails | PostgreSQL/Redis/storage may be unavailable | Check readiness response and API/dependency logs. |
| Upload rejected | Size, archive/format validation or authorization | Read the API's safe error envelope; verify the input is an APK and the caller may upload to the case. |
| Job stays queued/running | Worker not healthy, token mismatch, queue/service problem or lease/reconciliation delay | Check worker/API logs and the documented queue/worker endpoints; don't mark the run clean. |
| Engine says unsupported/unavailable | Engine not in the current deployment catalogue or required dependency missing | Read the capability reason; use an actual supported engine or document the gap. |
| Analysis has no findings | Engine may have completed with none, or coverage may be incomplete | Inspect all engine states, coverage, opacity and parser limitations. No findings is not “safe.” |
| Local AI provider unavailable | Ollama/model not installed or base URL wrong for host/container topology | Check actual runtime and model presence, API-side reachability and local provider status; avoid silent remote fallback. |
| External AI/TI disabled | Default-off switches, missing credentials/key or no consent | Keep disabled unless approved. Follow environment/secret-file docs; never paste keys into the UI. |
| Snapshot import has warnings | Bundle contains unsupported STIX objects/patterns or invalid indicators | Review warning details and supported subset; don't convert skipped indicators into assumed matches. |
| Offline matches section is empty | No active snapshot, no supported case indicators or a genuine zero-match comparison | Check snapshot state, supported indicator count, latest case graph state and re-check result; do not use fake data. |
| Report package verification fails | Manifest/content digest mismatch or malformed package metadata | Do not use the package as a verified handoff. Preserve the failure details and investigate. |
| Docker reports no space | Large images/build cache or retained volumes | Check resource usage first; do not run destructive volume pruning if the volumes may contain case data. |

## 18. Responsible use and known limits

- Test only applications/devices you are authorized to analyze.
- Never call a zero-match result proof of safety.
- Do not infer malware family from a common domain, CDN, tracker or SDK.
- Do not treat entropic content, obfuscation or a packer tag as proof of malicious intent.
- Do not describe inferred library versions as confirmed versions.
- Do not claim OSV-based vulnerability absence when the snapshot is not configured.
- Do not claim every model/provider has been tested based on one live provider test.
- Do not call structural citation resolution a semantic proof of AI claim support.
- Do not claim the synthetic Phase 15 suite measures real-world malware accuracy.
- Do not claim public production readiness, a full detonation sandbox, an ordinary signed export, or that the hackathon has been submitted unless those specific activities have executed evidence.

The repository's latest feature/status report records phases 00–20 as PASS or PASS (limited) on 26 October 2026, with residual conditions enumerated in `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`. A limited PASS means locally executable acceptance gates are met within the documented scope; it does not erase the external limitations.

## 19. Quick glossary

| Term | Meaning in DroidTrace |
|---|---|
| APK | Android application package. |
| DEX | Dalvik Executable bytecode contained in Android apps. |
| Artifact | An uploaded original or a separately recorded derived file/trace/report. |
| Finding | A normalized, evidence-linked security observation. |
| Evidence reference | A pointer to the source item supporting the observation. |
| Provenance | Information about where a result came from, including artefact, engine, version, run and source report. |
| Normalizer | Code that maps raw engine output to the versioned shared evidence contract. |
| IoC/indicator | A hash, URL, domain, IP or other supported value that can be compared with intelligence data. |
| STIX 2.1 | A structured threat-intelligence data format; DroidTrace supports a documented subset of matching patterns. |
| YARA | Rule language/tooling for matching patterns in files or data. |
| SCA | Software composition analysis—identifying software components and possible dependency risk. |
| SBOM | Software bill of materials; the current APK-inferred/CycloneDX-shaped inventory must not be confused with a complete source-build SBOM. |
| Triage priority | Deterministic priority score for investigation, not malware probability. |
| Opacity | An indicator of how much behavior/content remains unobserved or difficult to interpret. |
| Coverage | What analysis surfaces actually ran and their outcomes. |
| `citation_resolved` | Structural citation validation passed; not proof of semantic entailment. |
| PARTIAL | Some work/evidence is incomplete; the exact reason should be shown in the phase report. |
| PASS (limited) | Acceptance criteria for the stated scope are satisfied while explicitly listed external limitations remain. |

---

*User guide current to 26 October 2026. For operational work, prefer the actual capability/status response and current repository configuration over assumptions based on a screenshot or an older report.*