# Closure Exceptions — Final Freeze 2026-10-26

- **Owner:** Project owner (Kartik Tengar, DroidTrace)
- **Decision date:** 2026-10-26
- **Scope:** final closure of Phases 00, 06, 07, 15, 16, 17, 18, 19 and 20
- **Basis:** the owner accepted the following **external-only** scope
  exceptions for the final freeze. Every other acceptance item is backed by
  executed local evidence in the phase report named below.

## What this document does and does not mean

This register records a **scope decision**, not executed work. It does not
claim that a hosted deployment, a public submission, a human video, a
production signing root, a licensed corpus or an independent review happened.
Those actions remain outstanding and are also recorded in
[`docs/security/RESIDUAL_RISK_REGISTER.md`](../security/RESIDUAL_RISK_REGISTER.md)
and the relevant phase reports.

A phase marked `PASS (limited)` below means: every acceptance item that can be
executed in this repository/environment is green, the remaining item is an
external dependency listed here, and the owner has accepted that dependency as
outside the phase's closeable scope. No phase claims production readiness,
detection accuracy, package authenticity or a completed hackathon submission.

## Accepted exceptions

| ID | Phase | External dependency | Why it cannot be executed here | Effect on the phase's claims | Owner decision |
|---|---|---|---|---|---|
| X-01 | 00 | Official PS-02 full text / OQ-001 | The organiser portal is not accessible from this environment; no credentials or official text export exist locally. | Requirements and traceability remain grounded in the official summary, dossier and phase plans. The phase does **not** claim verbatim PS-02 conformance. | Accepted 2026-10-26 |
| X-02 | 06 | Offline OSV vulnerability snapshot | The live deployment has no curated `DROIDTRACE_OSV_SNAPSHOT`; the matcher is implemented and tested against a synthetic snapshot. | The live job claims the certificate and component inventory, not vulnerability status. SCA reports `not_configured` and the job is honestly `partial`. | Accepted 2026-10-26 |
| X-03 | 15 | Licensed, human-reviewed real-world corpus | No licence, immutable sample set or independent labels are available; synthetic fixtures cannot support precision/recall/accuracy. | No accuracy, precision, recall or calibration claim is made. The benchmark remains descriptive. | Accepted 2026-10-26 |
| X-04 | 15 | Independent external penetration test | No external reviewer or engagement is available in the freeze window. | The internal security review and test-assisted checks stand; they are not an independent assurance claim. | Accepted 2026-10-26 |
| X-05 | 15 | External AI provider matrix | Provider credentials, terms and rate limits for a full model matrix are not available; local Ollama and one consented NVIDIA run are the executed evidence. | AI behaviour is claimed only for the executed local model and the recorded provider run, not for every provider/model. | Accepted 2026-10-26 |
| X-06 | 16 | Remote public-TLS deployment | No public host, domain, DNS control or TLS certificate authority is available in this environment. | The hosted Compose overlay is verified on loopback; no public deployment or public SLA is claimed. | Accepted 2026-10-26 |
| X-07 | 16 | Helm chart and Vault/secret manager | No Kubernetes cluster, Helm runtime or Vault instance exists; Compose profiles and Docker secret files are the supported path. | Deployment evidence is Compose-based only. Helm/Vault readiness is not claimed. | Accepted 2026-10-26 |
| X-08 | 16 | sigstore/SLSA signing identity and transparency log | No OIDC identity, Fulcio/Rekor account or release signing identity is available. | Images and SBOMs are checksummed and scanned; provenance/authenticity is not claimed. | Accepted 2026-10-26 |
| X-09 | 16 | Tagged and signed release | No release tag, signing key or release approval exists in the freeze window. | The repository and Compose profiles are reproducible; a tagged/signed release is not claimed. | Accepted 2026-10-26 |
| X-10 | 16 | VEX feed and severity-gate adjudication | No VEX source or vulnerability adjudication owner exists; scanner output is retained without a VEX disposition. | Vulnerability scan results are evidence, not a VEX-cleared release statement. | Accepted 2026-10-26 |
| X-11 | 16 | Fault-injected disk-pressure drill | Injecting real disk pressure on the shared host risks the running stack; the alert logic is unit-tested but no safe isolated host drill was run. | Worker/DB/queue drills are executed; disk-pressure recovery is covered by unit tests only and is not claimed as a live drill. | Accepted 2026-10-26 |
| X-12 | 17 | Live detonation sandbox / isolated device | No cloud sandbox, isolated lab device or emulator farm is available for hostile execution. | Research extensions, static analysis and replay are verified; live detonation is not claimed. | Accepted 2026-10-26 |
| X-13 | 17 | Production signing trust root | No HSM/KMS, key custody, rotation or revocation authority exists; detached Ed25519 test keys prove the mechanism only. | Package signing is a mechanism demonstration, not a production trust root. | Accepted 2026-10-26 |
| X-14 | 17 | Deferred research corpora/streams | The licensed datasets and partner inputs for the deferred streams are not available. | Implemented streams are evaluated locally; unimplemented streams are marked blocked/not applicable, never passed. | Accepted 2026-10-26 |
| X-15 | 18 | OQ-001 official PS-02 text | Same portal dependency as X-01. | The readiness audit is complete against the available sources; verbatim specification coverage is not claimed. | Accepted 2026-10-26 |
| X-16 | 19 | Video recording, Google Drive upload and official portal submission | These are human actions requiring the team's recording, a Google account with Drive sharing and the organiser portal. | The compliance audit and checklist are complete; submission itself is not claimed as executed. | Accepted 2026-10-26 |
| X-17 | 19 | OQ-001 official PS-02 text | Same portal dependency as X-01. | The audit records the unresolved question rather than inventing an answer. | Accepted 2026-10-26 |
| X-18 | 20 | GitHub collaborator additions | Requires organisation/repository administration and the team members' GitHub accounts. | The repository and CI are verified; collaborator access is not claimed. | Accepted 2026-10-26 |
| X-19 | 20 | Organiser clarification of iterative history | Requires the organiser's reply; no authentic historical commits can be manufactured. | The genuine commit history is preserved; no retroactive or fabricated history is created. | Accepted 2026-10-26 |
| X-20 | 20 | Video, Drive and portal submission | Same human/external actions as X-16. | The final freeze is an engineering freeze; the hackathon submission remains an owner action. | Accepted 2026-10-26 |

## Phase 08 is deliberately not in this table

Phase 08's live ADB/Frida capture gate is **not** an accepted exception. The
project rule is explicit: Phase 08 may not be marked green unless live capture
is actually exercised. If the emulator attempt in this freeze fails, Phase 08
stays `PARTIAL` and the failure is recorded honestly.

## Review and revocation

The owner may withdraw any exception by reopening the phase. An exception
does not remove the corresponding residual risk; it only records that the
phase's local scope is closed while the external action remains outstanding.
