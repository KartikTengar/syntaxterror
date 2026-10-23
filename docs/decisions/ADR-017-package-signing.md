# ADR-017: Evidence Packages Stay Unsigned Until a Scoped Trust-Anchor Capability Exists

- **Status:** Accepted
- **Date:** 2026-10-22
- **Phase:** 13 closure
- **Technical Story:** Phase 13 portable case package; Phase 16 release engineering; Phase 17 trust anchors
- **Related:** ADR-003 (artifact storage), ADR-005 (evidence contract), ADR-014 (authorization), Phase 13 report

## Context

The Phase 13 package is a deterministic ZIP containing `report.json`, `report.pdf`, digest-addressed committed artifacts and `manifest.json`. The manifest records the package identity, case and report identity, selection, per-artifact metadata, a sorted inventory, the manifest digest and `selection.signed=false`, `selection.signature=null`. The in-process verifier and the offline verifier check structure, digests, inventory, report/manifest agreement, duplicate names, traversal, symlinks, encryption, size and compression bounds. They do not establish who produced the package.

Three different properties are often conflated:

| Property | What the current package proves | What it does not prove |
|---|---|---|
| **Content integrity** | The bytes match the recorded SHA-256 digests and the manifest. | That the digest came from a trusted party. |
| **Tamper evidence relative to a known digest** | A copy whose bytes changed no longer matches the digest the verifier was given. | That the known digest itself is authentic, or that the manifest was not replaced together with the bytes. |
| **Signer authenticity / chain of custody** | Nothing. | Who signed, whether a key is trusted, whether it was revoked, or whether the package is an official DroidTrace export. |

The digest is still useful: it detects accidental corruption and changes relative to a digest communicated out of band. But a self-contained package cannot bootstrap trust in its own digest.

### Available requirements

- The Phase 13 plan requires the project to "keep signing keys separate from application data and document unsigned versus signed integrity claims." It does not require signed packages.
- The Phase 17 plan lists "stronger signed case manifests or external trust anchors" as an advanced research extension. It requires a future design covering trust root, key lifecycle, manifest canonicalization, algorithm agility, verifier behavior and unsigned-mode warnings.
- The Phase 16 plan mentions signed/verified release artifacts "where infrastructure supports it"; this concerns release engineering, not case-package authorship.
- No available source mandates signed case packages in Phase 13. The full official PS-02 statement and its submission requirements are unavailable; OQ-001 remains unresolved.

Generating a project key pair now would create an unmanaged trust root. Hardcoding a public key, shipping a private key in the repository, or letting the API sign with an environment key without rotation and revocation would create a false assurance of authenticity. That is worse than an explicitly unsigned package.

## Decision

**Unsigned evidence packages are acceptable for the current Phase 13 implementation, provided every surface identifies them as unsigned.**

1. The package manifest continues to record `signed=false`, `signature=null` and the integrity-only omission text.
2. The manifest omissions, the Phase 13 report, the package-verification API/result, the export UI and the offline verifier state that SHA-256 establishes integrity relative to the manifest and package digest, not signer identity, acquisition authenticity or chain of custody.
3. The verifier continues to refuse a manifest that claims `signed=true` unless a real signature-verification implementation exists. There is no "trust this signature" bypass.
4. No signing key, private key, fake trust root or signature placeholder is added to the repository, application, worker, frontend or package contents.
5. Detached package signing is deferred to a separately scoped future capability. The preferred home is Phase 17 (trust anchors / signed case manifests), with release-key lifecycle input from Phase 16.
6. A future signing design must define:
   - canonical bytes to sign (including manifest canonicalization);
   - detached-signature format and algorithm agility;
   - key generation, storage, access, rotation and revocation;
   - trust-root distribution and pinning;
   - unknown, revoked and unavailable key behavior;
   - timestamp/expiry semantics, if used;
   - explicit unsigned-mode warnings and a migration path for existing packages;
   - tests for tampered payloads, swapped manifests, wrong keys, revoked keys and missing trust roots.
7. Until then, any external chain-of-custody claim must rely on an out-of-band digest or a separate organizational process, not on package authorship.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Generate a local signing key now | It creates an unmanaged trust root, no revocation path and no verifier trust policy. A signature that everyone can generate proves nothing about authorship. |
| Hardcode a public key in the verifier | Key rotation and revocation would require a release; a compromised key could not be withdrawn quickly. It also implies a stable DroidTrace signing identity that the project does not yet operate. |
| Sign with the deployment API key | The API key is an authentication credential, not a signing key. Reusing it blurs authorization and provenance and exposes signing material to the API process. |
| Claim the package digest is a signature | It is self-referential. An attacker who replaces both the package and the digest can present a consistent package. |
| Block all package exports until signing exists | The unsigned package already provides useful integrity and portability, and the limitations can be stated honestly. Blocking would remove value without improving trust. |

## Consequences

### Positive

- No fake trust root or unmanaged private key is introduced.
- The package's actual guarantee is stated precisely in the report, UI, manifest and verifier.
- Future signing has a concrete acceptance checklist.
- The present export remains usable for local forensic review and digest-based transfer.

### Negative

- A recipient cannot prove from the package alone that DroidTrace produced it.
- A malicious party can construct a self-consistent unsigned package; only an out-of-band digest or a future signature can distinguish it.
- Signed-package support remains future work.

### Risks

- Users may over-trust a green verification result. Mitigation: the UI and verifier output must say "unsigned" beside the integrity result, not only in a separate report limitation.
- A future contributor may add `signed=true` without verification. Mitigation: the verifier rejects that manifest today; future tests must preserve the rule.

## Validation

- `verify_package_bytes()` continues to refuse `selection.signed != false`.
- The package-verification response and offline verifier carry `signed=false`, `signature_verified=false` and the integrity scope.
- The reports page shows an unsigned-package notice next to the package controls and verification result.
- The manifest omissions, Phase 13 report, feature status and export UI state the omission explicitly.
- No signing secret or fake trust root exists in the repository.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md` §3
- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-16-OPERATIONS_DEPLOYMENT_RELEASE.md` §3
- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md` §2–6
- `backend/src/droidtrace/services/report_export_service.py`
- `backend/src/droidtrace/tools/verify_package.py`
