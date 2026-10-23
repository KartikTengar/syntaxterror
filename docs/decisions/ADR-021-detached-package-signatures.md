# ADR-021: Detached, Opt-In Evidence-Package Signatures With an Explicit Offline Trust Store

- **Status:** Accepted (implementation merged; **production signing remains blocked**)
- **Date:** 2026-10-23
- **Phase:** 17 research extension — verifiable case bundles / trust anchors
- **Technical Story:** Phase 17 plan §2 item "stronger signed case manifests or external trust anchors" and §3.8; ADR-017 deferral of package signing
- **Related:** ADR-017 (packages stay unsigned), ADR-005 (evidence contract), ADR-014 (authorization), ADR-018 (offline-first threat intelligence)

## Context

ADR-017 accepted unsigned evidence packages because a self-contained package cannot bootstrap trust in its own digest, and generating a project key pair without custody, rotation, revocation and trust-root distribution would create a false assurance of authenticity. ADR-017 item 5 deferred detached package signing to Phase 17 and item 6 enumerated what a future design must define: canonical bytes to sign, detached-signature format and algorithm agility, key lifecycle, trust-root distribution, unknown/revoked-key behavior, timestamp semantics, unsigned-mode warnings, migration, and tamper tests.

The Phase 17 plan §3.8 repeats that list and adds: "A digest-only package proves integrity relative to that digest, not authorship."

An inventory of what can be built **now** versus what requires an operational decision shows a clean split:

| Requirement (ADR-017 item 6) | Buildable without a product decision? |
|---|---|
| Canonical bytes to sign | Yes — a small, explicit canonicalization |
| Detached-signature format and algorithm | Yes — one algorithm, explicit versioning |
| Verifier behavior for unknown/revoked keys | Yes — fail closed, absolute revocation |
| Tamper/swapped-manifest/wrong-key tests | Yes — fixtures and tests |
| Trust-root distribution and pinning | Partially — the verifier takes an operator-supplied store and reports its digest, but publication is organizational |
| Key generation, custody, rotation | **No** — no repository may hold or manage production signing keys |
| Revocation *distribution* | **No** — requires an operational channel |
| Trusted timestamps / signer authorization | **No** — requires an external authority |

Because the last four rows cannot be satisfied inside this repository, full "signer authenticity" remains impossible. But the narrow claim "the holder of the private key named by `key_id` signed this exact package and manifest digest" **is** implementable, testable and honest. That is the gap this ADR closes.

## Decision

**Detached Ed25519 signatures are added as an opt-in sidecar capability. The Phase 13 package remains the default and remains unsigned; ADR-017 is unchanged. Production signing is blocked until key custody, rotation, revocation distribution and trust-root publication exist.**

1. **Detached sidecar only.** The signature is a separate `droidtrace-detached-signature/1.0` JSON document written beside the package. Package bytes never change, so existing unsigned packages, digests and verifiers are unaffected.
2. **Signed payload.** The signature binds the package SHA-256, the manifest SHA-256, the export id, and the package format/version. A sidecar moved to a different package fails; a sidecar paired with a rewritten manifest fails; a sidecar whose package was byte-modified fails.
3. **Canonicalization is explicit and versioned.** The signed object is the UTF-8 encoding of JSON with sorted keys, compact separators and ASCII escaping, with the `signature` member removed. This is labelled **DroidTrace canonical JSON v1**. It is *not* RFC 8785 JCS and is not claimed to be one; a future version may adopt JCS behind the `algorithm`/`format` fields, which an old verifier rejects closed.
4. **Ed25519 only, fail-closed agility.** Only `ed25519` is accepted. An unknown `algorithm` value is refused, never guessed.
5. **Explicit offline trust store** (`droidtrace-trust-store/1.0`). The verifier requires an operator-supplied JSON store; there is no embedded key, no trust-on-first-use, no network fetch and no key discovery. The store is a trust anchor, not a signed document; its SHA-256 is reported in every verification so operators can pin it out of band. Malformed stores — duplicate ids, unknown algorithms, private-key-shaped material, inverted validity windows, more than 256 keys or 1 MiB — are refused.
6. **Revocation is absolute and time checks are honest.** A revoked key fails even if the signature was made before revocation. Validity windows are checked against `signed_at`, and because `signed_at` is signer-asserted the result carries the policy text rather than hiding it: no trusted timestamp exists in this format.
7. **The limitation travels with every result.** `SignatureVerification` always includes the canonicalization, trust policy and limitation text: a valid signature proves key possession over this package and manifest digest; it does not prove the signer was authorized, that the package is an official export, or that the underlying acquisition is authentic.
8. **Offline CLIs, no key management.** `droidtrace.tools.sign_package` verifies the full package with the normal evidence-package verifier before signing (a signature over garbage would be worse than no signature) and takes a caller-supplied PEM key; it never generates or stores keys. `droidtrace.tools.verify_package` accepts optional `--signature`/`--trust-store` and reports `signed`/`signature_verified` plus failures; a signature without a trust store is an error, not a pass.
9. **Resource bounds.** Signature sidecar ≤ 64 KiB, trust store ≤ 1 MiB and ≤ 256 keys, manifest read for signing/verification ≤ 8 MiB. No entry is extracted to disk when reading the manifest.
10. **Production use is blocked.** Until private-key custody, rotation, revocation distribution, trust-root publication and trusted timestamp/authorization semantics exist, use is limited to disposable test keys and offline verification. No deployment route signs packages and no signing key material enters the repository.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| RFC 8785 JCS canonicalization | Correct in principle, but the signed object here is a flat DroidTrace document with ASCII-safe members; a small explicit canonicalization that both signer and verifier implement identically is easier to audit than a JCS subset claim. The `canonicalization` field names the exact rules so no conformance is implied. |
| Embed a public key in the verifier | Rejected in ADR-017 and unchanged: rotation and revocation would require a release, and it implies a stable DroidTrace signing identity the project does not operate. |
| Sign inside the package (replace the ZIP) | Changes package bytes, breaks every existing digest and the Phase 13 deterministic build, and couples signature support to the package builder. |
| Sign with the deployment API key | An authentication credential is not a signing key; reusing it blurs authorization and provenance and exposes signing material to the API process. |
| RFC 3161 trusted timestamps | Requires an external timestamp authority and network egress, contradicting ADR-007 offline-first. `signed_at` is labelled signer-asserted instead. |
| Revocation sensitive to signing time | A signature made before revocation could be argued "valid at the time"; without a trusted timestamp that argument is unfalsifiable (the attacker controls `signed_at`). Revocation is therefore absolute. |
| Defer all signing work again | The narrow key-possession claim is independently useful (an operator can already distribute a trust store and sidecars out of band), fully testable, and lands the canonicalization/format/policy decisions ADR-017 required, leaving only organizational work for production enablement. |

## Consequences

### Positive

- ADR-017's acceptance checklist is implemented and tested; the remaining gap is precisely "organizational key lifecycle", not format design.
- Existing packages, digests and verification paths are untouched (opt-in sidecar).
- Every failure mode fails closed and is reported with a reason: unknown key, revoked key, validity window, digest mismatch, manifest mismatch, export-id mismatch, malformed sidecar, malformed trust store.
- The verifier output makes over-trust hard: `signature_verified=true` never appears without the limitation text beside it.
- Content-addressed trust-store digest gives operators a pinning primitive today.

### Negative

- No recipient can conclude, from package + sidecar alone, that DroidTrace or any authorized party produced the package. The claim is key possession, nothing more.
- `signed_at` is signer-asserted; validity-window checks inherit that limit (stated in output).
- Operators must distribute trust stores and sidecars out of band; nothing in the product ships them.
- A compromised trust store redefines truth for its holders; mitigation is out-of-band digest pinning, which the reported trust-store digest supports but does not enforce.

### Risks

- Users may read "signature verified" as "authentic". Mitigation: `limitation` is a required field of every verification result and of the CLI JSON output; the reports UI continues to state the unsigned default.
- A sidecar could be silently dropped, degrading to "unsigned". Mitigation: `signed` is reported explicitly, so absence of an expected sidecar is visible.
- Future algorithm migration could fork verification. Mitigation: `format`/`algorithm`/`signing_context` are signed and version-checked; unknown values fail closed.

## Validation

- `backend/tests/test_package_signature.py` — 17 tests covering: round-trip sign/verify; tampered package bytes; swapped sidecar across packages; wrong key; unknown key; revoked key; not-yet-valid and expired keys; malformed sidecar (unknown fields, bad base64, wrong length); malformed trust store (duplicate ids, wrong key length, private-key-shaped material, inverted window); manifest-digest mismatch; export-id mismatch; sidecar size limit.
- `backend/tests/test_report_export_service.py` — package verification remains correct with and without a sidecar; unsigned packages still verify as `signed=false`.
- `scripts/phase17_research_eval.py` — 100 sign/verify iterations, median 0.536 ms per iteration (raw results: `/tmp/opencode/droidtrace-p17/phase17-research-eval.json`).
- `droidtrace.tools.sign_package` exit codes 0/1/2; `droidtrace.tools.verify_package` exit codes 0/1 mirror the API result; `--signature` without `--trust-store` is an error.
- No signing key, private key or trust-root placeholder is added to the repository, application, worker, frontend or package contents.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md` §2, §3.8
- `docs/decisions/ADR-017-package-signing.md`
- `backend/src/droidtrace/services/package_signature.py`
- `backend/src/droidtrace/tools/sign_package.py`, `backend/src/droidtrace/tools/verify_package.py`
- `docs/research/RESEARCH-CARD-002-detached-package-signatures.md`
