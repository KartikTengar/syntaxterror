# RESEARCH-CARD-002: Detached Evidence-Package Signatures

- **Status:** implemented (Phase 17) — **production signing blocked**
- **Date:** 2026-10-23
- **Decision record:** [ADR-021](../decisions/ADR-021-detached-package-signatures.md)
- **Rank in decision matrix:** 2

## Problem statement

ADR-017 left Phase 13 packages honestly unsigned but deferred every signing
semantics: no canonical bytes, no sidecar format, no trust policy, no
revocation behaviour, no tamper tests. Recipients could verify integrity
relative to a digest but nothing about authorship, and a future contributor
had no reviewed design to build against.

## User value

An operator with their own Ed25519 key can bind a package's identity (package
digest + manifest digest + export id + format/version) to that key and let any
recipient holding the trust store verify that binding out of band — without
the package changing, without key material entering the product, and with the
claim's limit stated in every verification result.

## Dependency graph (all satisfied)

- Phase 13 package format (`report_export_service`: `PACKAGE_FORMAT`,
  `PACKAGE_VERSION`, `MANIFEST_NAME`, `verify_package_bytes`) — identity bound
  by the signature; the normal verifier runs *before* signing.
- `cryptography` 42.0.8 — already a backend dependency (Ed25519 primitives;
  AES-GCM used elsewhere).
- ADR-017 — unchanged: packages stay unsigned by default.
- No dependency on network, external service or new infrastructure.

## Evidence produced

- `droidtrace-detached-signature/1.0` sidecar JSON; package bytes untouched.
- Verification results with explicit `canonicalization`, `trust_policy` and
  `limitation` fields, plus per-failure reasons.
- Offline CLIs: `droidtrace-sign-package` (verifies package first; exit 0/1/2)
  and `droidtrace-verify-package --signature … --trust-store …` (exit 0/1;
  signature-without-store is an error, never a pass).
- The signature is *not* evidence of analysis; it is a provenance binding over
  the evidence package.

## False-positive / false-assurance modes

| Mode | Mitigation |
|---|---|
| "Signature verified" read as "official DroidTrace export" | Limitation text is a required field of every result: proves key possession only. |
| `signed_at` read as independently timestamped | Signer-asserted; trust policy says so; validity-window checks inherit the limit and the result records the policy. |
| Trust-store swap (attacker ships own store + sidecar) | Store digest is reported for out-of-band pinning; the store is a trust anchor the operator must obtain through their own channel. |
| Signature made before revocation argued valid | Revocation is absolute; without a trusted timestamp the "valid then" claim is unfalsifiable. |
| Sidecar silently dropped, degrading to unsigned | `signed` is explicit in results; a dropped sidecar is visible. |
| Signature over a garbage package | `sign_package` runs the full package verifier first; the library refuses inconsistent manifests. |

## Resource budget

- Sidecar ≤ 64 KiB; trust store ≤ 1 MiB and ≤ 256 keys; manifest read for
  signing/verifying ≤ 8 MiB; no archive entry extracted to disk.
- Measured: 100 sign+verify iterations, median 0.536 ms per iteration
  (`/tmp/opencode/droidtrace-p17/phase17-research-eval.json`).

## Upstream / literature review

- Ed25519 (RFC 8032) chosen: small signatures, no parameter choices to get
  wrong, supported by the pinned `cryptography` version.
- RFC 8785 JCS considered for canonicalization; explicitly **not** claimed —
  the signed document is flat and ASCII-safe, and a small explicit canonical
  rule ("DroidTrace canonical JSON v1") is easier to audit than a partial JCS
  claim. The `canonicalization` field names the exact rules.
- RFC 3161 trusted timestamps rejected: requires network egress (ADR-007) and
  an external authority.
- sigstore/TUF-style key management reviewed as the production end-state;
  rejected for now because it presumes infrastructure and identity the project
  does not operate.

## Licences

- `cryptography` (BSD-3-Clause/Apache-2.0 dual) — already pinned and reviewed
  in the third-party inventory.
- No new third-party component.

## Dataset requirements

None; synthetic packages and disposable in-test keys are sufficient because
the claim is a deterministic function of bytes and keys.

## Test plan and acceptance threshold

**Threshold (met, narrow claim):** round-trip sign/verify; tampered bytes,
swapped sidecars, wrong/unknown/revoked/not-yet-valid/expired keys, malformed
sidecars and trust stores, manifest/export-id mismatches all fail closed with
reasons; package verification unchanged for unsigned packages; no key material
in the repository; limits enforced.

**Status: MET** for the key-possession claim —
`backend/tests/test_package_signature.py` (17 tests) and
`backend/tests/test_report_export_service.py` pass.

**Status: NOT MET (production signing blocked)** — requires, per ADR-021:
private-key custody, rotation, revocation distribution, trust-root publication,
and trusted timestamp/authorization semantics. None exist; no deployment route
signs packages.
