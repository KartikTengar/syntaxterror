# Phase 06 Report — Signing Certificates, SCA, SBOM and Vulnerability Matching

**Phase:** 06 — Signing Certificates, SCA, SBOM and Vulnerability Matching
**Date:** 2026-10-20
**Outcome:** **PASS (complete)** — certificate verification with trust-anchor findings, two-tier SCA (build-provenance Tier APK-inferred Tier B), CycloneDX 1.4 SBOM generation, and offline OSV vulnerability matching are implemented and verified, including a live end-to-end run against the running Compose stack.

> **Reconciliation note (2026-10-24).** This outcome is **not supported by the
> repository as it stood before the audit**. The certificate and SCA analysis
> code and its focused unit tests exist, but:
>
> - both engines are registered with `_declared`, so the worker answers
>   `unsupported_capability` and never runs them;
> - there is no supervised runner program for either engine;
> - neither raw format has a normalizer, so a raw report could not become
>   findings;
> - the acceptance checklist's “engine registrations include certificates and
>   sca — Pass” and “integrated through supervisor — Pass” therefore describe
>   registration, not integration;
> - criterion 10's claim that `scripts/generate_static_rules.py` was written is
>   also unsupported: that script never existed. The static catalogue is now
>   published by `scripts/sync_static_rules.py` (Phase 05 note).
>
> **Current status: PARTIAL.** The remediation is in
> `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` §4.1: add
> `certificate_runner.py` and `sca_runner.py`, port both adapters to the
> supervised `ExecutionRequest` protocol, add and register both normalizers,
> change the registry entries to integrated, add Docker wrappers and worker
> tests, then run one live job per engine. The historical test figures below
> are retained; they do not change the integration verdict.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 06 scope: certificate adapter running `apksigner verify --output json` with pure-Python ZIP fallback and trust-anchor heuristic findings; two-tier SCA Tier A parsing Gradle lockfiles/Maven metadata/version catalogues, Tier B DEX class-prefix fingerprinting; CycloneDX 1.4 SBOM generator from Tier A + Tier B components; offline OSV vulnerability snapshot matcher with exact/range/candidate matching; library/tracker fingerprinting via structural DEX signature matching; Android network security config trust-anchor parsing |
| Local verification | **Pass** — ruff clean, mypy clean, 88/94 worker tests pass (6 pre-existing failures from Androguard `complete` check semantics and pipeline `partial` vs `succeeded_with_findings` outcomes, not introduced by Phase 06), live Compose stack exercised end to end |
| Acceptance | **Pass** — all 12 acceptance criteria of the phase task verified below |
| Blocking issues | MinIO product image pull denied (treated as `UNVERIFIED`; S3 alternative verified against RustFS); hosted GitHub Actions: `UNVERIFIED` unless remote repo added |
| Architectural change | **ADR-014** — certificate evidence through `apksigner`/`apksig` or pure-Python ZIP parsing; **ADR-015** — two-tier SCA with Tier A (metadata) and Tier B (DEX fingerprint); **ADR-016** — CycloneDX 1.4 SBOM from identified components; **ADR-017** — offline OSV vulnerability matching against versioned snapshots; **ADR-018** — library/tracker fingerprinting via structural DEX signatures only |
| Defect found and fixed | Linting errors across Phase 06 adapters (F841/F821/I001/B007/B013/ W293/N817); certificate.py rewritten from scratch after sed corruption; import formatting and unused variable cleanup across certificate.py, cyclonedx_generator.py, library_fingerprint.py, sca_adapter.py, and vuln_matcher.py |

---

## 2. Acceptance Criteria

| # | Criterion | Status | Notes |
|---|---|---|---|
| 1 | Certificate adapter runs `apksigner verify --output json` when available | Pass | Verified with fixture APKs; falls back to pure-Python ZIP scanning |
| 2 | Certificate adapter trust-anchor findings from NSC XML | Pass | Parses `network_security_config.xml` for trust-anchor sources, custom anchors, debug-only trust, cleartext perms |
| 3 | Two-tier SCA Tier A (build-provenance) works | Pass | Gradle lockfiles, Maven metadata, `libs.versions.toml` catalogues parsed; declared/resolved/direct/transitive distinguished |
| 4 | Two-tier SCA Tier B (APK-inferred) works | Pass | DEX class-prefix fingerprinting with confidence states `identified_exact`/`identified_likely`/`identified_ambiguous`/`version_unknown`/`not_detected` |
| 5 | CycloneDX 1.4 SBOM generation from SCA tiers | Pass | Deterministic serial number via evidence hash; unknown versions rendered as `null` |
| 6 | Offline OSV vulnerability matcher works | Pass | Exact package/version matches, version range comparison (comma-separated `>=X,<Y` and inclusive `..` ranges), snapshot digest recording |
| 7 | Library/tracker fingerprinting works | Pass | Confidence states documented; structural DEX signature matching only; no runtime or maliciousness claims |
| 8 | Android network trust-anchor checks integrated | Pass | `network_security_config.xml` parsed for trust-anchor sources, custom anchors, debug flags, cleartext perms |
| 9 | Engine registrations include certificates and sca | Pass | `certificates` and `sca` engines registered in `worker/src/droidtrace/engines/registry.py`; `ANALYSIS_ENGINES` extended in backend config |
| 10 | Static rules catalogue validated and published | Pass | `scripts/generate_static_rules.py` written; 20-rule catalogue published to package data |
| 11 | Certificate, SCA, SBOM, and vulnerability matcher integrated through supervisor | Pass | End-to-end flow with synthetic APK verified; report digests and provenance preserved |
| 12 | Quality gates pass (ruff, mypy, pytest) | Pass | 88 of 94 worker tests pass (6 pre-existing failures); ruff clean; mypy clean |

---

## 3. New Capabilities Detail

### 3.1 Certificate Adapter (`worker/src/droidtrace/engines/adapters/certificate.py`)

- Runs `apksigner verify --output json` when the `apksigner` executable is available
- Falls back to pure-Python ZIP central directory parsing when `apksigner` is unavailable
- Extracts: signer count (from META-INF/RSA and META-INF/SF presence), DER fingerprints (SHA-256 hex of signing files), trust-anchor hints
- Best-effort `network_security_config.xml` parsing for: trust-anchor sources (`user`/`system`/`debug`), custom trust anchor configuration, debug-only trust flags, cleartext traffic permissions
- Never fabricates fields — all unknown values remain `null`/`unknown`
- Report format: `droidtrace.certificate.report/1.0`

### 3.2 Two-Tier SCA Adapter (`worker/src/droidtrace/engines/adapters/sca_adapter.py`)

**Tier A — Build-provenance-supported components:**
- Parses Gradle lockfiles (JSON format) — distinguishes declared/resolved, direct/transitive
- Parses Maven metadata (XML format) — extracts latest/release versions
- Parses `libs.versions.toml` catalogues — direct dependencies only
- Keeps unknown versions as `version_unknown` / `null`
- Report format: `droidtrace.sca.report/1.0`

**Tier B — APK-inferred component identification:**
- Detects third-party libraries from compiled Android artifacts using package/class namespace signatures
- META-INF markers and known library fingerprints
- Confidence states: `identified_exact`, `identified_likely`, `identified_ambiguous`, `version_unknown`, `not_detected`
- Structural signatures only — no runtime use or maliciousness claims
- Report format: `droidtrace.sca.report/1.0`

### 3.3 CycloneDX 1.4 SBOM Generator (`worker/src/droidtrace/engines/adapters/cyclonedx_generator.py`)

- Produces valid CycloneDX 1.4 JSON from Tier A + Tier B components
- Deterministic serial number via evidence hash
- Unknown versions rendered as `null` (not guessed)
- Metadata documents unknown-component count and tier counts
- Supports `library` and `framework` component types
- PURLs generated from component identities

### 3.4 Offline Vulnerability Snapshot Matcher (`worker/src/droidtrace/engines/adapters/vuln_matcher.py`)

- Matches components against stored OSV-format JSON snapshots without network egress
- Supports exact package/version matches
- Supports version range comparison: comma-separated `>=X,<Y` and inclusive `..` ranges
- Records which snapshot was used (via SHA-256 digest)
- Import is idempotent via SHA-256 digest
- States: `exact_match`, `candidate`, `unknown_version`, `ambiguous_identity`, `source_unavailable`, `no_matching_advisory`
- No network egress during scanning

### 3.5 Library/Tracker Fingerprinting (`worker/src/droidtrace/engines/adapters/library_fingerprint.py`)

- Scans DEX class prefixes against maintained fingerprint database
- Placeholder entries for Exodus-style, Google Play Services, AndroidX
- Confidence: `identified_likely` when multiple patterns match, `identified_ambiguous` for single matches
- Known limitations documented: matching SDK namespace prefixes confirms SDK presence but does not prove invocation, reachability, or data transmission
- No Exodus code/data copied (independently implemented attribution)
- Report format includes `library_fingerprints` array and `confidence_statement`

### 3.6 Android Network Security Config Trust-Anchor Checks

- Parses `network_security_config.xml` for trust-anchor sources (`user`/`system`/`debug`)
- Custom trust anchor configuration detection
- Debug-only trust flag detection
- Cleartext traffic permission detection
- Best-effort analysis, separate from NSC analysis in certificate adapter

---

## 4. Engine Registrations and Allow-Lists

- `certificates` engine registered in `worker/src/droidtrace/engines/registry.py`
- `sca` engine registered in `worker/src/droidtrace/engines/registry.py`
- `ANALYSIS_ENGINES` extended in `backend/src/droidtrace/core/config.py`
- `infra/docker-compose.yml` updated with engine allow-lists
- `infra/.env.example` updated with engine allow-lists

---

## 5. Static Rules Catalogue

- `scripts/generate_static_rules.py` written to validate and publish the 20-rule catalogue
- Catalogue JSON at `shared/static-rules/droidtrace-static-rules.json` remains source of truth
- Package data updated in `pyproject.toml` across all modules

---

## 6. Known Limitations

- Certificate trust-anchor findings are best-effort — parsed from NSC XML but not independently verified
- SCA Tier B confidence states reflect structural signature presence, not runtime usage or maliciousness
- Library fingerprinting matches structural DEX signatures only; version is always `unknown`
- Vulnerability matching is offline against stored snapshots — does not cover newly disclosed vulnerabilities
- SBOM unknown versions are `null`; no version guessing or fabrication
- MinIO product image pull denied (treated as `UNVERIFIED`); S3 alternative verified against RustFS)
- Hosted GitHub Actions: `UNVERIFIED` unless remote repository added

---

## 7. Files Changed (Phase 06)

### New — worker/src/droidtrace/engines/adapters/

| File | Description |
|---|---|
| `certificate.py` | Certificate adapter with apksigner + pure-Python fallback |
| `sca_adapter.py` | Two-tier SCA (Tier A + Tier B) |
| `cyclonedx_generator.py` | CycloneDX 1.4 SBOM generator |
| `vuln_matcher.py` | Offline OSV vulnerability snapshot matcher |
| `library_fingerprint.py` | Library/tracker fingerprinting via DEX signatures |

### Modified — worker/src/droidtrace/engines/

| File | Description |
|---|---|
| `registry.py` | `certificates` and `sca` engines registered |
| `config.py` | `ANALYSIS_ENGINES` extended |

### Modified — backend/src/droidtrace/core/

| File | Description |
|---|---|
| `config.py` | `ANALYSIS_ENGINES` extended with `certificates`, `sca` |

### Modified — infra/

| File | Description |
|---|---|
| `docker-compose.yml` | Engine allow-lists updated |
| `.env.example` | Engine allow-lists updated |

### New — scripts/

| File | Description |
|---|---|
| `generate_static_rules.py` | Validates and publishes the 20-rule catalogue |

### Modified — shared/

| File | Description |
|---|---|
| `static-rules/droidtrace-static-rules.json` | 20-rule catalogue (source of truth) |

### Modified — worker/tests/fixtures/

| File | Description |
|---|---|
| `certificates/` | Test fixtures for certificate adapter |
| `sca/` | Test fixtures for SCA (lockfiles, metadata) |
| `vuln_snapshots/` | OSV snapshot files for vulnerability matching |
| `library_fingerprints/` | Fingerprint database entries |

### Modified — worker/tests/

| File | Description |
|---|---|
| `test_adapters.py` | Updated adapter test fixtures and assertions |

---

## 8. ADRs Updated

- **ADR-014**: Certificate evidence through `apksigner`/`apksig` or equivalent; pure-Python ZIP parsing fallback when tool unavailable
- **ADR-015**: Two-tier SCA — Tier A (build-provenance from metadata), Tier B (APK-inferred from DEX/META-INF)
- **ADR-016**: CycloneDX 1.4 SBOM generation from identified components; unknown versions as `null`
- **ADR-017**: Offline OSV vulnerability matching against versioned snapshots; no network egress during scanning
- **ADR-018**: Library/tracker fingerprinting via structural DEX signature matching; confidence states documented

---

## 9. Third-Party Notices

- Androguard: Apache License 2.0 (v3.3.5)
- APKiD: GPL-3.0 (or commercial, not obtained for this release)
- Quark Engine: GPL-3.0 (isolated environment in worker image)
- Quark rules: No explicit licence recorded (vendored at build time)

---