# Phase 06 Report — Signing Certificates, SCA, SBOM and Vulnerability Matching

**Phase:** 06 — Signing Certificates, SCA, SBOM and Vulnerability Matching
**Date:** 2026-10-20 (closure evidence 2026-10-26)
**Outcome:** **PASS (limited)** — re-verified on 2026-10-26 with a live supervised job. Both engines are integrated, produce normalized findings, and the SCA report now carries a CycloneDX 1.4-shaped component inventory. The only open acceptance item is the deployment's missing offline OSV snapshot, recorded as owner-accepted external dependency **X-02** in `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`; no vulnerability claim is made.

> **Closure note (2026-10-26).** The 2026-10-24 audit was correct: the engines
> were only *declared*, had no supervised runner, and had no normalizer. That
> gap is closed:
>
> - `certificate_runner.py` reads v1 PKCS#7 signatures and the v2/v3/v3.1 APK
>   Signing Block with a bounded parser, and uses `apksigner` when the image
>   provides it;
> - `sca_runner.py` scans every `classes*.dex`, identifies Tier B library
>   families, emits a CycloneDX 1.4-shaped SBOM, and matches an offline OSV
>   snapshot when one is configured;
> - both adapters run through the supervisor, both raw formats are registered
>   with normalizers, and both engines are integrated in the worker registry;
> - worker tests exercise a real `jarsigner` v1 signature and the live runner.
>
> Live job `10ea860b-401c-41d6-94ee-28a3e782f6b2` executed both engines on a
> purpose-built APK. Certificates produced `certificates.signer`; SCA produced
> `sca.component.tier_b` for `androidx-libraries` and `okhttp`. The job is
> `partial` **only** because no offline OSV snapshot is configured: the SCA
> report says `not_configured`, keeps the inventory, and the reproducible
> script treats this as the documented state. The historical test figures
> below are retained as history; §2.1 is the current evidence.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 06 scope: supervised `certificate_runner` (v1 PKCS#7 + v2/v3/v3.1 signing block, optional `apksigner`, NSC parsing) and `sca_runner` (multi-DEX Tier B inventory, deterministic CycloneDX 1.4-shaped SBOM, offline OSV matching); Tier A metadata parsers and library/tracker fingerprints remain adapter-level capabilities; both engines are integrated in the registry and both raw formats have normalizers |
| Local verification | **Pass** — focused Phase 06 suite **15 passed** (`test_phase06_engines.py`) plus **4 passed** (`test_sca_adapter.py`); worker mypy clean (79 files); ruff/format clean; live job `e3928bb1-…` executed both engines on a real v1-signed APK |
| Acceptance | **Pass (limited)** — 12/12 criteria met in the local scope; the live deployment has no offline OSV snapshot (X-02), so vulnerability matching reports `not_configured` and is not claimed |
| Blocking issues | None for the local scope. MinIO product image remains unavailable; the stack uses the documented RustFS S3 fallback. Remote CI is green through the last committed revision and is re-run after this change |
| Architectural change | **ADR-014** — certificate evidence through `apksigner`/`apksig` or pure-Python ZIP parsing; **ADR-015** — two-tier SCA with Tier A (metadata) and Tier B (DEX fingerprint); **ADR-016** — CycloneDX 1.4 SBOM from identified components; **ADR-017** — offline OSV vulnerability matching against versioned snapshots; **ADR-018** — library/tracker fingerprinting via structural DEX signatures only |
| Defect found and fixed | Supervised runners and normalizers added; SCA namespace matcher normalised `/` to `.` (previously identified nothing); unknown component versions no longer crash the matcher; Androguard AXML import path corrected; certificate report completeness now distinguishes "no signer" from "could not read"; CycloneDX helper rewritten from a non-conformant shape to deterministic 1.4-shaped output |

---

## 2. Acceptance Criteria

| # | Criterion | Status | Notes |
|---|---|---|---|
| 1 | Certificate adapter runs `apksigner verify --output json` when available | **Pass (limited)** | The runner prefers `apksigner` when present and uses the bounded pure-Python v1/signing-block parser otherwise. The worker image does not install build-tools, so the live run used the parser: one v1 signer was read, `signature_verified=false`. No cryptographic verification is claimed. |
| 2 | Certificate adapter trust-anchor findings from NSC XML | Pass | `certificates.network_security_config.*` findings cover cleartext, debug trust and custom anchors; unit-tested with a synthetic NSC report |
| 3 | Two-tier SCA Tier A (build-provenance) works | Pass | `test_sca_adapter.py` covers Gradle lockfile parsing, declared/resolved status and direct/transitive distinction |
| 4 | Two-tier SCA Tier B (APK-inferred) works | Pass | Live job identified `androidx-libraries` and `okhttp` across two DEX members; confidence is `identified_likely`, versions stay unknown |
| 5 | CycloneDX 1.4 SBOM generation from SCA tiers | **Pass (limited)** | `sca_runner` now embeds a deterministic, 1.4-shaped `sbom` object; unknown versions are omitted, never guessed, and are marked `version_unknown`. It is a component inventory, not a full build SBOM and not externally schema-validated. |
| 6 | Offline OSV vulnerability matcher works | **Pass (limited)** | Exact/range/candidate matching and digest recording are covered by tests; the live deployment has no snapshot, so the job reports `not_configured` and makes no vulnerability claim (X-02) |
| 7 | Library/tracker fingerprinting works | Pass | Structural DEX signatures only; confidence states documented; no runtime or maliciousness claim |
| 8 | Android network trust-anchor checks integrated | Pass | NSC findings are produced by the registered certificate normalizer; live APK had no NSC, the branch is unit-tested |
| 9 | Engine registrations include certificates and sca | Pass | Both are `integrated` in `worker/src/droidtrace/engines/registry.py`; the live session catalogue lists all 14 engines |
| 10 | Static rules catalogue validated and published | **Pass (corrected)** | The catalogue is published by `scripts/sync_static_rules.py` (the earlier report named a non-existent `generate_static_rules.py`); the 20-rule catalogue is unchanged |
| 11 | Certificate, SCA, SBOM, and vulnerability matcher integrated through supervisor | **Pass (limited)** | Live job `e3928bb1-…` ran both engines through the supervisor, preserved raw reports, and produced normalized findings; SCA carries the SBOM. Vulnerability matching is the X-02 limit. |
| 12 | Quality gates pass (ruff, mypy, pytest) | Pass | Focused Phase 06/SCA suites 19 passed; worker full suite 204 collected/203 passed/1 skipped; ruff and formatting clean; worker mypy 0 issues in 79 files |

### 2.1 Live verification (2026-10-26)

`scripts/live_phase06_07_check.py` builds a purpose-made APK (real v1 JAR
signature when `keytool`/`jarsigner` are available, two DEX members naming
`androidx` and `okhttp`, a nested archive, a high-entropy entry, a UPX marker,
a masquerading filename and a native library), uploads it, submits the seven
Phase 06/07 engines, waits for the worker, and records the job, task, raw
report and rule evidence.

| Item | Recorded value |
|---|---|
| Case | `41ecb35e-e479-40b7-ad8f-c8fd52f0c023` |
| Artifact | `81a83950-2c74-429c-9b04-e19b6c0654ed` |
| APK SHA-256 | `1fd3800f8a546668505ed297e829a39c9a7e6db96498930fdafeab5ceb43499b` |
| Job | `10ea860b-401c-41d6-94ee-28a3e782f6b2` |
| Job status | `partial` — **only** because SCA vulnerability matching has no snapshot |
| Certificates | `succeeded_with_findings`, 1 finding, rule `certificates.signer`, raw format `droidtrace.certificate.report/1.0` |
| SCA | `partial`, 2 findings, rule `sca.component.tier_b`, raw format `droidtrace.sca.report/1.0` |
| SCA raw report | SHA-256 `9359adcd37cb3694cbf1533872ace5cdca2ad37db7550233d7a1d6d6c1014ea7` (3,953 bytes) |
| SBOM in raw report | `bomFormat=CycloneDX`, `specVersion=1.4`, serial `urn:uuid:e18e685f-2ba1-5e7c-bcac-5b0dd855bdaa`, 2 components (`androidx-libraries`, `okhttp`), both version-absent with PURLs but no `@unknown` |
| SCA skipped reason | `vulnerability matching was not completed: No offline OSV snapshot is configured…` |
| Summary | `artifacts/phase06-07-live/summary.json` (outside Git; full job evidence is reproducible from the script) |

The certificate finding records a v1 signer with a DER SHA-256 fingerprint and
`signature_verified=false`. The SCA findings identify the `androidx-libraries`
and `okhttp` families; neither carries an artifact version because the APK
does not contain one. The SBOM rows above were read back from the immutable raw
report in the artifact store, not inferred from source. The script asserts that
the only `partial` state is the documented SCA data dependency; any other
failure makes it exit non-zero. This run is against the rebuilt worker image
that includes the Phase 06/07 runners, normalizers and SBOM change; the earlier
2026-10-26 run of job `e3928bb1-…` was superseded by this one.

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

- The catalogue is published by `scripts/sync_static_rules.py` (the earlier report named a non-existent `generate_static_rules.py`)
- Catalogue JSON at `shared/static-rules/droidtrace-static-rules.json` remains source of truth
- Package data updated in `pyproject.toml` across all modules

---

## 6. Known Limitations

- Certificate trust-anchor findings are best-effort — parsed from NSC XML but not independently verified.
- The worker image does not ship `apksigner`; the live run parsed a real v1 certificate but did **not** cryptographically verify the signature (`signature_verified=false`). That distinction is preserved in the finding.
- SCA Tier B confidence states reflect structural signature presence, not runtime usage or maliciousness.
- Tier B components carry no artifact version; the SBOM omits the version and marks `version_unknown`.
- Vulnerability matching is offline against a configured snapshot. This deployment has no snapshot, so the live SCA task is `partial` and reports `not_configured` (X-02). No "no known vulnerabilities" claim is possible.
- The SBOM is a bounded component inventory, not a full build/lockfile SBOM, and was not validated against an external CycloneDX schema in this freeze.
- MinIO product image pull is denied; the stack uses the documented RustFS S3 fallback.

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

### New — supervised runners, normalizers and live evidence (2026-10-26)

| File | Description |
|---|---|
| `worker/src/droidtrace/engines/programs/certificate_runner.py` | Bounded v1 PKCS#7 and v2/v3/v3.1 signing-block reader; optional `apksigner`; NSC parsing |
| `worker/src/droidtrace/engines/programs/sca_runner.py` | Multi-DEX Tier B scan, deterministic SBOM, offline OSV matching |
| `worker/src/droidtrace/engines/adapters/cyclonedx_generator.py` | Rewritten deterministic CycloneDX 1.4-shaped inventory |
| `shared/evidence-contracts/python/droidtrace_evidence/normalizers/{certificate,sca}.py` (+ generated copies) | Registered normalizers for both raw formats |
| `worker/tests/test_phase06_engines.py` | 15 focused tests, including a real `jarsigner` v1 signature and the SBOM |
| `worker/tests/test_vuln_matcher.py` | Added the unknown-version regression |
| `scripts/live_phase06_07_check.py` | Reproducible live job; writes `artifacts/phase06-07-live/summary.json` |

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