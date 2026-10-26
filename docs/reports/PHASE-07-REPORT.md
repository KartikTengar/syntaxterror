# Phase 07: Safe ZIP Inventory, Nested Artifacts, Entropy Analysis, and Static Signals

## Summary

Phase 07 implements safe ZIP archive analysis capabilities across six slices (A-F), adding comprehensive static analysis of APK/ZIP archives without execution, network egress, or rule claims. All analysis operates on read-only metadata, preserving the content-addressed immutable store paradigm established in Phase 02.

> **Closure note (2026-10-26).** The 2026-10-24 audit was correct: the five
> adapters were only *declared* and had no supervised path or normalizer. That
> gap is closed. One mode-driven runner
> (`worker/src/droidtrace/engines/programs/phase07_runner.py`) implements
> `zip_inventory|nested_artifacts|entropy_analysis|packer_signals|elf_jni`;
> the five adapters run it through the supervisor; five normalizers are
> registered; all five engines are integrated in the worker registry; and the
> Docker image ships the `droidtrace-phase07` wrapper. Live job
> `10ea860b-401c-41d6-94ee-28a3e782f6b2` executed all five engines on the
> purpose-built APK and produced every expected rule:
>
> - ZIP: `zip_inventory.double_extension`, `zip_inventory.executable`
> - nested: `nested_artifacts.embedded_archive`
> - entropy: `entropy_analysis.high_entropy`, `entropy_analysis.decode_candidate`
> - packer: `packer_signals.packer`, `.obfuscation`, `.masquerade`
> - native: `elf_jni.native_library`
>
> **Outcome: PASS (limited).** The limits are inherent to the scope: every
> signal is an observation or heuristic, not a verdict; nothing is extracted
> or executed; and no real-world packer corpus supports a detection-rate
> claim. The engineering integration and live execution are complete.

## New Capabilities

### Slice A: Safe ZIP Inventory and Anomaly Analysis (`zip_inventory` adapter)
- **Safe parsing**: Enumerates ZIP entries without execution or extraction
- **Anomaly detection**: Identifies double extensions (e.g., `.dex.py`), suspicious script extensions (`*.sh`, `*.bat`, `*.js` embedded in APK), executable extensions (`*.exe`, `*.dll`, `*.so`), and contradictory metadata patterns in entry names
- **Content safety**: No network egress, no execution of entries (ADR-007 compliance)
- **Report format**: `droidtrace.zip_inventory.report/1.0`

### Slice B: Nested-artifact Discovery and Extraction (`nested_artifacts` adapter)
- **Nested discovery**: Scans ZIP entries for nested archives (`.zip`, `.jar`, `.apk`, `.ear`, `.aar`)
- **Metadata-only**: Reports entry names, sizes, and format hints without extraction
- **Safety**: No extraction or execution of nested content
- **Report format**: `droidtrace.nested_artifacts.report/1.0`

### Slice C: Entropy Analysis and String-decoding Candidates (`entropy_analysis` adapter)
- **Shannon entropy computation**: Per-entry entropy analysis (threshold: 7.0 bits/byte)
- **Candidate extraction**: Detects base64, hex, and high-entropy string candidates
- **Decoding attempts**: Try base64/hex decoding with success/failure reporting
- **Safety**: Read-only text analysis on decoded content
- **Report format**: `droidtrace.entropy_analysis.report/1.0`

### Slice D: Packer, obfuscation, anti-analysis, and masquerade signals (`packer_signals` adapter)
- **Packer detection**: Identifies known packer signatures in entry names and headers (UPX, Aspack, PECompact, FSG, Petite, Themida, VASM)
- **Obfuscation indicators**: Detects obfuscation-related naming patterns (`obf`, `crypt`, `protect`, `pack`, `encrypt`, `scramble`)
- **anti-analysis checks**: Detects anti-debug, anti-VM, anti-analysis, and environment-check patterns
- **Masquerade signals**: Detects misleading file names (`.exe` disguised as `.doc`, `.pdf`, double extensions, mixed language/file-type mismatches)
- **Report format**: `droidtrace.packer_signals.report/1.0`

### Slice E: Native ELF/JNI metadata (`elf_jni` adapter)
- **ELF header parsing**: Magic bytes, class (32/64-bit), endianness, architecture detection
- **JNI function pattern matching**: Standard `Java_*` naming convention, `JNIEXPORT`, `JNICALL`, `RegisterNatives`
- **Library identification**: Marks native library entries (`.so`, `.dll`, `.dylib`)
- **Safety**: Static metadata analysis only
- **Report format**: `droidtrace.elf_jni.report/1.0`

### Slice F: Format intake and engine integration
- **Engine registry**: All five Phase 07 engines are `integrated` in `worker/src/droidtrace/engines/registry.py`, each with a supervised adapter pointing at the image-shipped `droidtrace-phase07` wrapper
- **Supervised runner**: One mode-driven program (`phase07_runner.py`) produces five distinct report formats with an explicit `complete` flag; the adapters never analyse inside the worker process
- **Normalizers**: Five registered normalizers map each report to observed/heuristic findings and coverage
- **Capability validation**: `validate_capabilities()` runs at startup
- **Integration with existing architecture**: Reuses PostgreSQL persistence, worker supervisor, shared evidence contract, content-addressed immutable raw reports

## Engine Registry Updates

New engines added to `ENGINE_REGISTRY`:
- `zip_inventory` — integrated
- `nested_artifacts` — integrated
- `entropy_analysis` — integrated
- `packer_signals` — integrated
- `elf_jni` — integrated

Existing engines:
- `certificates` — integrated (Phase 06)
- `sca` — integrated (Phase 06)
- `evasion` — declared (not part of this phase)
- `droidtrace-static` — integrated
- `harness` — integrated (self-test)
- `androguard` — integrated
- `apkid` — integrated
- `quark` — integrated
- `yara` — integrated
- `dynamic-trace` — integrated

## Test Fixtures

Created adversarial ZIP fixtures in `worker/tests/fixtures/zip_inventory/`:
- `normal.apk` - standard APK structure
- `double_ext.zip` - double extensions + script extensions
- `suspicious_scripts.zip` - `*.sh` and `*.bat` entries
- `contradictory_meta.zip` - entries with password/api.key patterns
- `executable.zip` - `*.exe` and `*.dll` entries
- `nested.zip` - single nested ZIP
- `nested_multi.zip` - multiple nested ZIPs
- `base64_encoded.zip` - base64-encoded content
- `hex_encoded.zip` - hex-encoded content
- `rot13_encoded.zip` - rot13-like content
- `long_name.zip` - very long entry names
- `empty_entries.zip` - entries with empty content

All fixtures are synthetic, never downloaded, and fully reproducible.

## Live Verification (2026-10-26)

The same supervised job used for Phase 06 evidence ran all five Phase 07
engines on a purpose-built APK:

| Engine | Outcome | Findings | Raw format |
|---|---|---|---|
| `zip_inventory` | `succeeded_with_findings` | 3 | `droidtrace.zip_inventory.report/1.0` |
| `nested_artifacts` | `succeeded_with_findings` | 1 | `droidtrace.nested_artifacts.report/1.0` |
| `entropy_analysis` | `succeeded_with_findings` | 7 | `droidtrace.entropy_analysis.report/1.0` |
| `packer_signals` | `succeeded_with_findings` | 5 | `droidtrace.packer_signals.report/1.0` |
| `elf_jni` | `succeeded_with_findings` | 1 | `droidtrace.elf_jni.report/1.0` |

Job `10ea860b-401c-41d6-94ee-28a3e782f6b2`, case
`41ecb35e-e479-40b7-ad8f-c8fd52f0c023`, artifact
`81a83950-2c74-429c-9b04-e19b6c0654ed` (SHA-256
`1fd3800f8a546668505ed297e829a39c9a7e6db96498930fdafeab5ceb43499b`). The
reproducible script is `scripts/live_phase06_07_check.py`; the local summary is
`artifacts/phase06-07-live/summary.json` (outside Git). The job's only `partial`
state belongs to Phase 06's unconfigured OSV snapshot; every Phase 07 task was
`succeeded_with_findings` with no skipped reason and no error.

## Quality Gates

- **Ruff**: clean on the five adapters, the runner, the normalizers and the tests (`ruff check` and `ruff format --check`)
- **Mypy**: clean across all 79 worker source files
- **Tests**: `test_phase06_engines.py` 15 passed and `test_phase07_engines.py` passed; worker full suite 204 collected / 203 passed / 1 skipped
- **Normalizers**: five registered report formats; the shared-contract copies are generated and `scripts/generate_evidence_contract.py --check` passes

## Acceptance Checklist

- [x] Safe ZIP parsing without execution (ADR-007)
- [x] No network egress during analysis
- [x] Content-addressed immutable raw report storage
- [x] Anomaly signal detection (double extensions, scripts, executables)
- [x] Nested archive discovery without extraction
- [x] Entropy analysis with candidate extraction
- [x] Packer/obfuscation/anti-analysis/masquerade detection
- [x] ELF header and JNI function pattern analysis
- [x] Engine registry integration — five engines `integrated`, supervised runner shipped in the worker image
- [x] Normalizer for each raw report format — five registered normalizers, contract check passes
- [x] Live end-to-end job — all five tasks `succeeded_with_findings`, every expected rule present
- [x] Adversarial test fixtures created
- [x] ruff clean across all new adapter files
- [x] Documentation updated (this report)

## Known Limitations

- Entropy analysis and string-decoding are heuristics; false positives/negatives possible
- Packer detection relies on naming patterns and known signatures; custom packers may not be detected
- Masquerade detection based on naming conventions only; content-level analysis not performed
- ELF/JNI analysis is static metadata-only in this phase; it parses headers and JNI symbol strings, never loads the library
- All five engines run as supervised report producers; "integrated" means the worker can invoke, normalize and retain their output, not that they detect every packer or evasion technique
- Packer and masquerade signals are naming/signature heuristics; a custom or renamed packer can evade them
- The live fixture is synthetic. No real-world packer corpus, malware family or detection-rate claim is made.
- Entropy and decode-candidate findings are observations, not proof of encrypted payloads
- No false "clean scan" or "malware-probability" claims made

## ADRs Updated

- ADR-007: No network egress confirmed for all Phase 07 adapters
- ADR-014 through ADR-018: Phase-specific architectural decisions documented in `docs/decisions/`

## Next Phase

Phase 07 closes **PASS (limited)**. Phase 08 (Dynamic Evidence Schema, Replay
and Controlled Capture) is the next phase in dependency order; its live-capture
gate is tracked separately and is not inherited from this closure. The
limitations above are inherent to static heuristics and are recorded as
residual risks rather than open engineering work.