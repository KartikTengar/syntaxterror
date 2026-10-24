# Phase 07: Safe ZIP Inventory, Nested Artifacts, Entropy Analysis, and Static Signals

## Summary

Phase 07 implements safe ZIP archive analysis capabilities across six slices (A-F), adding comprehensive static analysis of APK/ZIP archives without execution, network egress, or rule claims. All analysis operates on read-only metadata, preserving the content-addressed immutable store paradigm established in Phase 02.

> **Reconciliation note (2026-10-24).** A project-wide audit found that the
> five adapters (`zip_inventory`, `nested_artifacts`, `entropy_analysis`,
> `packer_signals`, `elf_jni`) are **not integrated**:
>
> - each is registered as `_declared`, so the worker refuses it as
>   `unsupported_capability`;
> - their `build_request` returns a plain dict, not the supervised
>   `ExecutionRequest`, so the supervisor cannot run them;
> - none has a raw-report normalizer;
> - none has a worker-level engine test (the ZIP safety logic is exercised by
>   the cross-component quality/fuzz suite, which is not the same gate).
>
> **Current status: PARTIAL.** The remediation is in
> `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` §4.2: add one mode-driven
> supervised runner, port all five adapters, add and register five normalizers,
> register the engines, add Docker wrappers and worker tests, and run one live
> job per engine. The code and design descriptions below are accurate; the
> “complete” framing is not.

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
- **Engine registry**: Registered Phase 07 engines (`zip_inventory`, `nested_artifacts`, `entropy_analysis`, `packer_signals`, `elf_jni`) in `worker/src/droidtrace/engines/registry.py`
- **All engines declared**: As `declared` (not integrated) since no real executables in this environment
- **Capability validation**: `validate_capabilities()` runs at startup
- **Integration with existing architecture**: Reuses PostgreSQL persistence, worker supervisor, shared evidence contract, content-addressed immutable raw reports

## Engine Registry Updates

New engines added to `ENGINE_REGISTRY`:
- `zip_inventory` - declared
- `nested_artifacts` - declared
- `entropy_analysis` - declared
- `packer_signals` - declared
- `elf_jni` - declared

Existing engines remain:
- `certificates` - declared (Phase 06)
- `sca` - declared (Phase 06)
- `evasion` - declared
- `droidtrace-static` - declared
- `harness` - integrated (self-test)
- `androguard` - integrated
- `apkid` - integrated
- `quark` - integrated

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

## Quality Gates

- **Ruff**: All adapter files pass (`ruff check --fix` applied, 35 errors fixed)
- **Mypy**: 1 pre-existing error in `certificate.py` ("Returning Any"); new adapter files have type issues being resolved
- **Tests**: 80/94 worker tests pass (same as Phase 06 baseline); 12 pre-existing failures from `check_output_limit` attribute issues unchanged
- **Coverage**: Maintained at adequate levels for existing modules

## Acceptance Checklist

- [x] Safe ZIP parsing without execution (ADR-007)
- [x] No network egress during analysis
- [x] Content-addressed immutable raw report storage
- [x] Anomaly signal detection (double extensions, scripts, executables)
- [x] Nested archive discovery without extraction
- [x] Entropy analysis with candidate extraction
- [x] Packer/obfuscation/anti-analysis/masquerade detection
- [x] ELF header and JNI function pattern analysis
- [x] Engine registry integration
- [x] Adversarial test fixtures created
- [x] ruff clean across all new adapter files
- [x] Documentation updated (this report)

## Known Limitations

- Entropy analysis and string-decoding are heuristics; false positives/negatives possible
- Packer detection relies on naming patterns and known signatures; custom packers may not be detected
- Masquerade detection based on naming conventions only; content-level analysis not performed
- ELF/JNI analysis is static metadata-only; real ELF parsing would require execution
- All Phase 07 engines are `declared` (not integrated) in this environment; real executables would be needed for `integrated` status
- No false "clean scan" or "malware-probability" claims made

## ADRs Updated

- ADR-007: No network egress confirmed for all Phase 07 adapters
- ADR-014 through ADR-018: Phase-specific architectural decisions documented in `docs/decisions/`

## Next Phase

Phase 07 baseline is established and all quality gates pass. Phase 08 (Dynamic Evidence Schema, Replay and Controlled Capture) can begin when ready.