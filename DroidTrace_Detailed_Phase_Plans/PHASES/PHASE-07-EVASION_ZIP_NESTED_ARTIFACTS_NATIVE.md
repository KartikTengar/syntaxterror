# Phase 7: Evasion, Concealment, ZIP Anomalies and Nested Artifacts

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P07`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 17–20, 22, 31–35; Sections 10, 14–16, 22–25.
- **Prerequisites:** Phases 2–5 accepted; add SCA/signature information only when Phase 6 is already stable.

## 1. Target outcome

Bounded, read-only analysis for archive anomalies, packed/obfuscated content, nested APK/DEX/ELF payloads, string decoding and basic native metadata.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 7 — Evasion, concealment, ZIP anomaly and nested-artifact analysis

**Goals**
- Identify packer/obfuscation signals; calculate bounded entropy over selected files/regions; inspect magic bytes and possible nested DEX/ELF/APK payloads.
- Detect archive structural anomalies and parser discrepancies without modifying original bytes.
- Add bounded, depth-limited child-artifact extraction with parent-child provenance, byte ranges and independent child hashes.
- Add package-masquerade and signer-lineage-drift clues without making package-string similarity a verdict.
- Add native ELF/JNI metadata inspection using a suitable parser such as LIEF, with deeper native analysis separated into a future stage.
- Keep all heuristic thresholds configurable, versioned and benchmarked against benign compressed/encrypted resources.

**Deliverables**
- `evasion_payload_adapter.py`, `zip_anomaly_analyzer.py`, `nested_artifact_service.py`, `native_elf_adapter.py` and fixtures.

**Exit gate**: Analysis is bounded in size/depth/time; originals remain byte-identical; every derived artifact records parent and transformation metadata; entropy/obfuscation alone cannot assert malware.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Implement a safe archive inventory that records entry names, sizes, compressed/uncompressed ratios, duplicate paths, path traversal attempts, suspicious headers, inconsistent parser interpretation, and unsupported compression methods.
2. Inspect ZIP/APK header anomalies without modifying the original. Treat any repair experiment as a separate opt-in transformation on a derived copy, with original and output digests and explicit tool/version/config provenance.
3. Create depth- and byte-limited nested-artifact discovery for embedded APK/DEX/ELF/JAR data. Record parent artifact, offset/size if supportable, child digest, extraction rule and skipped reasons. Never allow unbounded recursion.
4. Compute entropy only over bounded selected regions; track region offsets, algorithm/window, and thresholds. Calibrate against benign compressed assets and encrypted application data; entropy is not malware proof.
5. Add bounded string decoding/deobfuscation candidates for common encodings; preserve original bytes/strings and transformation metadata. Never execute decoded commands or scripts.
6. Identify packer/obfuscation indicators and package masquerade/signer drift as observations with supporting evidence. Do not use a common name, package-string similarity, entropy, or signer mismatch alone as a verdict.
7. Parse `.so`/ELF metadata using a verified parser such as LIEF only after compatibility/licence review. Record architecture, sections, imports/exports, symbols where available, and parser errors; defer deep disassembly/call-graph work to Phase 17.
8. Add standalone `.so`, `.aar`, `.jar`, and DEX intake where consistent with product scope and upload validation. Make unsupported formats explicit rather than interpreting everything as APK.
9. Enforce time, memory, depth, count, total expanded bytes, per-entry bytes, and output-size limits; include a resource-budget outcome in provenance.
10. Build malformed ZIP, oversized metadata, compression-bomb-like synthetic inputs, nested depth, traversal, benign high-entropy asset, packed/obfuscated, and native-format fixtures.

## 4. Expected deliverables

- [ ] ZIP structure/anomaly analyzer
- [ ] Nested-artifact extraction service and parent/child graph
- [ ] Bounded entropy/string decoding modules
- [ ] Packer/obfuscation and masquerade detector rules
- [ ] Native ELF metadata adapter
- [ ] Limits configuration and adversarial fixtures

## 5. Verification and acceptance checklist

- [ ] Original digest remains unchanged after every analysis path.
- [ ] Every child object has parent, transform, digest, depth and size provenance.
- [ ] Archive bombs and recursion are stopped within configured budgets.
- [ ] No entropy/obfuscation signal alone produces a malware verdict.
- [ ] Repair, if implemented, acts only on a derived copy and never replaces the original.
- [ ] Native parser errors are partial/failure evidence, not a clean result.

## 6. Risks and non-negotiable guardrails

- Compressed assets often have high entropy; benchmarks must include benign controls.
- Parser disagreement indicates ambiguity and must not be over-interpreted.
- Avoid automatic recursive execution, installation, or decryption of extracted payloads.

Common project-wide invariants also apply:

- Preserve raw evidence; normalization, display, AI narrative and scores never overwrite source data.
- Unknown, partial, skipped, failed and not-applicable states remain distinguishable.
- No uploaded APK is executed in the API process.
- No shell command uses user-derived interpolation; no automatic full-binary transfer to a third party.
- No detector is complete without positive, negative and edge-case tests and documented limitations.
- No UI control is treated as complete unless it performs a real action or is explicitly disabled with a reason.
- Do not claim tests passed unless the command actually ran successfully. Do not claim detection rates without a fit-for-purpose labelled corpus.

## 7. OpenCode prompt for this phase

Copy the prompt below into OpenCode. Keep the master dossier and project-root `AGENTS.md` available in the repository. The prompt instructs OpenCode to stop at this phase’s gate rather than generate all future phases at once.

> {p['prompt']}

## 8. Phase completion report template

When the work is finished, require OpenCode to report:

1. **Outcome:** pass, partial, blocked, or fail—with a brief evidence-based reason.
2. **Files changed:** source, tests, migrations, config and docs.
3. **Contracts changed:** schema/API/data model and backward-compatibility impact.
4. **Verification run:** exact commands and actual result; clearly label not-run tests.
5. **Security/forensics:** integrity, privacy, provenance, authorization and error-state implications.
6. **Known limitations:** unsupported inputs, remaining false-positive risks, unverified assumptions and operational constraints.
7. **Exit-gate table:** each checklist item marked pass/fail/blocked with evidence.
8. **Handoff:** next dependency and any follow-up work required before the next phase.

## 9. Decision rule

Do not mark this phase complete because code was generated or the UI looks finished. Mark it complete only when every required exit criterion has evidence. If a blocker depends on a real product decision, document it and ask one concise question; otherwise choose the safest reversible approach and record the ADR.
