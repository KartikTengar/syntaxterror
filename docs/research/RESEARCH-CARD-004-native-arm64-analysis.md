# RESEARCH-CARD-004 — Deeper Native-Code / ARM64 Analysis

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Deeper native-code/ARM64 analysis"
- **Related:** Phase 4 engines (apkid already reports the native-ELF inventory
  via `apkid.json/1.0`); ADR-009

## 1. Problem statement

The current pipeline records *which* native libraries ship with an APK and
their signing/provenance (via apkid), but does not analyze the ARM64 code
itself: which functions export what, which system calls are reached from
user code, and whether suspicious instructions (self-modifying code,
`mmap` with `PROT_EXEC`, anti-emulation probes) are present. The question:
can a bounded static ARM64 pass produce *evidence* (instruction
observations, syscall reachability) that maps onto existing finding
types without executing anything?

## 2. User value

- Closes the gap between "native library present" (Phase 4) and "what the
  native code does" — the most common analyst question about
  unpacked/hidden functionality.
- Feeds card 007 (ATT&CK mapping): syscall sequences are the strongest
  behavioral signal available without detonation.

## 3. Dependency graph

- Phase 4 apkid inventory (which ELF files, what arch, what compiler
  family) — already available.
- A disassembler/analysis engine must be chosen: `angr` (permissive,
  heavy), `Capstone`-based hand-rolled pass (lightweight, bounded), or
  a commercial tool (licensing problem). Not chosen in this phase.
- No execution of the native code — the guardrail in §6.

## 4. Evidence to be produced (if built)

Per-ELF report: exported function list, syscall table (with call sites),
instruction-family observations (self-modifying code, `mmap`/`mprotect`
with `PROT_EXEC`), and a set of *named* findings each tied to the
specific instruction offset — no score, no "malicious" verdict.
Every finding carries the tool version and the ELF digest it came from.

## 5. False-positive modes

- **Legitimate JIT and game engines use `mmap`+`PROT_EXEC`;** a finding
  on `PROT_EXEC` without context is not an indicator.
- **Anti-debug probes in many commercial apps:** the finding must name the
  probe pattern, not "anti-debug behavior".
- **Stripped vs. unstripped binaries:** symbol-based claims fail on
  stripped ELFs; the report must say what is and isn't known.
- The biggest FP risk: treating instruction presence as behavior. A
  `sys_open` in a `.so` is not "reads a file" without a reachable call
  path; without data-flow, only *reachability* claims are made.

## 6. Resource budget

Bounded pass: ≤ 500 instructions disassembled per function for
instruction-family findings (to keep it O(small)); full-reachability
analysis has no fixed budget and is a separate, later card.
Target: < 10 s per ELF under 10 MB on the reference worker.

## 7. Upstream / literature review (to complete when work starts)

angr/angr-management (GPL, heavy), Capstone (BSD), LLVM binary analysis
(passes and licensing differ from the API's stack), and prior Android
native-analysis literature. The copyleft question (angr is GPL-3.0)
must be resolved before any integration decision; it is recorded, not
decided, here.

## 8. Licences

| Candidate | Licence | Integration constraint |
|---|---|---|
| angr | GPL-3.0 | Separate subprocess; same pattern as quark-engine in `inventory.json` |
| Capstone | BSD-3 | In-process; permissive |
| LLVM | Apache-2.0 w/ LLVM exception | Heavier; needs a toolchain pin |

Whatever is chosen must be added to `docs/third-party/inventory.json`
with version, pin, licence evidence and `network_at_runtime: false`.

## 9. Dataset requirements

A corpus of ELFs with known ground truth (which syscalls are reachable,
whether a given pattern is present) is required before any accuracy
claim. This corpus does not exist; the card names the requirement, not
the data.

## 10. Test plan

Fixtures: a trivial ELF (one `write` syscall), a stripped vs. unstripped
pair, an ELF with a `mmap`+`PROT_EXEC` sequence in a legitimate context,
and an empty/invalid ELF. Edge cases: 32-bit ELF in an APK that claims
64-bit, a large `.so` that exceeds the resource budget.

## 11. Acceptance threshold

Ship only when: (a) the engine is pinned in `inventory.json` with
licensing resolved; (b) a small ELF corpus with ground-truth labels
exists; (c) every finding carries instruction offset and tool version;
(d) the report explicitly does *not* claim "malicious" — only
instruction observations and syscall reachability.
