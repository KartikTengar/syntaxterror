# RESEARCH-CARD-003 — Fuzzy DEX/Opcode Similarity

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Fuzzy DEX/opcode similarity with known benign and related-app corpora"; §3.2, §3.3
- **Related:** ADR-009 (no accuracy claims), Phase 4 engine corpus; complements card 009 (library identification)

## 1. Problem statement

Can two DEX/ELF binaries that share structure (opcodes, call chains, class
graphs) be judged "related" with a calibrated threshold, so that an analyst
gets a *bounded* similarity signal ("this APK shares a large block of
bytecode with sample X") without the system claiming family membership?
Similarity scoring without a labelled corpus produces false confidence:
high score ≠ same author, ≠ same campaign, ≠ malicious.

## 2. User value

- Analyst triage: quickly see which prior samples a new APK resembles,
  and with which parts of the binary (per-method block matching, not
  whole-file hash comparison).
- Evidence: a similarity report that names the matched blocks, the
  tool version and the threshold used — reproducible on re-run.

## 3. Dependency graph

- Phase 2 (immutable raw store) for binary access; Phase 4 engine
  fixtures for the benign baseline.
- Requires a **labelled similarity corpus**: known-related pairs
  (obfuscated vs. unobfuscated variants, repackaged builds) and known-unrelated
  pairs. This corpus does not exist in the repository today.
- Optional: card 009 (class-dependency fingerprints) as an input feature.

## 4. Evidence to be produced (if built)

Per-pair: block-match table (method ids, opcode n-gram overlap,
class-graph distance), a versioned scorer, and a confusion-matrix-style
evaluation against the labelled corpus with the threshold disclosed.
The shipped claim must stay "N blocks match; scored X under scorer Y" —
never "same family".

## 5. False-positive modes

- **Coarse shared libraries inflate scores.** Common third-party code
  (a bundled SDK present in many unrelated apps) makes unrelated apps
  "similar". Mitigation: subtract the shared-library baseline (card 009)
  and report both raw and library-adjusted scores.
- **Obfuscation breaks opcode-level similarity** while class names survive;
  a threshold tuned on unobfuscated pairs misfires on obfuscated ones.
  Report accuracy per obfuscation family separately (plan §3.3).
- **Small shared blocks:** a few matched lines can exceed a naive
  threshold; use block-length weighting, not raw counts.

## 6. Resource budget

Whole-APK opcode n-grams at n=3–5: 10⁷–10⁸ tokens per medium APK;
in-memory hashing in Python is too slow — a dedicated C/Go or
pre-digested feature store is implied. The card's budget target is
**< 30 s per pair on the reference worker, < 2 GB RAM** for
representative corpora; exceeding it means the feature must be
precomputed and stored, not computed on the API path.

## 7. Upstream / literature review (to complete when work starts)

Diffbind, BinDiff-style whole-program analysis, dex2jar + structural
hashing, and prior Android-similarity work (e.g. AppMap, D-Rep) are the
baseline to compare against. This card records the *requirement* to do
this review before implementation; no conclusions are stated here.

## 8. Licences

Implementation language/tools not yet chosen. If a GPL upstream
(Diffbind, D-Rep) is reused, the copyleft decision recorded in
`docs/third-party/inventory.json` (apkid `GPL-3.0-or-commercial`,
quark `GPL-3.0` already in scope) governs.

## 9. Dataset requirements

- ≥ 100 known-related pairs spanning 3 obfuscation families.
- ≥ 300 known-unrelated pairs (different vendors, same platform).
- All labels human-verified; no label from a detector.
- No live samples; corpus must be reproducible by digest.

## 10. Test plan

Positive/negative/edge fixtures for the scorer itself (empty binary,
single-method binary, identical binary, library-only delta). The
calibration study uses the labelled corpus above; a demo without it
is explicitly not an accuracy benchmark (plan §6).

## 11. Acceptance threshold

Ship only when: (a) a labelled corpus exists with the counts in §9;
(b) the scorer's decision at the published threshold is reported with
both accuracy and the library-adjusted variant; (c) per-obfuscation-family
results are separate; (d) the report names matched blocks, not verdicts.
Until then this stream stays `deferred` and nothing in the product
claims similarity.
