# RESEARCH-CARD-009 — Obfuscation-Resilient Third-Party Library Identification

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Obfuscation-resilient third-party-library identification
  using class-dependency-graph, per-class dependency or opcode/call-chain similarity;
  this requires its own library/version corpus and benchmark"; §3.3
- **Related:** Phase 4 SCA findings (package/manifest-level library
  detection — the current capability); ADR-009

## 1. Problem statement

Phase 4's SCA detects library names and versions from `AndroidManifest.xml`
and package names. Under obfuscation (R8/ProGuard class-name
renaming, string encryption, resource ID remapping), that signal
degrades to "unknown class with a suspicious string". The question:
can structural features — per-class dependency fingerprints, class-
dependency-graph shape, opcode/call-chain similarity — identify the
library and version *despite* obfuscation, and (equally important)
stay **unknown** when the confidence is insufficient rather than
guessing?

The plan is explicit on the second half: *"Keep unsupported library
versions unknown; report separate accuracy and coverage per
obfuscation family."*

## 2. User value

- Closes the SCA gap that obfuscation creates: "this app ships
  ReactNative 0.71 (unknown version under R8)" → "this app's class
  graph matches ReactNative 0.71.2 with 94% node overlap".
- Feeds card 003 (fuzzy similarity) as a feature: the library baseline
  is subtracted before the similarity score, which is what makes
  card 003's library-adjusted score meaningful.

## 3. Dependency graph

- **A labelled library/version corpus:** for each library × version in
  scope, a fingerprint (class dependency graph, per-class dependency
  sets, opcode/call-chain signatures) computed from a *known-clean*
  (unobfuscated) reference build. This corpus does not exist in the
  repository.
- Phase 4's existing SCA output (the "clean" detection path) remains
  in place; this card is the obfuscation-resilient *fallback*, not a
  replacement.
- Card 003 (fuzzy similarity) depends on this card's baseline
  subtraction; the reverse is also true: card 003's evaluation needs
  card 009's fingerprints.

## 4. Evidence to be produced (if built)

Per-APK SCA report with three states per library, never conflated:
- `confirmed` — the clean-detection path (Phase 4 SCA) found the
  library name/version directly from the manifest or unobfuscated
  class names; the fingerprint path is not involved.
- `fingerprint_inferred` — the clean-detection path failed or
  returned `unknown`, and the fingerprint path matched a reference
  build at or above the published threshold; the report names the
  matched library, version, threshold, and the matching feature
  (class-graph overlap / per-class dependency / opcode chain).
- `unknown` — both paths failed; the report says "library not
  identified" and does **not** show a guessed name. This is the
  state the plan requires and the most common honest outcome under
  heavy obfuscation.

## 5. False-positive modes

- **Obfuscator collision:** two different obfuscators applied to the
  same library can produce class-graph fingerprints that look similar
  to each other but not to the clean reference; the fingerprint
  matcher must compare against the *clean* reference, not against
  other obfuscated samples.
- **Version misidentification:** a fingerprint that matches 0.71.2
  at 94% overlap is not a claim that the app ships 0.71.2 exactly —
  the match is against the *reference build's* fingerprint; the app
  may have a patched or repackaged variant. The report says
  "matches ReactNative reference 0.71.2 fingerprint" — not
  "contains ReactNative 0.71.2".
- **Coverage gap:** a library not in the reference corpus must
  surface as `unknown`, not as a near-match to the closest library
  in the corpus. The matcher must have a hard floor: below the
  threshold, no match is reported; the `unknown` state is the
  correct answer, not an embarrassment.
- **Per-obfuscation-family coverage:** a matcher tuned on R8-obfuscated
  samples may have very different coverage under ProGuard or
  string-encryption-only obfuscation. The plan requires separate
  accuracy/coverage per family; a single "overall accuracy" number
  would hide this.

## 6. Resource budget

Fingerprint computation (per-APK, offline or on the worker path):
class-dependency-graph construction from androguard output is O(C²)
in class count; for a large APK with 200,000+ classes this exceeds
the worker budget. The card's budget target: **< 60 s per APK for
APKs up to 100,000 classes; APKs above that cap are `not_computed`**
— not truncated, not silently skipped. Reference corpus: computed
once per library × version, stored as a derived artifact with the
reference APK's digest.

## 7. Upstream / literature review (to complete when work starts)

Prior work on obfuscation-resilient SCA: class-graph fingerprinting
(literature on Android SCA resilience under R8), per-class dependency
hashes, and opcode/call-chain similarity (related to card 003's
opcode n-grams but scoped to library identification). No upstream
tool is assumed for the fingerprint engine; androguard (Apache-2.0,
already in `inventory.json`) provides the class graph.

## 8. Licences

Androguard (Apache-2.0) is already in scope. The reference-corpus
APKs used to build the fingerprints must be licence-compatible with
DroidTrace's own licence; the corpus manifest records each reference
APK's licence. No new third-party tool is anticipated.

## 9. Dataset requirements

- **Reference corpus:** for each in-scope library × version, a known-
  clean reference APK (or a stripped DEX) with the library compiled
  in, plus the library's version and release date. The corpus is a
  first-party artifact in the repository with per-reference digests.
- **Labelled obfuscated test set:** ≥ 500 APKs spanning ≥ 3
  obfuscation families, each with a known library × version ground
  truth. The ground truth is recorded at obfuscation time (the
  analyst labels "this R8 build of app X contains library Y version Z"),
  not inferred after obfuscation.
- **Coverage floor:** the corpus must cover the top-N libraries
  actually seen in the lab's intake queue; a corpus that covers
  libraries no analyst ever encounters is not representative.

## 10. Test plan

Fixtures: a clean (unobfuscated) APK with a known library (must be
`confirmed` via the Phase 4 path, not the fingerprint path); an
R8-obfuscated APK with the same library (must be `fingerprint_inferred`
or `unknown`); an APK with a library not in the reference corpus
(must be `unknown`, not a near-match); an APK above the class-count
cap (must be `not_computed` with the cap named).

## 11. Acceptance threshold

Ship only when: (a) the reference corpus and labelled obfuscated test
set exist in the repository with digests; (b) the matcher's
operating point (threshold, feature, library, version, obfuscation
family) is published per match; (c) `unknown` and `not_computed`
states are distinct and tested; (d) separate accuracy/coverage
numbers are reported per obfuscation family — no blended "overall"
accuracy. Until then, Phase 4's SCA remains the only library-
identification path and the gap is documented, not closed.
