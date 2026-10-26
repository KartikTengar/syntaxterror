# Phase 17 Decision Matrix

**Ranking:** by dependency readiness and evidentiary value (per Phase 17 plan §3.2),
**not** by novelty. Date: 2026-10-23.

## Purpose

This matrix records the cross-extension ranking that selected cards 001 and 002
for implementation in Phase 17, and that leaves every other stream deferred or
blocked. The ranking criterion — stated explicitly in the Phase 17 plan §3.2 — is
**dependency readiness and evidentiary value**, not the theoretical novelty or
market appeal of the idea.

A stream is "ready" when:

1. Its prerequisites are satisfied by the current repository state.
2. Its licensing upstream is compatible with the project (see
   `docs/third-party/inventory.json`).
3. Its evidence semantics can be stated precisely enough to refuse a false claim
   (no "same family", no "87% likely malicious", no "signature = authenticity").
4. No live execution, no third-party transfer, and no unreviewed isolation
   boundary are required to demonstrate the *narrow* claim.

A stream is "evidentially high-value" when the evidence it produces is
machine-verifiable, deterministic, and usable by downstream consumers without
introducing a new false-confidence surface.

---

## Ranking

| Rank | Card | Extension | Status | Readiness tier | Evidentiary value | Key gate |
|------|------|-----------|--------|----------------|-------------------|----------|
| 1 | [001](RESEARCH-CARD-001-stix-export.md) | STIX 2.1 subset export | implemented | in-repo contracts, no external corpus | ✅ Deterministic, schema-validated, byte-identical; downstream-adaptable (SIEM/TIP) | published `stix-export-v1.schema.json` + 7 tests |
| 2 | [002](RESEARCH-CARD-002-detached-package-signatures.md) | Detached evidence-package signatures | implemented (production blocked) | in-repo contracts, no external corpus | ✅ Deterministic, verifiable; proves key possession only | 17 tests + eval; production signing blocked |
| 3 | [012](RESEARCH-CARD-012-dag-caching-replay.md) | Workflow DAG caching/replay | deferred | in-repo contracts, no external corpus | ✅ Cache key is digest-over-digests; miss = fresh run; audit traceable | cache-key schema must include all 6 digest components |
| 4 | [007](RESEARCH-CARD-007-attack-mapping.md) | ATT&CK Mobile mapping | deferred | mapping table is first-party; no external corpus needed | ✅ Mapping table with rationale per row; inferred vs observed distinguished | ATT&CK version pinned; rationale rows written |
| 5 | [010](RESEARCH-CARD-010-ai-backward-slicing.md) | AI backward-slice + supported-claim metric | deferred (metric) / blocked (slice) | metric harness exists; slice tooling undecided | ⚠️ Human-reviewed metric only; slice requires method-level call graph | 8-record packet reviewed by one analyst (2026-10-26); second-reviewer programme and call-graph tool still required |
| 6 | [003](RESEARCH-CARD-003-fuzzy-dex-similarity.md) | Fuzzy DEX/opcode similarity | deferred | requires labelled similarity corpus | ⚠️ High false-confidence risk without corpus | ≥ 100 known-related + 300 known-unrelated pairs |
| 7 | [008](RESEARCH-CARD-008-ml-calibrated-scores.md) | Research-grade ML / calibrated scores | deferred | requires labelled corpus + calibration | ⚠️ Only if calibrated; never replaces deterministic scorer | ≥ 5,000 human labels across ≥ 100 apps |
| 8 | [009](RESEARCH-CARD-009-library-identification.md) | Obfuscation-resilient library identification | deferred | requires reference library/version corpus | ✅ Three-state (confirmed / inferred / unknown); library-adjusted score | ≥ 500 obfuscated APKs × 3 families; clean reference |
| 9 | [004](RESEARCH-CARD-004-native-arm64-analysis.md) | Deeper native-code/ARM64 analysis | deferred | tool undecided (GPL vs permissive) | ⚠️ Per-instruction findings; never "malicious" verdict | engine pinned in `inventory.json`; ELF corpus |
| 10 | [005](RESEARCH-CARD-005-payload-carving-deobfuscation.md) | Payload carving / recursive deobfuscation | deferred | no external corpus needed | ⚠️ Per-layer report; never semantic claim | ≥ 50 artifacts with ground truth; depth/size caps tested |
| 11 | [011](RESEARCH-CARD-011-plugin-cli.md) | Plugin / CLI integration | deferred | authorization boundary undecided | ✅ CLI authenticates; plugin runs in worker isolation | contract versioned+published; plugin refused on violation |
| 12 | [013](RESEARCH-CARD-013-analyst-feedback.md) | Collaborative analyst feedback | deferred | tenant dimension absent from schema | ⚠️ Annotations beside findings; never source evidence | cross-tenant read = 404; disposition append-only |
| 13 | [006](RESEARCH-CARD-006-sandbox-orchestration.md) | Live sandbox orchestration | blocked | requires approved isolation boundary | ✗ No evidence without escape-tested lab boundary | trust boundary doc + reset/rollback + escape test |

---

## Tier detail

### Implemented (rank 1–2)

Cards 001 and 002 were implemented because they are the only streams that satisfy
all four readiness criteria today: they consume only in-repo contracts, introduce
no new third-party dependency, produce machine-verifiable evidence, and require no
live execution or network egress. The STIX export (001) needed no external corpus
because it transforms *already-imported* rows. The signature sidecar (002) is a
pure function of bytes and keys, testable with disposable in-memory keys.

### Next-ready (rank 3–5)

These streams' hard prerequisites are *internal*: schema design, mapping tables,
or tooling already on the project's license-compatible path.

- **012 (DAG caching):** the cache key is a digest over digests — input, engine,
  ruleset, environment, dataset snapshot — all of which already exist in the
  repository, except the *dataset snapshot* component, which is a design
  requirement (named, not a blocker). 012 ranks above 007/010 because it is purely
  internal (no external framework license, no human-review panel).
- **007 (ATT&CK):** a mapping table is a first-party artifact; the ATT&CK licence
  is freelly citable with the version pinned. The "observed vs inferred"
  distinction needs card 006's traces for full value, but the inferred-only
  subset is shipable independently.
- **010 (AI backward-slicing + metric):** the metric harness exists and the
  8-record packet was reviewed by one analyst on 2026-10-26
  (`docs/ai/brief-claim-reviewed-2026-10-22.jsonl`). The card's
  two-reviewer metric programme has not convened. The backward-slice engine
  depends on card 004's tooling choice (GPL or permissive) and a method-level
  call graph that does not exist yet, so its slice path is **blocked** while
  the metric path is **deferred** on the second-reviewer programme.

### Data/corpus-gated (rank 6–12)

Every one of these streams fails criterion 1 (its key prerequisite — a labelled
corpus, a reference dataset, or an approved isolation boundary — does not exist in
the repository). None makes a partial claim: a similarity score without a corpus,
a library version without a reference, or a carving result without ground truth is
a false-confidence machine, and the plan explicitly forbids shipping it.

- **003, 008:** no labelled similarity or classification corpus exists.
- **009:** no reference library/version fingerprint corpus exists.
- **004:** no labelled ELF corpus; the engine choice (GPL vs permissive) is
  unresolved.
- **005:** no labelled carving ground-truth corpus.
- **011:** the authorization boundary between a plugin and the case store is an
  open design question (ADR-014 does not currently cover third-party
  code-in-process).
- **013:** the tenant dimension does not exist in the schema; building a
  collaboration UI on top of a single-tenant model would be a guaranteed
  cross-tenant leak by design.

### Blocked (rank 13)

**006 (live sandbox)** is not data-gated, it is **blocked**: the plan §3.5
requires a documented trust boundary, reset/rollback, egress-control
verification, and an escape-response procedure, none of which exists in this
workspace. The first step is writing the trust-boundary document, not building the
orchestrator.

---

## Selection rationale for Phase 17

The two implemented streams were selected because they are the only two whose
readiness tier is "in-repo" and whose evidence is deterministic and adversarial
(fail-closed tests for tampering, revoked keys, expired keys, malformed
sidecars/stores, schema validation, byte-determinism). Every other stream either
requires an external corpus that does not exist (003/004/005/008/009), an
organizational boundary that does not exist (006/011/013), or a human-review
panel that has not convened (010). Deferring them — and recording precisely
*why* in each card — is the safer choice than building a partial, uncalibrated,
or untenantable claim.

**No stream is deferred because of effort or novelty.** Each card names the
specific missing prerequisite. Re-ranking after a corpus is acquired, a tooling
license is resolved, or a trust boundary is documented is the expected update path.
