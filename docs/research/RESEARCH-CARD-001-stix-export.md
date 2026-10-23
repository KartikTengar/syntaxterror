# RESEARCH-CARD-001: STIX 2.1 Subset Export (YARA/STIX Interoperability)

- **Status:** implemented (Phase 17)
- **Date:** 2026-10-23
- **Decision record:** [ADR-022](../decisions/ADR-022-stix-export-profile.md)
- **Rank in decision matrix:** 1

## Problem statement

Phase 14 (ADR-018) imports a bounded STIX 2.1 equality-pattern subset and
matches case graph indicators against it, but the only machine-readable export
was a DroidTrace-specific intelligence JSON. Downstream tooling (SIEM, TIP)
expects STIX. Exporting STIX naively fabricates provenance: the database does
not retain source `created`/`modified`, the importer normalized or truncated
values, and YARA/indicator matches are advisory observations that standard
`indicator` objects would misrepresent as confirmed intelligence.

## User value

An analyst can hand a snapshot's indicators, or a case's advisory matches and
YARA observations, to STIX-consuming tooling under a documented, published
schema, with every approximation labelled and no verdict implied.

## Dependency graph (all satisfied)

- Phase 14 importer (`IntelSnapshot`, `IntelIndicator`, bounded parser) — source rows.
- Phase 9 indicator normalizer digests — join identity between graph and snapshot.
- Phase 11 authorization service — `Action.EXPORT`, admin role, 404-on-unauthorized-case.
- ADR-019 YARA pack lifecycle — rule/pack provenance, rules SHA-256.
- Phase 13 report/export UI conventions — download controls, ETag/no-store.
- `shared/evidence-contracts` publication pipeline — `stix-export-v1.schema.json`.

## Evidence produced

- Deterministic STIX 2.1 bundles: `droidtrace-stix-export/1.0`, profile
  `droidtrace-stix-2.1-subset/1.0`, content-addressed UUIDv5 object and bundle
  ids, no wall-clock timestamp inside the bundle.
- Per-export audit records (who/when) in the API audit trail — the bundle
  records *what*, the audit records *when*.
- The export is **advisory context**; it is not part of the evidence contract
  and never modifies findings or scores.

## False-positive / misinterpretation modes

| Mode | Mitigation |
|---|---|
| A match read as "artifact is malicious" | `x-droidtrace-indicator-match` carries embedded advisory text; confidence is labelled as the source indicator's, not a DroidTrace score. |
| A YARA rule match read as a verdict | `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true` and `heuristic_rule_match_not_malware_verdict`; never an `indicator` object. |
| Absent confidence/labels read as "source said 0/empty" | `x_droidtrace_*_state` ∈ {`present`, `not_available`}; the importer cannot distinguish omitted from explicit-empty, and the label says exactly that. |
| Import-time timestamps read as source timestamps | `x_droidtrace_timestamp_basis` / `x_droidtrace_valid_from_basis` on every indicator. |
| Truncated patterns read as source-faithful | Limitation list in the export object states importer normalization and possible truncation. |
| Id-join breakage for non-canonical source ids | Deterministic replacement id + `x_droidtrace_source_id` retention + warning. |
| Oversized export silently truncated | Refused, never truncated; limits are configuration. |
| Unlicensed snapshot redistribution | Snapshot export is administrator-only; licence/redistribution notes ride on the export object and every indicator. |

## Resource budget

- `INTEL_STIX_EXPORT_MAX_BYTES` response bound and indicator/YARA-observation
  count limits — refuse, not truncate.
- Measured (Phase 17 eval, `/tmp/opencode/droidtrace-p17/phase17-research-eval.json`):
  1,000-indicator snapshot bundle = 1,338,210 bytes, sha256
  `298933df…`, median export time 67.265 ms across repeated runs, byte-identical
  output.

## Upstream / literature review

- OASIS STIX 2.1: the export is a *named bounded profile*, not a conformance
  claim; TAXII transport is explicitly out of scope (offline-first, ADR-007/018).
- Deterministic UUIDv5 identifiers are used instead of random UUIDv4 so that
  re-exports are byte-stable and regression-testable.
- Considered the `stix2` python library for serialization; rejected because the
  profile's custom objects and labelled-absence semantics are simpler to pin
  with our own canonical serializer plus a published JSON Schema, and because
  library defaults (e.g. timestamps) encourage exactly the fabrication this
  design forbids.
- Considered signing the bundle (STIX does not define one); rejected for now —
  bundle signing would need the ADR-021 trust-anchor decisions plus a
  bundle-signature format; the limitation list says the export is unsigned.

## Licences

- First-party implementation; no upstream code consumed.
- Exported *data* carries the snapshot's licence and redistribution notes as
  data; the product asserts no redistribution rights on the operator's behalf.

## Dataset requirements

None beyond existing synthetic snapshot fixtures; the export is a
transformation of already-imported rows, and all semantics are testable with
constructed inputs (missing fields, non-canonical ids, duplicates, bounds).

## Test plan and acceptance threshold

**Threshold:** every emitted bundle validates against
`shared/evidence-contracts/stix-export-v1.schema.json`; exports are
byte-deterministic; absence stays absent with state labels; matches are custom
objects with advisory semantics; bounds refuse; snapshot export is admin-only
and case export requires `Action.EXPORT` (404 otherwise); the limitation list
appears in every bundle.

**Status: MET.**
`backend/tests/test_phase17_stix_export.py` (7 tests) + API route tests
(authorization, bounds, ETag/no-store, audit) pass; determinism and size
verified by `scripts/phase17_research_eval.py` (20/20 checks); frontend
download controls wired to the real routes (`tsc` clean, page tests pass).

**Known limits that remain:** no source timestamps (not retained by the
importer); importer-normalized field values; no TAXII; unsigned bundles;
single-snapshot (the active one) scope for case export.
