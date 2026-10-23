# ADR-022: Deterministic, Bounded STIX 2.1 Subset Export

- **Status:** Accepted
- **Date:** 2026-10-23
- **Phase:** 17 research extension — YARA/STIX interoperability
- **Technical Story:** Phase 17 plan §2 item "YARA/STIX interoperability, only with accurate semantics and testable outputs" and §3.7; Phase 14 importer boundary
- **Related:** ADR-018 (offline-first threat intelligence), ADR-014 (authorization), ADR-017/ADR-021 (package signing), ADR-019 (YARA pack lifecycle)

## Context

ADR-018 made the STIX 2.1 **importer** a deliberately bounded subset: equality patterns for file hashes, URL, domain, IPv4, IPv6 and email; one active snapshot; skipped objects counted and warned, never approximated. OQ-007 (mandated feeds and STIX profile) is unresolved, so no general OASIS conformance has ever been claimed.

Phase 17 asks for interoperability "only with accurate semantics and testable outputs". For export, three facts constrain any design:

1. **The database does not retain source timestamps.** `IntelIndicator` keeps the source `stix_id`, pattern, labels, confidence, validity and external references, but not the source `created`/`modified`. Re-exporting "STIX 2.1" without saying where its timestamps came from would silently fabricate provenance.
2. **The importer normalized values.** Absent and explicit-empty label lists became the same empty value at import; names, descriptions and patterns may have been truncated. A byte-for-byte "faithful copy" claim is impossible.
3. **YARA matches and indicator matches are advisory context, not verdicts.** ADR-019 and the evidence contract require that a rule match never be presented as confirmed intelligence, and AGENTS.md forbids representing heuristic observations as detection results.

Separately, an export redistributes licensed feed content. A snapshot export hands out the complete active snapshot — a redistribution — so it cannot have the same authorization rule as a case-scoped advisory export, and licence/redistribution notes must travel with the bytes.

## Decision

**DroidTrace exports STIX 2.1 bundles under a named, bounded profile — `droidtrace-stix-2.1-subset/1.0` — that mirrors the importer subset, is deterministic and content-addressed, preserves absence instead of filling it, and represents matches as custom observation objects, never as indicators or verdicts.**

1. **Named profile, no conformance claim.** Every bundle carries `x_droidtrace_format` (`droidtrace-stix-export/1.0`), `x_droidtrace_profile` and `x_droidtrace_stix_spec`. The bundle is a profile of STIX 2.1, not a claim of general OASIS conformance. No TAXII transport exists or is implied.
2. **Deterministic and content-addressed.** Object and bundle ids are UUIDv5 over the exported content; the same rows and profile produce byte-identical output. The bundle has **no "now" timestamp**: when an export happened is an audit fact recorded by the API, not a property of the bundle. Indicators are sorted canonically (type, value, stix_id).
3. **Absence stays absent and is labelled.** A missing source confidence, label list, validity bound or external reference is not filled in. `x_droidtrace_confidence_state` and `x_droidtrace_labels_state` say `present` or `not_available` — and only that, because the importer cannot distinguish "source omitted" from "source sent empty".
4. **Timestamp and validity bases are explicit.** Because source `created`/`modified` were not retained, the snapshot import time is used and every indicator carries `x_droidtrace_timestamp_basis="snapshot_import_time_source_dates_not_retained"`. A missing `valid_from` falls back to the import time and is labelled `x_droidtrace_valid_from_basis="snapshot_import_time_source_valid_from_not_retained"`; a retained value is labelled `source_valid_from`.
5. **Importer-normalized values are labelled as such.** Name, description, pattern, labels and external references are the bounded-parser values, and the bundle's limitation list says they may have been truncated at import. Objects the importer skipped are counted in the snapshot warnings and are never reconstructed.
6. **Matches are custom objects with advisory semantics.** A YARA rule match is an `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true` and `x_droidtrace_rule_match_semantics="heuristic_rule_match_not_malware_verdict"`, carrying the pack provenance (rule/pack ids, versions, licence, rules SHA-256), severity, evidence classification and raw-output reference. An indicator match is an `x-droidtrace-indicator-match` annotating a finding, with its own advisory text and a flag that its confidence is the source indicator's confidence, not a DroidTrace score. Neither is ever emitted as an `indicator` object, and neither rewrites findings or scores.
7. **Non-canonical source ids are replaced deterministically and traced.** An indicator whose source id is not a canonical STIX 2.1 UUID gets a deterministic UUIDv5 replacement and retains the source id in `x_droidtrace_source_id`, with a warning.
8. **Duplicates refuse rather than merge.** Two indicators mapping to the same exported id, a matched indicator supplied twice, or two matches/YARA observations mapping to the same id raise an export error. Nothing is silently deduplicated.
9. **Authorization mirrors the redistribution.** Snapshot export is administrator-only because it redistributes the complete licensed snapshot; case export requires `Action.EXPORT` on that case, and an unauthorized case export returns 404, not 403, so case existence is not leaked. Both are audited.
10. **Bounds refuse, never truncate.** `INTEL_STIX_EXPORT_MAX_BYTES` and the indicator/YARA-observation count limits reject oversized exports with an error; a truncated bundle would misrepresent the snapshot. Responses carry the bundle digest as ETag and `Cache-Control: no-store`.
11. **Licence and authenticity claims travel as data.** The snapshot's source, version, licence, redistribution notes, schema version, bundle digest, signature status and import time ride in the export object and on every indicator. The export itself is **not signed** and asserts no source authenticity; the limitation list says so. Signed bundles would require the ADR-021 trust-anchor decisions plus a bundle-signature format, which do not exist.
12. **Published contract.** The bundle shape is pinned in `shared/evidence-contracts/stix-export-v1.schema.json` so consumers can validate what they receive.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| General STIX 2.1 writer | The stored data cannot support it (no source timestamps, normalized values, skipped objects). A general writer would either fabricate fields or claim conformance it cannot test; OQ-007 also remains unresolved. |
| Emit YARA matches as `indicator` objects | Misrepresents a heuristic rule observation as confirmed intelligence and violates the evidence contract's separation of observations from verdicts. |
| Fill missing confidence/labels with defaults (0 / empty list) | Converts "unknown" into a false statement about the source; AGENTS.md requires unknown to remain distinguishable. |
| Use wall-clock `created`/`modified` on export | Makes bundles non-deterministic and implies the source said something it did not; a re-export would produce different ids for the same data. |
| Truncate oversized exports with a partial marker | A consumer counting objects would silently misread coverage; refusing is honest and the operator can raise the bound. |
| Unauthenticated-but-authorized snapshot export | The snapshot is licensed feed content in full; only administrators may redistribute it (ADR-018 already made snapshot configuration admin-only). |
| Merge duplicate exported ids silently | Hides a data-integrity problem (two source indicators collapsing to one identity) instead of surfacing it. |
| TAXII server | Out of scope for Phase 17 interop and requires standing network services; file export under a published schema is testable offline. |

## Consequences

### Positive

- Round-trip semantics are testable: exported bundles validate against a published schema, and determinism gives byte-level regression tests over feed content.
- Consumers can distinguish present, absent and not-retained fields instead of guessing.
- YARA and indicator matches enter downstream tooling as clearly-labelled advisory observations, preserving the project's no-verdict invariant across the interop boundary.
- Licence and redistribution obligations travel with every object, reducing the chance of unlicensed redistribution downstream.
- Audit separation is clean: the bundle says what it contains; the audit log says who asked for it when.

### Negative

- Recipients wanting source timestamps or byte-faithful source objects cannot get them from this export; they must go to the original bundle (whose digest the export records).
- Non-canonical source ids mean downstream id-based joins must use `x_droidtrace_source_id`.
- Oversized exports fail rather than degrade; operators must size the limits to their feeds.
- The profile is DroidTrace-specific; a future mandated profile (OQ-007) may require a second exporter rather than extending this one.

### Risks

- A consumer may treat `x-droidtrace-indicator-match` objects as maliciousness evidence. Mitigation: each match object embeds advisory text saying it is not evidence that the artifact is malicious, and the export object repeats the advisory.
- The profile label could be read as OASIS conformance. Mitigation: the limitation list states the subset boundary explicitly in every bundle.
- Determinism depends on stable row content; if the importer's normalization changes, digests change. Mitigation: the export is versioned by profile and covered by regression fixtures.

## Validation

- `backend/tests/test_phase17_stix_export.py` — 7 tests: snapshot export determinism and digest stability; case export with matches and YARA observations; non-canonical id replacement and `x_droidtrace_source_id`; missing-confidence/labelling states; duplicate-id refusal; wrong-snapshot indicator refusal; schema conformance of emitted bundles.
- API route tests (authorization: admin-only snapshot, `Action.EXPORT` case, 404 for unauthorized case; refuse-not-truncate bounds; ETag and `no-store`).
- `shared/evidence-contracts/stix-export-v1.schema.json` validates exported bundles (enforced in tests).
- `scripts/phase17_research_eval.py` — 1,000-indicator snapshot bundle: 1,338,210 bytes, sha256 `298933df…`, median export 67.265 ms over repeated runs; identical bytes across runs (raw results: `/tmp/opencode/droidtrace-p17/phase17-research-eval.json`).
- Frontend snapshot/case STIX download controls hit the real routes; `tsc` clean; intelligence page tests pass.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md` §2, §3.7
- `docs/decisions/ADR-018-offline-first-threat-intelligence.md`
- `backend/src/droidtrace/services/intel_stix_export.py`, `backend/src/droidtrace/services/intel_service.py`
- `shared/evidence-contracts/stix-export-v1.schema.json`
- `docs/research/RESEARCH-CARD-001-stix-export.md`
