# Phase 09 — The Evidence Graph, the Indicator Normalizer and the APK Comparison

This document describes the data model, the API and the states that Phase 09
introduced. It is the reference an analyst or a later phase reads when it needs
to know what the graph says, what a comparison means, and which states are
distinct from one another.

The implementation lives in:

- `shared/evidence-contracts/python/droidtrace_evidence/indicators.py`
- `shared/evidence-contracts/python/droidtrace_evidence/graph.py`
- `shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py`
- `backend/src/droidtrace/services/graph_service.py`
- `backend/src/droidtrace/services/comparison_service.py`
- `backend/src/droidtrace/services/timeline_service.py`
- `backend/src/droidtrace/api/v1/graph.py`
- `backend/src/droidtrace/api/v1/comparison.py`

---

## 1. The indicator normalizer

### 1.1 What an indicator is

An indicator is one observed value, normalized conservatively so that two
observations of the same thing can be compared and two observations of
different things cannot be confused.

| Field | Meaning |
|---|---|
| `indicator_type` | The family. One of `domain`, `subdomain`, `url`, `ipv4`, `ipv6`, `artifact_hash`, `package_id`, `certificate_fingerprint`, `public_key_fingerprint`, `library_coordinate`, `vulnerability_reference`, `rule_identity`, `file_path`. |
| `original` | The value exactly as the source recorded it. Never rewritten. |
| `canonical` | The normalized value, compared against. Empty when the value could not be normalized. |
| `normalization_method` | How the canonical form was produced. |
| `normalizer_version` | The version of the normalizer that produced it (`1.0.0`). |
| `valid` | Whether the value could be normalized. `False` always carries a reason. |
| `validation_errors` | Why it could not be. Never a guess. |
| `attributes` | The per-type identity: the hash algorithm, the registrable domain, the library's version state, and so on. |
| `digest` | `sha256("droidtrace-indicator-v1" | type | canonical)`. The comparison key. |

### 1.2 The rules that matter

- **The original value is always kept.** The canonical form is a comparison
  key, not a replacement.
- **A value that cannot be normalized is refused**, with a reason. It never
  receives a canonical form, so it can never be compared as if it had one.
- **Different families never collide.** A certificate's fingerprint and an
  APK's content hash are different types, and a hash's *subject* is part of
  its canonical form, so the same hex string is two indicators.
- **A URL is not a host.** `https://example.com/x` and `example.com` are two
  indicators of two types. The URL's host is kept in its attributes.
- **A non-numeric port is an error**, not a missing port. Dropping it would
  produce a canonical URL the source never had.
- **A textual certificate subject is not a fingerprint.** The subject kind is
  part of the identity.
- **An absolute path is refused.** A path that says where a file is on one
  machine says nothing about a file in an archive.
- **A placeholder library version is refused**, not substituted.

### 1.3 The normalizers

| Function | Normalizes | Method |
|---|---|---|
| `normalize_host` | A hostname | IDNA-aware, lowercased, one trailing dot removed |
| `normalize_url` | A URL | Scheme and host lowercased, default port removed, fragment dropped |
| `normalize_ip` | An IPv4 or IPv6 literal | Compressed IPv6, lowercased |
| `normalize_hash` | A hex digest | Lowercased, with the algorithm and the subject in the identity |
| `normalize_package_id` | A package identifier | Trimmed, validated |
| `normalize_certificate_fingerprint` | A fingerprint | Lowercased hex, with the subject kind in the identity |
| `normalize_library_coordinate` | `group:name:version` | Trimmed, with the version's state recorded |
| `normalize_vulnerability_reference` | An advisory id | Uppercased for the known families, with the snapshot recorded |
| `normalize_rule_identity` | A rule | `engine/rule@ruleset`, with the namespace lowercased |
| `normalize_file_path` | A path in an archive | Relative, normalized separators |

---

## 2. The graph

### 2.1 The nodes

| Node type | What it names |
|---|---|
| `artifact` | One artifact *record*. Two records with the same bytes stay two nodes. |
| `analysis_run` | One analysis run. |
| `finding` | One finding of the evidence contract. |
| `indicator` | One normalized value. Its `attributes` keep the original value, the canonical value, the normalization method and the normalizer's version. |

A node's `node_key` is its deterministic identity inside a snapshot: the same
records always produce the same key, so two builds of the same inputs agree.

### 2.2 The edges

Every edge carries:

| Field | Meaning |
|---|---|
| `edge_type` | The precise relationship. There is no `related_to`. |
| `relationship_class` | `exact` (the two values are identical by construction) or `heuristic` (related by a rule). A heuristic edge never borrows an exact edge's meaning. |
| `match_method` | How the values were compared: `canonical_value_equality`, `digest_equality`, `record_reference`, `configured_relation`. |
| `normalizer_version` | The normalizer the comparison was made under. |
| `supporting_finding_ids` | The findings that back the edge. |
| `supporting_artifact_sha256` | The artifacts the edge relates. |
| `policy_id`, `policy_rationale` | The local policy annotation, when there is one. |
| `caveats` | What the edge does **not** establish. |

The edge types:

| Edge type | Between | Means |
|---|---|---|
| `same_artifact_hash` | two artifacts | Identical file content, subject to the hash algorithm's collision resistance. |
| `same_package_id` | two artifacts | The same declared package identifier. Not authorship. |
| `same_certificate_fingerprint` | two artifacts | The same signing certificate. Not a signer identity. |
| `same_network_indicator` | two artifacts | The same canonical hostname, URL or IP literal. Not common control. |
| `same_library_coordinate` | two artifacts | The same library coordinate and version. Not shared behaviour. |
| `same_vulnerability_reference` | two artifacts | The same advisory, matched under the same snapshot. |
| `same_finding_identity` | two artifacts | The same rule under the same rule set. Not the same detection. |
| `same_file_path` | two artifacts | The same path exists in both. The content was not compared. |
| `analyses` | an analysis run → an artifact | The run read the artifact. It did not produce it. |
| `derived_from` | a derived artifact → its parent | The parent produced it through the recorded transform. |
| `supported_by` | a finding → an analysis run | The run produced the finding. |
| `observed_in` | an indicator → a finding | The value was observed in that finding. One occurrence is one occurrence. |

### 2.3 The snapshot

A graph is stored as an immutable snapshot:

| Column | Meaning |
|---|---|
| `graph_schema_version` | The version of the graph contract. |
| `indicator_normalizer_version` | The normalizer the indicators were produced under. |
| `policy_digest` | The digest of the common-infrastructure policy. |
| `input_digest` | The digest of the findings the graph was built from. |
| `node_count`, `edge_count` | What the snapshot contains. |
| `warnings` | What the generator saw but could not turn into a node or an edge. |

The identity is (case, schema version, normalizer version, policy digest,
input digest). A rebuild over the same inputs refreshes the same snapshot; a
rebuild under a changed normalizer or a changed policy writes a **new** one, so
a previous conclusion is never overwritten.

### 2.4 The common-infrastructure policy

The policy is local, versioned and source-cited
(`droidtrace.repository.sources/1.0`). Each entry names a pattern, a scope, a
de-emphasis and a rationale.

**The policy annotates. It never removes.** An annotated edge keeps its
relationship, its evidence and its caveats; the annotation adds that the
indicator is widely shared and that it asserts nothing about the applications
that carry it.

### 2.5 The bounds

| Bound | Value | What happens beyond it |
|---|---|---|
| `MAX_GRAPH_NODES` | 20,000 | The build reports `limit_exceeded`; it does not truncate. |
| `MAX_GRAPH_EDGES` | 60,000 | The build stops and reports `limit_exceeded`; it does not truncate. |
| `MAX_SHARED_SUBJECTS` | 25 | The relation is stated as a *spanning* relation and the snapshot's warnings say so. |

---

## 3. The comparison

### 3.1 The identity

(case, left artifact, right artifact, schema version, configuration digest,
**source-state digest**).

The source-state digest covers the artifact digests, the analysis run, the
engine runs and the findings. A fresh analysis of the same pair is therefore a
**new** comparison, not the previous answer.

### 3.2 The categories

| Category | Compares | Produced by |
|---|---|---|
| `artifact_identity` | The digests, sizes and media types | The artifact records |
| `manifest_and_permissions` | The declared permissions | `androguard`, `droidtrace-static` |
| `components` | The exported components | `androguard`, `droidtrace-static` |
| `manifest_settings` | The package, the version, the SDK levels, the application flags | `androguard`, `droidtrace-static` |
| `certificates_and_signers` | The signing fingerprints | `certificates` |
| `libraries` | The library coordinates and their version states | `sca` |
| `vulnerabilities` | The advisory references and their snapshots | `sca` |
| `indicators` | The normalized values, each with its origin | Every engine |
| `findings` | The observations, each with its rule and its engine | Every engine |
| `analysis_coverage` | Which engine ran on which side, and what it did | The engine runs |
| `dynamic_evidence` | Whether a trace exists on each side, and of what kind | `dynamic-trace` |
| `scores` | The triage score | Not yet — Phase 10 |

### 3.3 The states

| State | Means |
|---|---|
| `added` | Present on the right and absent on the left, and the left was examined for it. |
| `removed` | Present on the left and absent on the right, and the right was examined for it. |
| `changed` | Present on both sides with different values. |
| `unchanged` | Present on both sides with the same value. |
| `unknown` | The value was never observed on one side. |
| `not_analyzed` | The side that lacks the item was **never examined** for it. This is a gap in the evidence, not a statement about the software. |
| `unsupported` | The comparison does not do this (the score, before Phase 10). |
| `incomplete` | The source exists but did not complete. |
| `failed` | The source failed. |
| `partial` | The category was compared with some source missing. |

**The rule that matters**: a side that was never analysed produces
`not_analyzed`, never `removed`. The same is true of a side whose engine
failed. A missing source is not a negative result.

### 3.4 The configuration

The configuration is part of the identity and is not inert. It may name the
categories to compare:

```json
{"categories": ["manifest_and_permissions", "components"]}
```

A configuration that names an unknown category is refused with a 400.

---

## 4. The timeline

| Field | Meaning |
|---|---|
| `timestamp_basis` | `trace_utc`, `monotonic_elapsed`, `source_sequence` or `replay_wall_clock`. |
| `time_quality` | `explicit_utc`, `elapsed_only`, `sequence_only` or `unknown`. |
| `origin` | `imported`, `synthetic`, `replayed` or `live_capture` — the trace's own word, carried with the event. |
| `classification` | The evidence contract's classification of the observation. |
| `limitations` | What this entry could not tell us. |

The ordering rule is stated in the response: *trace UTC, then monotonic
elapsed, then source sequence, then event id*.

An entry whose only time is the replay's wall clock says so. An entry whose
origin was not recorded says that too, rather than inheriting a confident
label.

---

## 5. The API

All routes are under `/api/v1` and are scoped by the case they are given.

### Graph

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/graph/cases/{case_id}` | The latest snapshot with its nodes and edges. `snapshot` is `null` when no graph has been built. |
| `GET` | `/graph/cases/{case_id}/nodes` | The nodes, paginated, filterable by node type. |
| `GET` | `/graph/cases/{case_id}/edges` | The edges, paginated, filterable by edge type. |
| `GET` | `/graph/edges/{edge_id}/evidence?case_id=…` | The edge, the two nodes with their original values, and the observation sites. |
| `POST` | `/graph/cases/{case_id}/build` | Builds or refreshes the snapshot; records an audit event. |
| `GET` | `/graph/cases/{case_id}/timeline` | The evidence timeline. |
| `GET` | `/graph/cases/{case_id}/correlations` | The static/runtime correlations. |

### Comparison

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/comparisons/?case_id=…` | Compares two artifacts of the case and stores the result. |
| `GET` | `/comparisons/{comparison_id}?case_id=…` | One stored comparison. |
| `GET` | `/comparisons/?case_id=…` | The comparisons of the case, newest first. |
| `GET` | `/comparisons/cases/{case_id}` | The same list, under the case's own path. |

### The cross-case boundary

Every route requires the case and answers `404` when a record does not belong
to it. The two routes that address a record by its own id — the edge evidence
and the comparison — require the caller's case, and a mismatch is reported as
"not found" rather than "forbidden", so the response does not confirm that the
id exists somewhere else. Omitting the case is a `422`.

There is no per-case ownership model in the deployment yet (that is Phase 11's
authentication and authorization work). Until it exists, the case-scoped
queries and the explicit cross-case checks are the boundary, and the frontend
never sends a case the analyst did not open.

### Pagination

`limit` (1–1000) and `offset` on the list routes. The response carries
`total`, `limit` and `offset`, so a reader can tell that more exists.

---

## 6. The database

| Table | Holds |
|---|---|
| `graph_snapshots` | One build of one case's graph, with its identity and its warnings. |
| `graph_nodes` | One node of a snapshot, with the identity its normalization kept and the sites it was observed at. |
| `graph_edges` | One edge of a snapshot, with its class, its method, its support and its caveats. |
| `apk_comparisons` | One comparison, with its identity, its outcome, its missing sources and its deterministic content. |

The migration is `b2c3d4e5f6a7_phase09_evidence_graph_and_comparison.py`. Its
downgrade removes the tables and rebuilds the two enum types it extended,
removing the rows that carry the values this revision added first — a cast
that failed would abort the whole rollback with an error that says nothing
about the cause.
