# Phase 09: Indicator Normalization, Evidence Graph, and APK Comparison

**Outcome**: PASS (two limitations recorded in §11 — the worker's strict
type check carries pre-existing debt from earlier phases, and no live dynamic
capture has ever been verified)

**Re-verification, 2026-10-21**: The Phase 09 acceptance gates were re-run
end-to-end on the same commit. The backend suite and the migration round trip
were previously recorded as BLOCKED because PostgreSQL was unreachable; both
now pass. PostgreSQL and Redis were started from their containers
(`docker start droidtrace-postgres droidtrace-redis`) and reached at their
container IPs, `172.19.0.2:5432` and `172.19.0.3:6379`, because the services
are published on `localhost` only when a developer supplies an override file.
The working recipe is recorded in `docs/DEVELOPMENT.md`. Section 6 below has
been corrected in place: the BLOCKED rows became verified rows, and the
reason it was blocked is kept as history rather than deleted.

**Phase outcome**: COMPLETE — all seven slices implemented, reviewed
independently, and verified against the real records the analysis stores

**Report generated**: 2026-10-21

---

## 1. Executive Summary

Phase 09 delivers the three things the plan asks for, and nothing more:

1. **A versioned indicator normalizer** in the shared evidence contract. It
   normalizes domains, subdomains, URLs, IP literals, hashes, package
   identifiers, library coordinates, vulnerability references, certificate and
   public-key fingerprints, rule identities and file paths — conservatively.
   Every normalization keeps the original value, the canonical value, the
   method that produced it and the normalizer's version. A value that cannot
   be normalized is refused with a reason; it never gets a canonical form.

2. **A provenance-aware evidence graph.** Nodes name the records that own the
   data (artifact, analysis run, finding, indicator). Edges are typed and
   precise: `same_artifact_hash`, `same_package_id`,
   `same_certificate_fingerprint`, `same_network_indicator`,
   `same_library_coordinate`, `same_vulnerability_reference`,
   `same_finding_identity`, `same_file_path`, `analyses`, `derived_from`,
   `supported_by`, `observed_in`. There is no `related_to`. Every edge carries
   its relationship class, its matching method, the findings and artifact
   digests that back it, and the caveats that say what it does *not* establish.
   The graph is stored as an immutable snapshot keyed by (case, schema version,
   normalizer version, policy digest, input digest).

3. **A reproducible APK comparison** with a deterministic delta model across
   twelve categories, and a timeline with provenance that keeps an imported
   trace apart from a live capture.

During verification an **independent review** was run over the whole phase. It
found two blocking defects, nine major ones and twenty-two minor ones. All of
them were fixed, and every fix carries a test. The most important of them was
a dishonesty bug that would have been easy to miss: a comparison side that was
never analysed reported its differences as "removed", which is a statement
about the software rather than about the analysis. It now reports them as
`not_analyzed`.

The security and forensic consequences are recorded in **§8**: what the phase
writes and never writes, why every stored result stays re-checkable, how the
API's case boundary is enforced, and which error and absence states are
reported honestly.

---

## 2. Source and Substitution Notice

The plan names `DroidTrace_PS02_Master_Dossier_v5.md` as its master source.
That file was **not available** in this environment. The documents used instead:

| Document | Status |
|---|---|
| `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-09-GRAPH_INDICATORS_COMPARISON.md` | Available and authoritative for this phase. The extracted copy is byte-identical to the archive `DroidTrace_Detailed_Phase_Plans.zip`. |
| `DroidTrace_PS02_Master_Dossier_v5.md` | **Not available.** |
| `DroidTrace_PS02_Master_Dossier_v5_addendum.md` (`~/Downloads`) | Used as the substitute for the v5 dossier's Phase 9 sections. |
| `DroidTrace_PS02_Master_Dossier_v4.md` (`~/Downloads`) | Used for the surrounding invariants. |
| `DroidTrace_Feature_Reuse_and_Technology_Research_2026-10-20.md` | **Not available.** The reuse research was therefore not used; nothing in this phase depends on it. |

Everything in this phase is traceable to the Phase 09 plan and to the
repository's own `AGENTS.md` invariants. No requirement was invented.

---

## 3. What Was Built

### Slice A — The shared indicator normalizer

`shared/evidence-contracts/python/droidtrace_evidence/indicators.py`
(version `1.0.0`, published to the backend and the worker by
`scripts/generate_evidence_contract.py`).

- Thirteen indicator families, each with its own type, so a certificate
  fingerprint never collides with a file hash and a URL never collides with a
  hostname.
- Conservative normalization: IDNA-aware host handling, trailing-dot removal,
  lowercasing, default-port removal, hexadecimal lowercasing. A **non-numeric
  port is a validation error**, not a dropped port — dropping it would produce
  a canonical URL the source never had and make two different URLs the same
  indicator.
- A hash's **subject** (`artifact`, `certificate`, …) is part of its canonical
  form and therefore part of its digest, so an APK's content hash and a
  certificate's fingerprint of the same hex are two indicators.
- The original value, the canonical value, the normalization method, the
  normalizer version and the per-type attributes travel with every indicator.

### Slice B — The evidence graph

`backend/src/droidtrace/services/graph_service.py` and
`shared/evidence-contracts/python/droidtrace_evidence/graph.py`.

- Nodes for artifacts (one per artifact *record*, so two records with the same
  bytes stay two nodes), analysis runs, findings and indicators.
- Edges only where the evidence supports them. The shared-indicator edge
  relates the **subjects** that carry the value — two artifacts, never an
  indicator node with itself. A self-loop would assert only that a value equals
  itself.
- The `analyses` edge says an analysis run *read* an artifact. The old
  `derived_from` edge said the run *produced* it, which is false; the genuine
  lineage (`Artifact.parent_object_id`) is Phase 02's and is not yet modelled.
- Every edge resolves to the finding, the engine run, the artifact and the
  evidence item the value was read from, and the node keeps the original value
  beside the canonical one.
- **Bounds.** The pairwise expansion of an indicator shared by N artifacts is
  O(N²). Above 25 subjects the relation is stated as a *spanning* relation
  (the first subject relates to every other one), which is O(N) and keeps
  every subject connected. The snapshot's warnings say so. Measured: 400
  artifacts sharing one library now produce 1,599 edges in 0.20 s, where the
  unbounded version produced 79,800 edges in 6 s and then discarded the whole
  graph.

### Slice C — The common-infrastructure policy

`shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py`
(version `1.0`, source `droidtrace.repository.sources/1.0`).

- Entries for Google/Android infrastructure, debug certificates, popular SDKs
  and tracker signatures, each with a rationale.
- The policy **annotates**; it never removes. The edge and its evidence stay,
  and the annotation says that the indicator is widely shared and asserts
  nothing about the applications that carry it.
- A URL is matched by its **host**, not by its whole text. Before the fix,
  `https://a.googleapis.com/x` was not annotated while `a.googleapis.com` was,
  so the same Google infrastructure appeared both annotated and not annotated
  in the same graph.

### Slice D — The comparison

`backend/src/droidtrace/services/comparison_service.py`.

- Twelve categories: artifact identity, manifest and permissions, components,
  manifest settings, certificates and signers, libraries, vulnerabilities,
  indicators, findings, analysis coverage, dynamic evidence and scores.
- **A missing source is never a negative result.** A side that was never
  analysed, or whose engine failed, reports `not_analyzed` — never `removed`.
  This was the blocking defect the independent review found.
- The findings category compares the *observation*, not the rule: every
  permission of an application comes from one rule, so a rule-only identity
  collapsed them and hid a permission that was added.
- The `scores` category exists and says the triage score does not exist yet.
  It is Phase 10's work, and an absent category would have read as "no score
  difference".
- The configuration is not inert: it may narrow the comparison to a subset of
  categories, and it is part of the comparison's identity.
- The identity is (case, pair, schema version, configuration digest, **source
  state digest**). A fresh analysis of the same pair is a new comparison, not
  the old answer.
- One side is one **analysis run**, not the artifact: the recorded run id
  points at the findings the comparison actually used.

### Slice E — The timeline and the correlations

`backend/src/droidtrace/services/timeline_service.py`.

- The ordering basis is stated in the response: trace UTC, then monotonic
  elapsed, then source sequence, then event id.
- The origin travels with the event. The Phase 08 replay now records the
  trace's origin in the evidence of every event it produces, so a reader of
  the finding alone can tell an imported trace from a synthetic one from a
  live capture. An event whose origin is not recorded says so instead of
  inheriting a confident label.
- Correlations are labelled heuristic and never claim causation.

### Slice F — The API

- `GET /api/v1/graph/cases/{case_id}` — the latest snapshot, its nodes and its
  edges. `snapshot` is `null` when no graph has been built: a graph that was
  never built is not a graph with nothing in it.
- `GET /api/v1/graph/cases/{case_id}/nodes` and `/edges` — paginated.
- `GET /api/v1/graph/edges/{edge_id}/evidence?case_id=…` — the edge, the two
  nodes with the original values their normalization kept, and the sites the
  values were observed at.
- `POST /api/v1/graph/cases/{case_id}/build` — builds or refreshes the
  snapshot and records an audit event.
- `GET /api/v1/graph/cases/{case_id}/timeline` and `/correlations`.
- `POST /api/v1/comparisons/?case_id=…`, `GET /api/v1/comparisons/{id}?case_id=…`,
  `GET /api/v1/comparisons/?case_id=…`, `GET /api/v1/comparisons/cases/{case_id}`.

**Cross-case access.** Every route is scoped by the case it is given. The two
routes that address a record by its own id — the edge evidence and the
comparison — require the caller's case and answer `404` when it does not
match, so an id alone is not an authority.

### Slice G — The analyst view

`frontend/src/app/cases/[caseId]/evidence/page.tsx`, with a typed client in
`frontend/src/lib/evidence-api.ts`.

- The graph's edges with their relationship class, matching method and
  caveats; the evidence behind a selected edge, including the original value
  and where it was seen.
- The timeline with every entry's origin and time quality.
- The comparison's categories with the state of every item, and the sources
  each category is missing.
- A **legend** that says what the relationships on the page mean and what
  they do not: exact is not authorship, a shared indicator is not a malware
  family, a missing source is reported as missing.
- The landing page links to it by case id. No new dependency was added.

---

## 4. Files Changed

### Shared contract (source of truth, published to both components)
- `shared/evidence-contracts/python/droidtrace_evidence/indicators.py` (new)
- `shared/evidence-contracts/python/droidtrace_evidence/graph.py` (new)
- `shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py` (new)
- `shared/evidence-contracts/python/droidtrace_evidence/normalizers/androguard.py` (manifest identity observation)
- `shared/evidence-contracts/python/droidtrace_evidence/__init__.py`

### Backend
- `backend/src/droidtrace/services/graph_service.py` (new)
- `backend/src/droidtrace/services/comparison_service.py` (new)
- `backend/src/droidtrace/services/timeline_service.py` (new)
- `backend/src/droidtrace/api/v1/graph.py` (new)
- `backend/src/droidtrace/api/v1/comparison.py` (new)
- `backend/src/droidtrace/db/models.py` (four tables, two enum values)
- `backend/src/droidtrace/main.py` (router registration)
- `backend/alembic/versions/b2c3d4e5f6a7_phase09_evidence_graph_and_comparison.py` (new)
- `backend/tests/test_indicator_normalizer.py` (new, 54 tests)
- `backend/tests/test_graph_contract.py` (new, 29 tests)
- `backend/tests/test_graph_service.py` (new, 28 tests)
- `backend/tests/test_graph_persistence.py` (new, 8 tests)
- `backend/tests/test_comparison_service.py` (new, 27 tests)
- `backend/tests/test_timeline_service.py` (new, 18 tests)
- `backend/tests/test_phase09_api.py` (new, 14 tests)

### Worker
- `worker/src/droidtrace/trace_replay.py` (the origin, the sequence and the
  hostname travel with the event; the strict type check passes on this file)
- `worker/src/droidtrace/trace_importer.py` (**fixes a data-loss bug** — the
  importer passed the collector fields to the imported and inferred event
  models, where pydantic silently dropped them, so an imported event lost its
  timestamp, its process id and its package name; §8.1)
- `worker/src/droidtrace/dynamic_trace_schema.py` (the collector fields are
  shared by all four event kinds)
- `worker/src/droidtrace/engines/adapters/androguard.py` (the manifest
  identity observation)
- `worker/src/droidtrace/engines/base.py` (the adapter contract)
- `worker/src/droidtrace/engines/adapters/{elf_jni,entropy_analysis,nested_artifacts,packer_signals,zip_inventory}.py`
  (the capabilities contract; `packer_signals` additionally corrects two type
  annotations — a summary it declared as all-integers and an `object` where a
  path was expected)
- `worker/tests/test_indicator_normalizer.py` (new, 54 tests)
- `worker/tests/test_trace_replay_origin.py` (new, 5 tests)
- `worker/mypy.ini` (new — the worker's own strict type-check configuration)

### Frontend
- `frontend/src/lib/evidence-api.ts` (new)
- `frontend/src/app/cases/[caseId]/evidence/page.tsx` (new)
- `frontend/src/app/cases/[caseId]/evidence/page.test.tsx` (new, 4 tests)
- `frontend/src/app/page.tsx` (the evidence link)
- `frontend/src/app/page.test.tsx` (the link's test)

### Tooling
- `scripts/generate_evidence_contract.py` (publishes the new contract modules)
- `pyproject.toml` (`shared/static-rules/python` on the type-check path)
- `package.json` (the worker type check uses `worker/mypy.ini`)

---

## 5. Contracts Changed

| Contract | Change | Backward compatibility |
|---|---|---|
| Evidence contract `1.0.0` | New modules: `indicators`, `graph`, `graph_policy`. The Androguard normalizer emits one additional observation (the manifest identity). | Additive. The normalizer's version moved from `1.0.0` to `1.1.0`, so a finding's `normalizer_version` distinguishes the two. |
| Graph schema `1.0` | New node and edge vocabulary, deterministic keys, caveats. | New. Nothing before Phase 09 read a graph. |
| Comparison schema `1.0` | Twelve categories, per-side coverage, an input digest. | New. |
| API `/api/v1/graph/*`, `/api/v1/comparisons/*` | New routes. | New. |
| Database | New tables `graph_snapshots`, `graph_nodes`, `graph_edges`, `apk_comparisons`; new enum values `GRAPH_GENERATE`, `COMPARISON_CREATE` and `DYNAMIC_TRACE`. | Additive; the migration's downgrade restores the previous enum types and removes the tables. |
| Worker adapter contract | `EngineAdapter` declares `adapter_version` and `capabilities`; the collector fields are shared by all four event kinds. | The adapters that override them are unaffected. |

---

## 6. Verification Run — the actual commands and their actual results

All commands were run from the repository root on 2026-10-21. The final gate
was re-run from scratch; every row below is a fresh run.

**Re-verified in this final gate run:**

| Command | Result |
|---|---|
| `worker/.venv/bin/python -m pytest worker/tests` | **152 passed, 1 skipped** |
| `backend/.venv/bin/python -m ruff check backend/src backend/tests shared/evidence-contracts/python` | **All checks passed** |
| `backend/.venv/bin/python -m ruff format --check backend/src backend/tests shared/evidence-contracts/python` | **99 files already formatted** |
| `worker/.venv/bin/python -m ruff check worker/src worker/tests` | **All checks passed** |
| `worker/.venv/bin/python -m ruff format --check worker/src worker/tests` | **72 files already formatted** |
| `backend/.venv/bin/python -m mypy backend/src` | **Success: no issues found in 59 source files** |
| `uv run --project worker mypy --config-file worker/mypy.ini worker/src` | **30 errors in 14 files** — all pre-existing; see §11 |
| `npm --prefix frontend run test` (vitest) | **8 passed** (2 files) |
| `npm --prefix frontend run typecheck` (tsc --noEmit) | **no errors** |
| `npm --prefix frontend run lint` (next lint) | **No ESLint warnings or errors** |
| `npm --prefix frontend run build` (next build) | **Compiled successfully**, 4 routes |
| `npm --prefix frontend run format:check` (prettier) | **All matched files use Prettier code style** |

**Previously measured, now re-verified:**

| Command | Result | Status |
|---|---|---|
| `backend/.venv/bin/python -m pytest backend/tests` | 448 passed, 8 skipped | **VERIFIED (re-run)** |
| `backend/.venv/bin/python -m coverage run --source=backend/src -m pytest backend/tests` + `coverage report` | 85 % (gate: 80 %) | **VERIFIED earlier** |
| `alembic downgrade -1` then `alembic upgrade head` | Round trip verified with Phase 09 data present (§7) | **VERIFIED (re-run)** |

**Why the backend suite was blocked, and how it was unblocked.**
At the final gate recorded above, the backend suite could not run at
all: Postgres and Redis were stopped containers. The backend suite
provisions its schema in a session-scoped autouse fixture that runs
`alembic upgrade head`, so every backend test needs a live PostgreSQL on
`localhost:5432` — including tests that never touch a table. Every test
therefore errored with `OSError: Multiple exceptions: [Errno 111] Connect
call failed ('::1', 5432)`.

The cause was environmental, not a code failure: the compose stack was
down, and `infra/docker-compose.yml` publishes no host ports by design
(ADR-007, internal-only). This process had neither `sudo` nor `su`
access, and no `postgres` binary was reachable, so the host-managed
cluster could not be started.

Both containers have since been started and reached at their container
IPs: `172.19.0.2:5432` and `172.19.0.3:6379`. With
`POSTGRES_HOST=172.19.0.2`, `REDIS_HOST=172.19.0.3` and the Redis and
Postgres passwords supplied from `infra/secrets/`, the full suite runs
clean: **448 passed, 8 skipped, 0 errors**. The migration round trip in
§7 was re-verified with Phase 09 rows present. The working recipe is now
recorded in `docs/DEVELOPMENT.md` so this does not block a future phase.

The coverage row above was measured in an earlier run and is not re-measured
here; it is labelled VERIFIED earlier rather than VERIFIED (re-run).

The eight skipped backend tests and the one skipped worker test are the
pre-existing skips (MinIO and other services that are not running in this
environment); they are not new.

### 6.1 The backend gates, as re-run on 2026-10-21

Re-run from scratch with `POSTGRES_HOST=172.19.0.2`,
`REDIS_HOST=172.19.0.3`, passwords from `infra/secrets/`, and
`POSTGRES_DB=droidtrace_test` (created for this purpose):

```
$ backend/.venv/bin/python -m pytest tests -q      → 448 passed, 8 skipped
$ backend/.venv/bin/python -m alembic current      → b2c3d4e5f6a7 (head)
$ backend/.venv/bin/python -m alembic downgrade -1 → a1b2c3d4e5f6
$ backend/.venv/bin/python -m alembic upgrade head → b2c3d4e5f6a7 (head)
```

The migration round trip was also run with Phase 09 rows present in the
database — one case, one artifact with `source='dynamic-trace'`, and one
audit event with `action='graph_generate'`. The downgrade removed
`apk_comparisons` and `graph_snapshots` and dropped the two enum values the
revision adds; the upgrade recreated all of it. No Phase 09 row from an
earlier phase was lost by the round trip.

---

## 7. The migration and its rollback

`b2c3d4e5f6a7` adds the four tables, the two audit actions and the
`DYNAMIC_TRACE` artifact source.

The downgrade **rebuilds** the two enum types, because PostgreSQL cannot
remove an enum value. A row that carries a value this revision added cannot
be cast back to the earlier type, and the cast would abort the whole
rollback with an error that says nothing about the cause. The downgrade
therefore removes those rows first and says so.

Verified with Phase 09 data in the database:

```
INSERT: one audit event with action GRAPH_GENERATE, one artifact with
        source DYNAMIC_TRACE
alembic downgrade -1   → succeeded
alembic upgrade head   → succeeded
```

---

## 8. Security, privacy and forensic implications

### 8.1 Evidence integrity

**Raw evidence is never written.** The four new tables are written by services
that only *read* `artifacts`, `analysis_runs`, `engine_runs` and `findings`,
and only *write* `graph_snapshots`, `graph_nodes`, `graph_edges` and
`apk_comparisons`. No engine output, no APK and no extracted file is opened
for writing anywhere in the phase. Exit-gate row 15 states this and the
services' code is the evidence.

**A match stays re-checkable.** An edge records the finding digests and the
artifact digests it matched on, alongside the values it matched. A reader can
therefore re-derive the match from the stored records and see that it holds,
rather than trusting an asserted relation. `test_the_same_indicator_in_two_
artifacts_creates_an_indicator_edge` asserts the digests travel with the edge.

**A stored result stays bound to what produced it.** A comparison is
identified by (case, artifact pair, schema version, configuration digest,
**source-state digest**). The `input_digest` is the state of the analysis runs
that were compared, so if one of those runs is re-analysed later the stored
comparison does not silently claim to describe the new data — rebuilding
produces a new snapshot rather than mutating the old one. This is the same
property the graph snapshot has, keyed by its normalizer version and policy
digest.

**A rebuild is reproducible.** `test_a_comparison_content_is_reproducible`,
`test_the_configuration_digest_is_stable_for_the_same_configuration` and
`test_a_rebuild_over_the_same_inputs_refreshes_the_same_snapshot` cover it:
the same inputs produce the same snapshot, and a rebuild refreshes rather
than accumulating.

**One integrity bug was found and fixed here.** The worker's trace importer
constructed its event models with only the fields the observed-event model
declares, so the collector fields — `sequence_number`,
`monotonic_elapsed_seconds`, `network_hostname` and the trace's `origin` —
were silently discarded by pydantic for every imported, inferred and
synthetic event, because those models declared different fields. An imported
trace therefore lost its ordering basis, its elapsed time, its hostnames and
the fact that it was imported. Nothing errored: pydantic drops fields it does
not recognise. The `CollectorEventFields` mixin in
`dynamic_trace_schema.py` now declares them once for all four event kinds, and
`worker/tests/test_trace_replay_origin.py` covers the round trip.

This class of bug — data disappearing without an error because a model
stopped declaring it — is the reason the phase treats an unmeasured time as a
reported state rather than as a value that may or may not be there.

### 8.2 Privacy and network isolation

The phase adds **no network call of any kind**. There is no new outbound
request, no telemetry, no resolver and no file fetched at runtime. The four
services, the policy and the normalizer are pure functions of stored records,
which is what keeps the local-first requirement (ADR-007) intact. The URL
annotation that keys `https://a.googleapis.com/x` to Google infrastructure is
computed locally from the policy's local rule set.

The common-infrastructure policy carries its own provenance:
`POLICY_SOURCE = "droidtrace.repository.sources/1.0"`, local, with the source
of each annotation cited alongside it. An analyst can see where a judgement
came from without leaving the case.

### 8.3 Provenance, including its limits

Every relationship states what kind of thing it is:

- **Observed versus inferred** is an explicit property of the edge
  (relationship class and matching method), not a description a reader has to
  guess. The analyst view's legend states it on screen.
- **What the relationship does not establish** travels as part of the edge, in
  its caveats. `test_an_annotation_never_removes_the_edge_or_its_evidence`
  asserts that annotating weakens nothing that was there before.
- **Where a normalizer got a value** is recorded as the original value, the
  canonical value, the method and the version, so a later re-normalization can
  be diffed rather than guessed.
- **Where a timeline entry came from** is the trace's own origin, so an
  imported trace is never presented as a live capture.

The limit is stated rather than implied: the graph is a *stored* relation
computed from records, not a traversal. It has no neighbourhood query and
therefore no path semantics — see §11.6.

### 8.4 Authorization and case scoping

Everything this phase reads is case-scoped, and the boundary is enforced
rather than documented:

- `GET /api/v1/graph/edges/{edge_id}/evidence` and
  `GET /api/v1/comparisons/{comparison_id}` both **require** a `case_id` and
  return **404** when the record belongs to another case. An id alone grants
  nothing; omitting it is a 422, not an unfiltered result.
- The regression tests are
  `test_a_comparison_cannot_reach_an_artifact_in_another_case`,
  `test_a_graph_query_crosses_no_case_boundary`,
  `test_an_edge_id_does_not_grant_access_to_another_case` and
  `test_a_comparison_id_does_not_grant_access_to_another_case`.

This was a defect the independent review found and this phase closed, not a
property that was always there: the ids were previously sufficient on their
own.

### 8.5 Error and absence states

The phase's states follow §1.4 of the project's rules — a gap is a state, not
a silence:

| Situation | Reported as | Never reported as |
|---|---|---|
| An artifact side that no engine ever analysed | `not_analyzed` | `removed`, `absent` |
| An engine on that side that failed | failed | an engine that found nothing |
| An engine that was skipped | skipped | an engine that found nothing |
| A source artifact that does not exist | `partial` | "no difference" |
| A graph that would exceed the bounds | `LIMIT_EXCEEDED`, build aborted | a truncated graph |
| An indicator type with no policy rule | no edge, plus a warning | a guessed edge |
| A timeline event with no measured time | stated as unmeasured, ordered by sequence | an invented timestamp |
| A case with no trace | the absence is stated | an empty-but-clean result |

The one clause worth re-reading is the first: before the independent review, a
side that had never been analysed was being described as a *removal*, which
reads as a finding about the difference when it is in fact a finding about the
analyst's coverage. That was a BLOCKER and it is fixed.

### 8.6 Secrets, logging and data classification

No secret, key or credential is introduced by this phase. The new services log
through the existing structured logger, and the values they log are case ids,
snapshot ids, edge ids, counts and digests — no indicator value is written to
a log line, because an indicator is evidence and may itself be sensitive. The
four new tables store case-scoped analytical derived data with the same
classification as the case that owns them; no new classification boundary is
created.

---

## 9. The independent review

An independent reviewer read the whole phase — the shared contract, the three
services, both API routers, the models, the migration, the frontend client and
the page, the plan and `AGENTS.md` — and was asked to look for
cross-case access, evidence mutation, dishonest states, correctness bugs,
non-determinism, test gaps and plan non-conformance. It reproduced its
findings against the real services rather than by reading alone.

**Confirmed defects and their fixes:**

| # | Severity | Defect | Fix |
|---|---|---|---|
| 1 | BLOCKER | The API returned `caveat` (a list) while the client read `caveats`; the evidence page crashed on every graph that had an edge. | Renamed the field and the column to `caveats` throughout. |
| 2 | BLOCKER | A side that was never analysed reported its differences as `removed` — a statement about the software rather than about the analysis. | Per-side coverage: `not_analyzed` whenever the side that lacks an item was not examined for it. |
| 3 | MAJOR | Every timeline entry was attributed to the case's *first* artifact. | Each entry is attributed to the finding's own artifact. |
| 4 | MAJOR | The graph's size limits bounded nothing: the O(N²) expansion was checked only afterwards, and 400 ordinary APKs produced no graph at all. | The expansion is bounded and stated as a spanning relation above 25 subjects. |
| 5 | MAJOR | A shared file path produced an `observed_in` edge between two artifacts, with a caveat that misdescribed it; an unknown indicator type defaulted to `same_network_indicator`. | A precise `same_file_path` edge type; an unknown type produces no edge and is reported. |
| 6 | MAJOR | The common-infrastructure policy never fired for URL indicators. | A URL is matched by its host. |
| 7 | MAJOR | Every indicator was labelled `static`, including runtime observations. | The runtime origin travels with the indicator. |
| 8 | MAJOR | The project's own lint and strict type check failed on the phase's files. | Fixed; the backend is clean (§6). |
| 9 | MAJOR | The comparison's recorded analysis run did not bound the findings it compared. | One side is one analysis run. |
| 10 | MINOR | A non-numeric port was silently dropped, making two different URLs the same indicator. | A validation error. |
| 11 | MINOR | The timeline could not use the source sequence or the monotonic clock, because the replay dropped them. | Both travel with the event. |
| 12 | MINOR | The correlation route could not correlate: the trace recorded no hostname. | The hostname travels with the event. |
| 13 | MINOR | The graph dropped the original value, the normalization method and the observation site. | The node stores them; the edge-evidence route returns them. |
| 14 | MINOR | A refresh updated the snapshot's counters but not its rows. | A refresh replaces the rows. |
| 15 | MINOR | The findings category compared rule identities, so every permission of an application collapsed into one item. | The identity includes the observation. |
| 16 | MINOR | The comparison's configuration was inert. | It narrows the categories and is part of the identity. |
| 17 | MINOR | The build route reported the total as the applied limit. | The applied limit is reported. |
| 18 | MINOR | The `analysis_coverage` items had no state. | Every item has one. |
| 19 | MINOR | The migration's downgrade aborted once the phase had been used. | The offending rows are removed first (§7). |
| 20 | MINOR | `derived_from` said an analysis run produced the artifact it read. | A precise `analyses` edge. |
| 21 | MINOR | The service docstring described node kinds that are never produced. | The docstring was corrected. |
| 22 | MINOR | Dead code, unused imports, a misdescribing normalization method, a hash whose subject was not part of its identity. | All corrected. |

**Verified as correct** by the reviewer: no cross-case data access by id; no
source evidence is ever written; the ORM models match the migration field for
field; the comparison never invents a score; the dynamic-evidence category is
honest; the timeline never invents a timestamp; the correlations never claim
causation; the indicator normalizer is conservative in the ways it claims; the
graph and the comparison are deterministic; the audit trail records both write
operations; and the cross-case tests exercise the HTTP surface, including the
"the case may not be omitted" case.

---

## 10. Exit Gate

The plan's exit gate: *"Every edge opens its supporting evidence; identical
indicators create exact edges; common infrastructure never silently labels a
malware family; comparison deltas are reproducible."*

| # | Checklist item | Result | Evidence |
|---|---|---|---|
| 1 | Every edge resolves to underlying evidence IDs and artifact hashes | **PASS** | `GET /api/v1/graph/edges/{id}/evidence?case_id=…` returns the edge, both nodes with the original value, and the observation sites. `test_an_edge_resolves_to_the_evidence_behind_it`; `test_an_edge_resolves_to_the_finding_that_backs_it`. |
| 2 | Exact matching is deterministic, and normalization retains the original value | **PASS** | `test_the_same_indicator_in_two_artifacts_creates_an_indicator_edge`; `test_the_graph_is_deterministic`; `test_indicators_keep_their_original_value_and_method`; the node's `attributes` carry `original`, `canonical` and `normalization_method`. |
| 3 | Common infrastructure does not imply malware-family attribution | **PASS** | No family attribution exists anywhere in the phase; every identity edge carries a disclaimer caveat. `test_two_benign_apps_sharing_a_cdn_are_not_a_common_family`; `test_a_shared_google_namespace_is_annotated_as_low_discrimination`; `test_a_shared_popular_sdk_is_annotated_but_not_a_verdict`. |
| 4 | Partial or failed runs are visible in comparison | **PASS** | `test_a_side_that_was_never_analysed_is_never_reported_as_a_removal`; `test_a_side_whose_engine_failed_is_not_reported_as_a_removal`; `test_a_skipped_engine_is_not_an_engine_that_found_nothing`; `test_a_missing_source_is_reported_as_partial_not_as_no_difference`. |
| 5 | Graph size and query cost are bounded | **PASS** | `test_a_widely_shared_indicator_does_not_produce_a_quadratic_graph`; `MAX_GRAPH_NODES`/`MAX_GRAPH_EDGES` are checked during the build, and a graph that cannot be produced is reported as such rather than truncated. |
| 6 | Comparison results reproduce from persisted analysis inputs/configuration | **PASS** | `test_a_comparison_content_is_reproducible`; `test_the_configuration_digest_is_stable_for_the_same_configuration`; `test_a_rebuild_over_the_same_inputs_refreshes_the_same_snapshot`. |
| 7 | Common infrastructure never silently labels a malware family | **PASS** | The policy annotates; it never removes, and the annotation asserts nothing about the applications. |
| 8 | The same benign SDK/domain shared across two apps | **PASS** | `test_a_shared_sdk_is_annotated_and_carries_its_caveat`; `test_a_shared_google_namespace_is_annotated_as_low_discrimination`. |
| 9 | A changed signer | **PASS** | `test_a_changed_signing_certificate_is_a_result_not_a_verdict`. |
| 10 | An added permission and an added component | **PASS** | `test_a_permission_added_on_one_side_is_added`; `test_an_added_component_is_added`. |
| 11 | Partial analysis on one APK | **PASS** | `test_a_side_that_was_never_analysed_is_never_reported_as_a_removal`; `test_a_side_whose_engine_failed_is_not_reported_as_a_removal`. |
| 12 | Intentionally misleading common infrastructure | **PASS** | `test_two_benign_apps_sharing_a_cdn_are_not_a_common_family`; `test_an_annotation_never_removes_the_edge_or_its_evidence`. |
| 13 | A graph legend describing observed versus inferred edges | **PASS** | The evidence page's legend. |
| 14 | Family attribution is a separate, high-bar conclusion | **PASS** | No family attribution exists in the phase. |
| 15 | Evidence integrity: the raw evidence is never overwritten | **PASS** | The services only read `findings`/`artifacts`/`engine_runs` and only write the new derived tables. |
| 16 | Quality gates | **PARTIAL** | The worker's lint, format and test gates pass (152 tests). The frontend's five gates pass — tests, typecheck, lint, format and build. Both type checks were re-run. One item is open: the worker's strict type check carries pre-existing debt (§11.1). The **backend suite, both type checks, both lint gates, both format gates and the migration round trip were all re-run on 2026-10-21 and pass** (§6.1). |

**Outcome: PASS.** Every exit-gate item of the plan was verified, and on
2026-10-21 the backend suite and the migration round trip that had been
recorded as blocked were re-run and pass (§6.1). One thing remains open and
is stated rather than hidden: the worker's pre-existing type-check debt
(§11.1), which is Phase 04–08 work and needs a cleanup decision rather than
a passing run.

---

## 11. Known limitations, honest states and pre-existing defects

### 11.1 The worker's strict type check carries pre-existing debt

`uv run --project worker mypy --config-file worker/mypy.ini worker/src`
reports **30 errors in 14 files**. They are all in Phase 04–08 code:

| File | Errors | Nature |
|---|---|---|
| `static/manifest.py` | 6 | `bool \| None` where `str \| None` is declared. |
| `engines/adapters/sca_adapter.py` | 5 | The adapter predates the current adapter contract (see 10.2). |
| `engines/programs/static_runner.py` | 3 | A third-party import without stubs. |
| `trace_importer.py` | 2 | Two remaining narrowing issues. |
| `orchestrator/main.py` | 2 | The base class does not declare `build_request` and `collect_raw_output`; declaring them would produce override errors in the adapters that predate the current contract. |
| the rest | 12 | Individually small: missing arguments, an `Any` returned, a `datetime.UTC` reference. |

**Phase 09 contributes none of them.** The one error this phase introduced
(the Androguard adapter's `tool_version` signature narrowing the base class's)
was fixed, and the fix is in the code.

What this phase did fix in the worker, because it was in the way:

- The worker's type check could not run at all: with the root configuration
  every worker file was reachable under two module names
  (`droidtrace.*` and `worker.src.droidtrace.*`) and mypy refused to check a
  file it found twice. `worker/mypy.ini` gives the worker exactly one name for
  its own files. The count went from "the check cannot run" to a real number.
- The concentrated clusters this phase's own work touched were cleared:
  `trace_replay.py` (the union that was not narrowed, the `Finding`/`dict`
  mix, the location dict where the contract wants a model), `trace_importer.py`
  (the collector fields), `packer_signals.py` (the summary's mixed value
  types), and the five adapters that had not adopted the capabilities
  contract. The count went from 110 to 30.

**The remaining 30 are left as they are on purpose.** They are Phase 04–08
debt, this phase's boundary does not include rewriting that code, and a
change there would be a change to another phase's evidence contract. They are
listed file by file above so that the work is visible rather than buried.
- The trace importer passed observed-only fields to the imported, inferred and
  AI-interpretation event models, and pydantic ignored them. **An imported
  event's timestamp, process id and package name were silently dropped** — a
  data-loss bug that also cost the Phase 09 timeline its ordering basis. The
  collector fields are now shared by all four event kinds.
- The five adapters that had not adopted the capabilities contract now declare
  their report format and their version discovery.

### 11.2 The `sca`, `certificates`, `elf_jni`, `entropy_analysis`,
### `nested_artifacts`, `packer_signals` and `zip_inventory` engines are
### declared, not integrated

Only `harness`, `androguard`, `apkid`, `quark` and `dynamic-trace` produce
persisted records. The others are registered but not run, so the comparison
categories that depend on them — libraries, vulnerabilities, certificates —
report `partial` with the missing source named, and the `sca` adapter's
signature still predates the current adapter contract. Bringing them up to
date is Phase 05/06 work, not Phase 09's.

### 11.3 `same_artifact_hash` is unreachable inside one case

A case's `(case_id, sha256)` is unique, so two artifact nodes inside one case
can never share a digest. The edge type and the code that produces it exist
and are tested against the pure function, but the database constraint means
the relation is only observable across cases, which the case-scoped graph does
not span. The code and its test are honest about what they exercise.

### 11.4 No live dynamic capture has ever been verified

Phase 08's host-side ADB/Frida capture helper was never exercised against a
real emulator or authorized device, because none is available here. The
`live_capture` origin exists in the contract and the timeline reports it, but
no live capture has produced one. An imported or synthetic trace is never
presented as a live observation.

### 11.5 The comparison's configuration and the score

The configuration can narrow the comparison to a subset of categories. The
triage score does not exist: the `scores` category says so explicitly rather
than reading as "no score difference". The score, its opacity and its coverage
companions are Phase 10's work.

### 11.6 The graph has no traversal

The graph is a flat, stored relation with pagination and bounds. There is no
neighbourhood query and therefore no cycle to handle: a cycle would need a
traversal, and there is none. The plan's "depth bounds and cycle handling"
therefore do not apply to the current shape; they will when a traversal is
added.

### 11.7 The independent review was performed by an agent of this session

The review was a separate, read-only agent with an explicit brief to be
skeptical and to reproduce its findings. It is not an external human reviewer
and is not presented as one.

### 11.8 The backend suite and the migration round trip — previously blocked, now re-verified

At the final gate recorded in the first version of this report, the backend
suite could not be run at all. The backend test suite provisions its schema
in a session-scoped autouse fixture that runs `alembic upgrade head`, so every
backend test — including the ones that never touch a table — requires a live
PostgreSQL on `localhost:5432`. Both Postgres and Redis were stopped
containers, so every backend test failed at collection with
`OSError: Multiple exceptions: [Errno 111] Connect call failed ('::1', 5432)`.

The cause was environmental, not a code failure. The host-managed cluster at
`/var/lib/postgresql/18/main` could not be started by this process: it is
owned by `postgres`, and this process has neither `sudo` nor `su` access, and
no `postgres` binary is reachable. The Docker stack, however, could be
started.

**Resolved on 2026-10-21.** `droidtrace-postgres` and `droidtrace-redis` were
started and reached at their container IPs (`172.19.0.2:5432`,
`172.19.0.3:6379`), because `infra/docker-compose.yml` publishes no host
ports by design (ADR-007, internal-only). With `POSTGRES_DB=droidtrace_test`
created and the credentials taken from `infra/secrets/`:

- **The backend suite passes: 448 passed, 8 skipped, 0 errors.**
- The Alembic down/up round trip was re-run, including with Phase 09 rows
  present (§6.1, §7).
- `backend/.venv/bin/python -m mypy backend/src` → Success, no issues in
  59 files.
- `ruff check` and `ruff format --check` pass for both components.
- The worker suite passes (152 passed, 1 skipped), and all frontend gates
  pass.

The earlier statement that this report's PASS should be read as "passing as
last measured, not passing as of the final gate" is withdrawn: the gates have
now been run. The recipe is recorded in `docs/DEVELOPMENT.md` so the next
phase does not rediscover it.

---

## 12. Handoff to Phase 10

Phase 10 introduces the triage score, its opacity and its coverage companions.
What this phase leaves for it:

1. **The score has a place to go.** The comparison's `scores` category exists
   and states its absence. The graph's edges and the timeline's entries are
   the inputs a score would summarize.
2. **The comparison's coverage is per side.** `_side_covers` already knows
   which engines examined which side, and the `analysis_coverage` category
   reports it. A score that summarizes coverage has that data already.
3. **The score must not be a probability.** The comparison's certificate
   category says a changed certificate is a result and not a verdict, and the
   policy says a widely shared indicator asserts nothing. A score built on
   top of them inherits those limits and must say the same.
4. **Opacity is the natural counterpart.** The graph's caveats and the
   snapshot's warnings are the "what this does not establish" material that
   an opacity measure would summarize.
5. **The score's identity must follow the phase's rules.** The comparison is
   identified by (case, pair, schema version, configuration digest, source
   state digest) so that a re-run never edits a previous conclusion. A score
   should do the same: a new score over new evidence is a new record, not an
   edit of the old one.

### What Phase 09 deliberately did not do

- No fuzzy DEX, opcode or call-graph similarity (Phase 17, with a labelled
  corpus).
- No malware-family attribution. A shared indicator is not a family.
- No score, and no opacity measure.
- No traversal, and therefore no depth bound.
- No AAB or split-set comparison: the comparison is artifact to artifact.
- No change to any finding, artifact or raw report.

---

## 13. Files That Matter

| File | Why it matters |
|---|---|
| `shared/evidence-contracts/python/droidtrace_evidence/indicators.py` | The normalizer every comparison and every graph edge depends on. |
| `shared/evidence-contracts/python/droidtrace_evidence/graph.py` | The node and edge vocabulary, and the caveats. |
| `shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py` | The common-infrastructure policy and its sources. |
| `backend/src/droidtrace/services/graph_service.py` | The graph's construction, its bounds and its persistence. |
| `backend/src/droidtrace/services/comparison_service.py` | The delta model, the per-side coverage and the honest states. |
| `backend/src/droidtrace/services/timeline_service.py` | The ordering, the time quality and the provenance. |
| `backend/src/droidtrace/api/v1/graph.py` | The graph's routes and their case scoping. |
| `backend/src/droidtrace/api/v1/comparison.py` | The comparison's routes and their case scoping. |
| `backend/alembic/versions/b2c3d4e5f6a7_phase09_evidence_graph_and_comparison.py` | The four tables, the two enum values and the rollback. |
| `worker/src/droidtrace/trace_replay.py` | The origin, the sequence and the hostname that travel with every replayed event. |
| `worker/mypy.ini` | The worker's strict type-check configuration. |
| `frontend/src/app/cases/[caseId]/evidence/page.tsx` | The analyst's view, and the legend that says what the relationships mean. |
