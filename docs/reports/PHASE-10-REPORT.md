# Phase 10: Explainable Triage Score, Analysis Opacity and Analysis Coverage

**Status:** PASS (with the two recorded limitations of §11.1 and §11.2)
**Date:** 2026-10-21
**Plan:** `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-10-SCORING_OPACITY_COVERAGE.md`
**ADR:** [ADR-013](../decisions/ADR-013-triage-priority-opacity-and-coverage.md)
**Analyst guide:** [`docs/analysis-surface.md`](../analysis-surface.md)

---

## 1. Executive summary

Phase 10 adds the three outputs the project rules have required since
Phase 01 and that Phase 09 explicitly left as placeholders:

| Output | What it answers | Range | Stored in |
|---|---|---|---|
| **Triage priority** | which supported evidence warrants attention first | 0–100 | `triage_scores`, `score_contributions` |
| **Analysis opacity** | how much of the artifact's behaviour could not be observed | 0–100 | `opacity_results` |
| **Analysis coverage** | which analysis modules were intended and what each did | a matrix | `coverage_results` |

They are three separate values, stored separately, returned together and
named separately. They are never summed, never substituted for one another,
and none of them is a probability of malware (ADR-013).

The phase produced:

- a **versioned, digest-identified scoring policy** in the shared evidence
  contract, with the arithmetic beside it, so a score can be reproduced from
  a policy digest and the same evidence by anybody holding the contract;
- a **backend service** that computes the three from the persisted records
  and stores them as **immutable** rows whose identity is (analysis run,
  policy digest, input digest);
- a **case-scoped API** and an **analyst view** that render the three
  values with the interpretation and the limitations that keep them from
  being read as something else;
- the **Phase 09 comparison** now reads the stored score instead of
  reporting that no score exists;
- **185 new tests** across the contract, the service, the API and the
  frontend, including 30 that are named after the findings of the two
  independent reviews this phase went through.

The two independent reviews are part of the record, not a footnote: the
first returned **FAIL** with 8 honesty findings and 17 code findings, the
second returned **PASS WITH FINDINGS** with 8 more. All of them were
fixed, and every fix has a named regression test.

---

## 2. Source and substitution notice

| Document | Status |
|---|---|
| `DroidTrace_PS02_Master_Dossier_v5.md` | **not present in the repository**; the v4 dossier and the v5 addendum were used, as in Phase 09 |
| `DroidTrace_Feature_Reuse_and_Technology_Research_2026-10-20.md` | **not present in the repository**; the repository's own `shared/static-rules` catalogue and the Phase 04–09 deliverables were used instead |
| `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-10-SCORING_OPACITY_COVERAGE.md` | present and used as the controlling plan |
| `AGENTS.md` | present and used as the controlling rule set |

No requirement was invented from an absent source. Where the plan's
execution instruction 9 asks for thresholds to be evaluated "on a labelled
validation corpus when available", the honest answer is recorded in §11.1:
**no such corpus exists in this repository**, the thresholds are
provisional, and no accuracy or calibration claim is made.

---

## 3. What was built

### Slice A — The versioned scoring policy and the arithmetic

`shared/evidence-contracts/python/droidtrace_evidence/scoring_policy.py`
defines the policy as **data**: severity weights, evidence-strength
factors, the confidence map, the corroboration rules, the evidence
requirements, the caps, the suppression rules and the priority bands. A
policy is an **identity**: a stable SHA-256 digest over a canonical
serialization, recorded on every score.

Three rules are enforced at load time, because each of them is a way a
score could become dishonest:

- **Unknown is never silently extreme.** Every fallback (an unreported
  severity, an unreported confidence, an unknown evidence strength) sits
  between the minimum and the maximum, and a contribution that used one
  says which.
- **Corroboration is closed by default.** An operator must name the engine
  pairs they have established to be independent; the shipped policy names
  none, so no bonus is ever granted by default.
- **No label may assert a calibrated prediction.** The interpretation, the
  limitations and every band meaning are checked **clause by clause**: a
  disclaimer in one clause does not license a claim in the next.

`scoring.py` holds the arithmetic. A group of findings contributes the
product of the documented factors, capped, explained, and the total is the
sum of the contributions that survived. The computation is a pure function
of the policy and the input: it does not read the clock, the environment
or the database.

### Slice B — The three outputs' semantics

`coverage.py` models the coverage matrix and `opacity.py` the opacity.
Both live in the contract, for the same reason the scoring arithmetic does:
a result computed from records is reproducible by anybody holding the
contract, and the service that loads the records cannot quietly change the
arithmetic.

The opacity keeps its two causes apart — **concealment** (the artifact
resisted inspection) and **analysis limit** (the analysis could not inspect
it) — and reports the larger of the two rather than combining them. There
is no evidence that the two are independent, and inventing that
independence would be a fabricated calculation.

### Slice C — The persistence

Four tables, created by migration `c3d4e5f6a7b8`:

| Table | Holds | Identity |
|---|---|---|
| `triage_scores` | the score, the band, the policy, the counters, the fallbacks, the warnings | (analysis run, policy digest, input digest) |
| `score_contributions` | one row per group: the rule, the findings, the factors, the caps, the explanation | (score, contribution id) |
| `opacity_results` | the value, its two components, the signals, the state | (analysis run, schema version, input digest) |
| `coverage_results` | the matrix, the gaps, the reasons, the not-integrated list | (analysis run, schema version, input digest) |

No table copies a finding payload. They name the findings, the groups and
the engine runs that hold the evidence.

**The input digest covers content, not identity.** This was the first
review's most serious finding and it is worth stating plainly: a digest
over the *row ids* of the inputs returns a stored result for a question
that no longer has the same answer. The digests therefore cover the
finding's severity, strength, classification, confidence, category, native
values, normalizer version and evidence, and the engine run's outcome,
status, versions, coverage, errors and skip reasons.

### Slice D — The service

`backend/src/droidtrace/services/scoring_service.py` loads the persisted
records, computes the three outputs and stores them.

- **One rule groups everything.** Every finding is bucketed by the evidence
  contract's own group key, and the persisted groups contribute only the
  *kind* of a group. The score therefore does not depend on whether the
  grouping was persisted, and the same issue cannot be counted twice.
- **A malformed row costs that row, not the analysis.** A finding that
  violates the contract is refused, named in the warnings, and every other
  group is still scored.
- **The run keeps a pointer.** `analysis_runs.score`, `.opacity` and
  `.coverage` hold the most recent computation; the history lives in the
  three tables, which are never rewritten.

### Slice E — The API and the analyst view

`GET /api/v1/scoring/cases/{case_id}` returns the three values; `POST
/api/v1/scoring/cases/{case_id}/compute` computes and stores them;
`GET /api/v1/scoring/cases/{case_id}/scores/{id}/contributions` returns
the contributions with their explanations, in a
`{total, limit, offset, truncated, items}` envelope so that a page is never
mistaken for the whole list.

Every route is scoped to one case and a caller must name the case a record
is expected to live in: an id alone is not an authority, and a record of
another case is reported as **not found** rather than leaked.

The frontend renders the three values in an "Analysis surface" card, each
with its interpretation and its limitations, and lists what the priority is
made of. A case with no computed surface says so — "a priority that has
not been computed is not a priority of zero".

### Slice F — The Phase 09 comparison

The comparison's `scores` category read *"the score is introduced in Phase
10, and this comparison does not invent one"*. It now reads the stored
Phase 10 score:

- two scores under **one** policy are compared (unchanged / changed),
- two scores under **different** policies are reported as **unsupported**,
  because their difference is a difference between policies and not between
  the artifacts,
- a score on one side only is **incomplete**, and a missing score is never
  a score of zero.

---

## 4. Files changed

### Shared contract (source of truth, published to both components)

| File | Change |
|---|---|
| `droidtrace_evidence/scoring_policy.py` | **new** — the versioned policy, its digest, its validation, the calibration-claim guard |
| `droidtrace_evidence/scoring.py` | **new** — the deterministic computation, the contribution model, the states and the exclusion reasons |
| `droidtrace_evidence/coverage.py` | **new** — the coverage matrix model and computation |
| `droidtrace_evidence/opacity.py` | **new** — the opacity model and computation |
| `droidtrace_evidence/capabilities.py` | `PLANNED_ENGINES` — the engines of the plan that are not integrated, in one place |
| `droidtrace_evidence/__init__.py`, `schema.py` | the new models are exported and published in the JSON Schema |

### Backend

| File | Change |
|---|---|
| `src/droidtrace/services/scoring_service.py` | **new** — loads, computes, stores; the three outputs |
| `src/droidtrace/api/v1/scoring.py` | **new** — the case-scoped routes and the response models |
| `src/droidtrace/db/models.py` | the four new tables; the three new audit actions |
| `src/droidtrace/services/comparison_service.py` | the `scores` category reads the stored score |
| `src/droidtrace/main.py` | the scoring router is registered |
| `alembic/versions/c3d4e5f6a7b8_phase10_scoring_opacity_coverage.py` | **new** — the migration and its rollback |
| `tests/test_scoring_policy.py` | **new** — 59 tests |
| `tests/test_scoring_computation.py` | **new** — 60 tests |
| `tests/test_coverage_opacity.py` | **new** — 23 tests |
| `tests/test_scoring_service.py` | **new** — 31 tests |
| `tests/test_scoring_api.py` | **new** — 12 tests |
| `tests/test_comparison_service.py` | the scores category's tests replaced by the new behaviour |

### Worker

| File | Change |
|---|---|
| `tests/test_engine_plan.py` | **new** — the registry is checked against the shared plan |
| `src/droidtrace_evidence/*` | the published contract (generated) |

### Frontend

| File | Change |
|---|---|
| `src/lib/evidence-api.ts` | the typed client for the three outputs and the contributions |
| `src/app/cases/[caseId]/evidence/page.tsx` | the "Analysis surface" card and the contributions |
| `src/app/cases/[caseId]/evidence/page.test.tsx` | 4 new tests |

### Documentation

| File | Change |
|---|---|
| `docs/decisions/ADR-013-*.md` | **new** — the three-output decision |
| `docs/analysis-surface.md` | **new** — the analyst explanation and limitations |
| `docs/architecture/PHASE-10_*.md` | **new** — the architecture of the phase |
| `docs/reports/PHASE-10-REPORT.md` | **new** — this report |
| `docs/FEATURE_STATUS.md` | Phase 10's four features updated |

---

## 5. Contracts changed

| Contract | Change | Compatibility |
|---|---|---|
| `EVIDENCE_CONTRACT_VERSION` | **unchanged** (1.0) | the shape of a normalized finding did not change |
| `NORMALIZER_VERSION` | **unchanged** (1.0.0) | the mapping from a raw report did not change |
| The published JSON Schema | gains `ScoringPolicy`, `ScoreResult`, `CoverageResult`, `OpacityResult` | additive; the normalized-finding schema is untouched |
| `droidtrace_evidence.__init__` | the new models are exported | additive |
| The API | new routes under `/api/v1/scoring`; the comparison's `scores` category changes its states | additive except for the comparison category, whose states changed from `unsupported` to `not_analyzed` / `incomplete` / `changed` — a client that read the old `unsupported` as "no score yet" must be updated |

---

## 6. Verification run — the actual commands and their actual results

All commands were run from the repository root, with the database and the
queue in their Docker containers:

```bash
export POSTGRES_HOST=172.19.0.2 POSTGRES_PORT=5432 \
       POSTGRES_USER=droidtrace POSTGRES_PASSWORD=droidtrace123 \
       POSTGRES_DB=droidtrace_test \
       REDIS_HOST=172.19.0.3 REDIS_PORT=6379 \
       REDIS_PASSWORD="$(cat infra/secrets/redis_password.txt)" \
       ARTIFACT_STORE_TYPE=local
```

| # | Command | Result |
|---|---|---|
| 1 | `backend/.venv/bin/python -m pytest tests/ -q` (backend) | **626 passed, 8 skipped** — the 8 skips are `test_object_store_live.py`, which needs live S3 credentials |
| 2 | `worker/.venv/bin/python -m pytest tests/ -q` (worker) | **155 passed, 1 skipped** — the skip needs a live engine |
| 3 | `cd frontend && npm run test` | **12 passed** (2 files) |
| 4 | `cd frontend && npm run typecheck` | no output — clean |
| 5 | `cd frontend && npm run lint` | no warnings or errors |
| 6 | `npx prettier --check "src/**/*.{ts,tsx}"` | all files use the Prettier style |
| 7 | `backend/.venv/bin/ruff check backend/src backend/tests shared/evidence-contracts/python worker/src worker/tests` | all checks passed |
| 8 | `backend/.venv/bin/ruff format --check …` | 191 files already formatted |
| 9 | `backend/.venv/bin/mypy backend/src` | no issues in 65 source files |
| 10 | `backend/.venv/bin/python scripts/generate_evidence_contract.py --check` | the copies are in sync |
| 11 | `alembic downgrade b2c3d4e5f6a7` → `alembic upgrade head` | clean, both ways; `alembic current` → `c3d4e5f6a7b8 (head)` |
| 12 | The worker's strict `mypy` | **not run** — it carries the 30 pre-existing Phase 04–08 errors recorded in `docs/FEATURE_STATUS.md`; this phase added no worker source |

**Not run, and why:** a live analysis against a real APK (no APK and no
engine binaries in this environment); the live S3/MinIO store (no
credentials); the worker's strict type check (pre-existing debt).

---

## 7. The migration and its rollback

`c3d4e5f6a7b8` creates the four tables and adds three audit actions. The
rollback drops the tables and rebuilds the `auditaction` enum, because
PostgreSQL cannot remove an enum value.

The rebuild deletes the audit rows that carry this revision's actions —
they cannot be cast back to the earlier type — and it **reports how many
rows it removed**, because an audit trail that loses rows silently is not
an audit trail:

```
phase 10 rollback: removed 1 row(s) from "audit_events" whose "action" was SCORE_COMPUTE
```

The downgrade was exercised with data present and with an empty database;
both were clean.

---

## 8. Security, privacy and forensic implications

### 8.1 Evidence integrity

Nothing in this phase writes to the evidence. The score, the opacity and
the coverage are **derived** records: they name the findings, the groups
and the engine runs that hold the evidence, and they never copy a finding's
payload. A score table is not a second copy of the raw report.

### 8.2 No network egress

Nothing in this phase opens a socket. The scoring is a pure computation
over rows that are already in the database, and the policy is a document
in the repository. There is no threat-intelligence lookup, no model call
and no external calibration data.

### 8.3 Provenance

Every score records the policy that gave it its meaning (`policy_name`,
`policy_version`, `policy_digest`), the versions it was computed under
(`policy_schema_version`, `service_version`, `evidence_schema_version`,
`normalizer_version`) and the digest of the evidence it was computed from
(`input_digest`). A score can therefore always be read back under the
policy that produced it, and a recomputation can be compared with it.

### 8.4 Authorization and case scoping

Every route is scoped to one case, and a caller must name the case a
record is expected to live in. A record of another case is reported as
**not found**, not as "forbidden", so the response does not confirm that
the id exists somewhere else in the deployment.

### 8.5 Error and absence states

- A case whose surface has never been computed returns three **nulls**, not
  three zeroes: "not computed" and "computed as zero" are different
  statements.
- A module that did not complete is a **gap** with a reason. A module that
  completed and found nothing is **not** a gap.
- A score from an analysis in which no module completed carries a warning
  that says the score rests on the findings recorded before the failure, or
  on nothing at all.
- A malformed finding row is **refused and named**, and the rest of the
  analysis is still scored.

### 8.6 AI grounding

ADR-010 is enforced in the arithmetic, not only in the prose: an
AI-classified observation never contributes to a severity, a strength, a
confidence or a corroboration, and it is not listed among the findings
that support a contribution. A group that carries only AI interpretations
is refused outright.

### 8.7 Secrets, logging and data classification

No secret is read, logged or stored by this phase. The audit events record
identifiers, counts and digests. The new data is **C2-INTERNAL** — derived
analysis of a case's own evidence — and it inherits the case's retention
and deletion, because every new table cascades from `cases.id`.

---

## 9. The independent reviews

The phase went through **two** independent reviews, both performed by a
fresh read-only agent that was told to execute the code rather than reason
about it, and both of which are part of the record.

### 9.1 The first review — FAIL

The first review returned **FAIL** and reported **8 honesty findings and
17 code findings**, including:

| Finding | What it was |
|---|---|
| H1/H2 | the stored coverage and score were keyed on row identities, so a changed engine outcome or a changed severity returned the **stale** result — a failed engine was still reported as "never started" |
| D1 | a truncated contribution kept its amount and its `included` state while not being summed, so the stored explanation did not reconcile with the stored score |
| D2 | the persisted-group path and the ungrouped path used two different keys, so the same issue could be scored **twice** |
| D3 | an AI-classified finding could raise the severity of a group that also held a real observation |
| D4 | an `engine`-scoped suppression applied or not depending on which fingerprint sorted first |
| D5 | one malformed finding row aborted the whole request with a 500 |
| D6 | two findings sharing a fingerprint made the score depend on the physical row order (`VACUUM FULL` changed it) |
| H3–H8 | the total cap was applied silently; the opacity reported 100.0 while claiming to report no number; the top band asserted a corroboration the default policy never grants; the "elevated" band asserted an unmeasured population fact; the calibration guard was a whole-text check that a single disclaimer defeated; a score from an analysis that ran nothing carried no warning |

Every one was fixed, and every fix has a **named regression test** in the
suite. The reviewer verified this by *reintroducing* each defect in a copy
of the source and running the repository's own tests: **10 of 10
reintroductions were caught**.

### 9.2 The second review — PASS WITH FINDINGS

The second review confirmed that the nine claimed fixes were present and
behaving as claimed, and found **8 further defects**, of which three were
honesty defects and one was an ADR-010 leak:

| Finding | What it was | Fix |
|---|---|---|
| N1 | an AI-classified member still reached the **corroboration** bonus, multiplying a canonical score by 1.5 | the corroboration is counted over the members that contributed |
| N2 | the score's identity did not cover the coverage, so its warning went stale | the coverage digest is folded into the score digest |
| N3 | the score's identity did not cover the content it stored (`category`, native values, the evidence) | the digest covers them now |
| N4 | a scored contribution could list **no** evidence reference: the service computed the right set and threw it away | the evidence references travel with the finding |
| N5 | the "nothing was produced" warning asserted a score of `0.0` that was not `0.0` | the sentence is built from the result |
| N6 | the opacity's indeterminate warning claimed that *none* of the artifact could be observed when half was | a partially completed module is not an indeterminate analysis |
| N7 | a module that does not apply counted as unobserved, so a fully measured analysis reported itself half-covered | a not-applicable module is not part of the denominator |
| N9 | the truncation cap kept the alphabetically-first groups rather than the most relevant ones | the groups that contribute most are kept |
| N10/N11 | a dead parameter, a dead local, and a race on the unique constraint that returned a 500 | removed; the stores use a savepoint and re-read the winner's row |

The reviewer also noted the **test gaps** its findings exposed, and the
seven regression tests it asked for are in the suite.

### 9.3 What the reviews could not verify

Both reviewers recorded the same limits: no real engine ran, so every
finding was produced from synthetic rows that mirror the persisted schema;
the live object store was not exercised; the concurrency finding (N11) was
derived from the code path rather than from an executed race; and the
worker↔backend end-to-end correlation of a real analysis was not
exercised.

---

## 10. Exit gate

The plan's acceptance checklist, with the evidence for each item.

| # | Item | Verdict | Evidence |
|---|---|---|---|
| 1 | Fixed inputs/config produce deterministic score and explanation | **pass** | `test_the_same_input_produces_the_same_score`, `..._explanation`, `test_the_order_of_the_groups_does_not_change_the_score`, `test_the_order_of_the_members_within_a_group_does_not_change_the_score`; the reviewer's `VACUUM FULL findings` probe produced an identical score |
| 2 | Duplicate underlying evidence does not inflate the score | **pass** | `test_the_same_finding_twice_does_not_inflate_the_score`, `test_the_same_issue_is_not_scored_twice`, `test_two_engines_reporting_the_same_issue_contribute_once`; the reviewer's probe of the persisted-group + ungrouped path produced one contribution |
| 3 | Opacity, score and coverage are separate, independently interpretable values | **pass** | `test_opacity_never_changes_the_triage_priority`, `test_the_three_outputs_are_stored_separately`; the three are stored in three tables and returned as three named objects |
| 4 | Every contribution traces to evidence/rule/version/config | **pass** | `test_every_contribution_traces_to_its_rule_and_its_evidence`, `test_a_contribution_traces_to_the_evidence_items_of_its_findings`; each contribution names the rule, the findings, the versions, the policy digest and the raw reports |
| 5 | No label says "probability of malware" or implies calibrated prediction without supporting data | **pass** | the policy refuses a text that asserts one (`test_a_disclaimer_in_one_sentence_does_not_license_a_claim_in_the_next`); every band, interpretation and limitation was audited in both reviews; the reviewer's honesty audit found no such label |
| 6 | Failed/skipped engines are represented as coverage gaps, not a score of zero or a clean state | **pass** | `test_a_failed_module_is_a_coverage_gap_and_not_a_clean_result`, `test_a_module_that_completed_and_found_nothing_is_reported_as_succeeded`, `test_an_analysis_that_ran_nothing_says_so_on_the_score` |

**Deliverables of the plan's §4:**

| Deliverable | Verdict | Where |
|---|---|---|
| Scoring service and versioned configuration schema | **pass** | `scoring_policy.py`, `scoring.py`, `scoring_service.py` |
| Opacity service and coverage matrix | **pass** | `opacity.py`, `coverage.py`, `scoring_service.py` |
| Score-contribution API/data model | **pass** | `score_contributions`, `api/v1/scoring.py` |
| Deterministic/property/regression tests | **pass** | 185 Phase 10 tests (59 + 60 + 23 + 31 + 12), of which 30 are named after the review findings |
| Analyst explanation and limitation documentation | **pass** | `docs/analysis-surface.md` |

**The plan's execution instructions 1–10** are all discharged; instruction
9 (evaluate the thresholds on a labelled corpus) is discharged as *not
available* and is recorded in §11.1.

---

## 11. Known limitations, honest states and pre-existing defects

### 11.1 There is no labelled corpus, so the thresholds are provisional

No labelled corpus of benign and malicious applications exists in this
repository, so the weights and the bands have **not** been evaluated. No
accuracy, precision, recall, detection rate or calibrated-probability claim
is made for the triage priority, and the policy's own limitations text says
so on every result.

The only *instrumented* evidence that the policy is honest about itself is
the calibration-claim guard: a policy that asserts a measured property is
refused at load time.

The thresholds are operational defaults chosen for their ordering, not for
their calibration. **Any future use of this score to rank cases against
each other should be re-examined once a corpus exists.**

### 11.2 Three concealment dimensions are not measurable in this release

Archive readability, split presence and bytecode availability are named by
the plan as opacity signals. **No integrated engine reports them**, so no
signal is invented for them: they are listed in the opacity's limitations
text. The concealment component is therefore built from the concealment
traits the APKiD integration does report (packer, protector, obfuscator,
anti-analysis).

### 11.3 Corroboration is closed by default, and that is deliberate

The shipped policy declares no independent engine pairs, so **no
corroboration bonus is ever granted**. Two engines that share a signature
library are one source wearing two names, and DroidTrace cannot tell the
difference on its own. An operator who has established independence may
declare it; the declaration is part of the policy, and therefore part of
the policy digest.

### 11.4 The engines of the plan that are not integrated

`sca`, `certificates`, `evasion`, `droidtrace-static`, `zip_inventory`,
`nested_artifacts`, `entropy_analysis`, `packer_signals` and `elf_jni` are
part of the analysis plan and are **not integrated in this release**. They
are listed in every coverage matrix, so the surface they would have
covered is visibly unknown. The list lives in the shared contract and the
worker's registry is checked against it by `worker/tests/test_engine_plan.py`.

### 11.5 The worker's strict type check carries pre-existing debt

`mypy --config-file worker/mypy.ini worker/src` reports the 30 errors
recorded in `docs/FEATURE_STATUS.md` for Phases 04–08. This phase added no
worker source beyond the generated contract, and the worker's new test is
covered by the worker's own suite.

### 11.6 No live analysis has been verified

No APK has been analysed end to end in this environment: the engine
containers are not running and no sample is present. Every verification in
§6 used synthetic rows that mirror the persisted schema. The scoring path
is exercised against the real database, but the path from a real engine
report to a real score is unverified.

### 11.7 The score of a case is the one of its most recent run

`analysis_runs.score` and the `GET` route return the most recent
computation, whatever policy produced it. The full history is in the
tables, and a recomputation under a different policy never rewrites an
older result.

---

## 12. Handoff to Phase 11

Phase 11 is the API, workflow and access-control phase. What it inherits:

- **A stable, versioned score to expose.** The API of this phase is
  deliberately minimal: a case-scoped read, a compute, and the
  contributions. Phase 11's authentication model (ADR-006, currently
  *provisional*) will wrap these routes, and the case scoping they already
  enforce is the boundary it needs.
- **An immutable history to paginate.** The `triage_scores` table is keyed
  by identity, so a Phase 11 UI can show the score's history under one
  policy and under another without a migration.
- **Three named values to render.** The analyst view renders the three
  outputs side by side; Phase 11's workflow surfaces can reuse that card
  rather than inventing a new presentation of the same numbers.
- **Two open questions** that belong to Phase 11 rather than to this one:
  the authentication model itself (ADR-006 is *provisional*), and the
  decision about who may compute a score — the computation is deterministic
  and cheap, but it writes rows and audit events, so it is an action and
  not a read.
- **One dependency to keep in step.** The Phase 09 comparison now reads the
  stored score, so a score that is never computed leaves the comparison's
  `scores` category in the `not_analyzed` state. That is honest, and it is
  also a workflow gap: Phase 11 should decide whether comparing two
  artifacts computes their scores first.
