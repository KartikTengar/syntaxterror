# Phase 10: Triage Priority, Analysis Opacity and Analysis Coverage

This document describes how the three outputs of Phase 10 are put together:
where the arithmetic lives, where the records live, and what guarantees the
whole thing makes. The analyst-facing description of the three values is in
[`docs/analysis-surface.md`](../analysis-surface.md); the decision that they
are three values is
[ADR-013](../decisions/ADR-013-triage-priority-opacity-and-coverage.md).

---

## 1. The shape of the phase

```
                    ┌──────────────────────────────────────────┐
                    │  shared/evidence-contracts/python        │
                    │                                          │
                    │  scoring_policy.py   the policy (data)   │
                    │  scoring.py          the arithmetic       │
                    │  coverage.py         the matrix          │
                    │  opacity.py          the gap              │
                    └───────────────────┬──────────────────────┘
                                        │ published (never hand-edited)
                    ┌───────────────────┴──────────────────────┐
                    │  backend/src/droidtrace_evidence/         │
                    └───────────────────┬──────────────────────┘
                                        │
   ┌────────────┐   ┌──────────────────┴──────────────────┐   ┌────────────┐
   │ persisted  │──▶│ services/scoring_service.py           │◀──│ the API    │
   │ evidence   │   │  load → group → compute → store        │   │ /scoring/* │
   └────────────┘   └──────────────────┬──────────────────┘   └────────────┘
                                       │
                    ┌──────────────────┴──────────────────┐
                    │  triage_scores + score_contributions   │
                    │  opacity_results                        │
                    │  coverage_results                       │
                    └─────────────────────────────────────────┘
```

**Why the arithmetic is in the contract and not in the service.** A score
is a *conclusion* about a set of evidence. If the arithmetic lived in the
backend only, a second implementation could produce a different number
from the same evidence and nothing would notice. Putting it in the shared
contract means the arithmetic has one definition, versioned with the
evidence it interprets, and a score can be reproduced by anybody holding
the contract — which is what makes the digest on the score meaningful.

**Why the service is separate.** The service does the three things the
contract must not do: it loads the records, it decides the *identity* of a
result (which evidence, which policy, which versions), and it writes the
result as an immutable row.

---

## 2. The policy

`scoring_policy.py` defines the policy as **data**: JSON with no
expressions, no code, no environment lookup and no import. A malformed
document is refused with an error that names the offending field rather
than silently replaced by a default, because a policy that silently changes
is worse than one that fails to load.

| Part | What it holds | Default |
|---|---|---|
| `severity_weights` | the operational weight of a normalized severity | info 5, low 15, medium 35, high 60, critical 85, **unknown 20** |
| `evidence_strength_factors` | how much a strength supports its own observation | confirmed 1.0, corroborated 1.0, single_source 0.7, weak 0.4, **unknown 0.5** |
| `confidence` | the bounded linear map from a reported confidence | 0.6 … 1.0, **unknown 0.6** |
| `corroboration` | which engine pairs are genuinely independent | **no pairs**, bonus 1.5, at most 2 pairs |
| `evidence_requirements` | which evidence may be scored at all | AI interpretations excluded, evidence reference required |
| `caps` | what bounds the score | group 60, total 100, 200 groups, 25 truncation markers |
| `suppressions` | the audited, reversible rules | none |
| `bands` | the five named bands | routine 0, elevated 20, priority 40, urgent 60, immediate 80 |

The **unknown** values are the interesting ones. An unreported severity
(20) is neither the minimum (5) nor the maximum (85): an engine that said
nothing is not a clean engine, and it is not a critical one either. The
same reasoning gives the unknown strength (0.5) and the unknown confidence
(0.6, exactly the bottom of the reported range).

### 2.1 The digest

`scoring_configuration_digest(policy)` is a SHA-256 over the canonical JSON
serialization of the policy and the schema version. Two policies that
differ in any value that can influence a score produce different digests,
so a stored score can never be silently reinterpreted by a later
configuration change.

The digest is recorded on the score, on the contribution's policy
reference, and in `analysis_runs.config_digests["scoring_policy"]`.

---

## 3. The computation

### 3.1 The unit is the group

A contribution is made by a **group** of findings, not by a row. The group
is the evidence contract's own grouping: the artifact digest and the
normalized issue key. Two engines that reported the same issue are one
group, and the group contributes once.

Inside a group, the *strongest* member decides each factor: a group that
one engine observed conclusively and another heuristically was observed
conclusively. The "strongest" order is the order of *how much the report
says*, and silence (`unknown`) is the weakest of all.

The engine's own values are kept strictly apart: `native_severity` and
`native_score` travel with the contribution as source-provided
information and are never blended into the priority.

### 3.2 The states

| State | Meaning |
|---|---|
| `included` | the contribution counted in full |
| `capped` | the group cap applied; the evidence stands |
| `suppressed` | a suppression rule excluded it; the evidence stands |
| `suppressed_de_emphasized` | a suppression rule discounted it |
| `not_scored` | the policy refused it, and the reason is recorded |

`not_scored` is a first-class value, not an absence. Its reason is one of
`suppressed_by_policy`, `classification_excluded`, `no_evidence_reference`,
`unsupported_severity`, `unsupported_strength`, `unsupported_classification`
or `group_truncated`.

### 3.3 The guarantees

- **Determinism.** The computation is a pure function of the policy and
  the input. Every intermediate value is rounded to six decimal places, so
  the same input summed in a different order cannot differ in the last
  bits, and the contributions are sorted by a stable key before they are
  summed.
- **Duplicate resistance.** Within a group, a finding is identified by its
  fingerprint *within its engine*. The same engine reporting the same
  thing twice is one observation; two engines reporting the same thing are
  two observations, and they are what corroboration counts.
- **Unknowns are visible.** A contribution computed from a fallback records
  which fallback it used, and the result lists them in
  `applied_fallbacks`.
- **AI never contributes.** An AI-classified observation is excluded from
  the members that decide the severity, the strength, the confidence and
  the corroboration. A group that carries only AI interpretations is
  refused outright.
- **Suppression never deletes.** The finding, its report and its evidence
  stay exactly where they were; only the number changes, and the rule that
  changed it — its id, its reason, its policy and who raised it — is
  recorded on the contribution.

---

## 4. The service

`backend/src/droidtrace/services/scoring_service.py`.

### 4.1 The identity of a result

Every stored result is keyed by an **input digest** over the *content* that
determines the answer:

| Result | Identity |
|---|---|
| the score | (analysis run, policy digest, digest of the findings' content **and** the coverage) |
| the coverage | (analysis run, schema version, digest of the engine runs' content) |
| the opacity | (analysis run, schema version, digest of the findings' content **and** the coverage) |

The digests cover the content rather than the row identities, because a
row identity does not change when the answer does: an engine run keeps its
id when its outcome changes, and a finding keeps its fingerprint when it is
re-normalized. A digest over identities returns a stored result for a
question that no longer has the same answer.

A recomputation over the same evidence under the same policy returns the
row that is already there; a changed policy or changed evidence produces a
**new** row, and the old one is never rewritten.

### 4.2 The grouping

All findings are bucketed by the contract's `group_key(sha256, issue_key)`.
The persisted `finding_groups` rows contribute only the *kind* of a group.
Two findings of the same issue therefore form one group whether or not the
grouping was persisted, and the score does not depend on the grouping
having been stored.

### 4.3 The refusals

| Refusal | What happens |
|---|---|
| a finding that violates the contract's shape | refused, named in the warnings, every other group still scored |
| a module that does not apply | excluded from the denominator of the completed share — it was never part of the surface |
| a module that ran without having been asked for | listed in the matrix and named in a warning |

### 4.4 The audit trail

Three audit actions are written: `score_compute`, `opacity_compute` and
`coverage_compute`. Each names the case, the actor, the result and the
digests.

---

## 5. The API

| Route | Method | What it does |
|---|---|---|
| `/api/v1/scoring/cases/{case_id}` | GET | the latest triage priority, opacity and coverage of a case |
| `/api/v1/scoring/cases/{case_id}/compute` | POST | computes and stores the surface of one analysis run |
| `/api/v1/scoring/cases/{case_id}/scores/{id}/contributions` | GET | the contributions, with their explanations, in a paged envelope |

Every route is scoped to one case, and the caller must name the case a
record is expected to live in. A record of another case is reported as
**not found**.

A case whose surface has never been computed returns three `null`s. The
response is deliberately a *surface* and not three separate numbers, so
that a client cannot render one of them without the others.

---

## 6. The frontend

The evidence page of a case carries an "Analysis surface" card:

- the **triage priority**, its band, the policy, the contribution count, the
  band's meaning, the interpretation and the limitations,
- the **analysis opacity**, its two components, its state and its warnings,
- the **analysis coverage**, the completed share, the state, one row per
  module with its state and its explanation, and the engines that were
  never run,
- **what the priority is made of**: one entry per contribution with its
  state, its amount, its exclusion reason, its explanation and the findings
  it came from.

A case with no computed surface says so in words, because "not computed"
and "computed as zero" are different statements and a client must be able
to tell them apart.

---

## 7. The comparison integration

The Phase 09 comparison's `scores` category reads the stored score:

| Situation | State |
|---|---|
| neither side has a score | `not_analyzed` — a missing score is not a score of zero |
| one side has a score | `incomplete` |
| two scores, one policy | `unchanged` or `changed` |
| two scores, different policies | `unsupported` — the difference is a difference between policies, not between the artifacts |

---

## 8. What would change the design

| Change | Consequence |
|---|---|
| a labelled corpus becomes available | the weights and the bands can be evaluated; until then they stay provisional and no accuracy claim may be made |
| an operator declares independent engine pairs | the corroboration factor becomes > 1; the declaration is part of the policy and therefore of the digest |
| the plan integrates more engines | the "not integrated" list shrinks; the coverage matrix grows a row per module |
| a concealment dimension becomes measurable | the opacity's concealment component gains a dimension; the version of the opacity model changes |
