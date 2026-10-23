# ADR-013: The triage priority, the analysis opacity and the analysis coverage are three separate values

- **Status:** Accepted
- **Date:** 2026-10-21
- **Phase:** 10 (Explainable Triage Score, Opacity and Coverage)
- **Relates to:** ADR-005 (evidence contract), ADR-010 (AI grounding), AGENTS.md §1.4 (honest state representation)

## Context

DroidTrace produces normalized findings. An analyst opening a case needs to
know three things, and they are not the same thing:

1. **Which findings deserve attention first.** The project has always
   planned a "triage score" for this, and the schema has carried an
   `analysis_runs.score` column since Phase 01.
2. **How much of the artifact could not be seen.** A packed application, an
   application whose certificate chain could not be read, an application
   whose DEX was only partially parsed.
3. **What the analysis actually inspected.** Which modules were intended,
   which ran, which failed, and why.

It is tempting to fold these into one number — "this is 87% suspicious" —
and the Phase 09 report already showed how that goes wrong: a *coverage*
question was being answered with a *score*, and a "clean" result was being
implied by a module that never ran.

There is a second, sharper reason to keep them apart. The rules of this
project (AGENTS.md §1.4, §9) forbid representing a triage score as a
calibrated malware probability. A single number that mixed "the evidence is
severe" with "the analysis could not see" would be exactly that kind of
unfounded claim: it would be impossible to say what the number means, and
therefore impossible to say that it does not mean that.

## Decision

DroidTrace produces **three separate values**, stored separately, returned
together and named separately. They are never summed, never substituted for
one another, and never presented as one score.

### 1. The triage priority

A bounded (0–100) operational ranking of the *supported evidence*, computed
by a deterministic, versioned policy from the **grouped** findings of one
analysis run.

- It is a *priority*: it answers "which supported evidence warrants analyst
  attention first under this policy".
- It is **not** a probability of malware, and the policy that produces it
  carries the sentence that says so on every result.
- The weights and bands are **provisional**. No labelled corpus exists in
  this project, so no accuracy, precision, recall or calibration claim is
  made, and the policy refuses to load a text that asserts one.
- The score is a **product of documented factors**, not a free-floating
  number: severity weight, evidence-strength factor, confidence factor,
  classification factor, corroboration factor, suppression factor, and a
  per-group cap. Every contribution records which factors applied and why.
- A score is an **identity**: (analysis run, policy digest, input digest).
  Recomputing under the same policy over the same evidence returns the same
  result; a changed policy or changed evidence produces a *new* result and
  never rewrites the old one.

### 2. The analysis opacity

The extent to which the artifact's behaviour **could not be observed**, with
its two causes kept apart:

- **concealment** — the artifact resisted inspection (packed, protected,
  obfuscated, built to frustrate analysis),
- **analysis limits** — the analysis could not inspect it (a module failed,
  was skipped, was partially completed, or the input was not supported).

The two are never multiplied or added: there is no evidence that they are
independent, and inventing that independence would be a fabricated
calculation. The reported value is the **larger** of the two, and both are
reported separately so a reader can always see which one it was.

**Opacity never feeds the triage priority.** A concealed artifact does not
get a higher priority, and an unexamined artifact does not get a lower one.
They are gaps in what DroidTrace could see, and neither of them is evidence
of malice.

### 3. The analysis coverage

A **matrix**, not a number: one row per intended analysis module, with the
state it reached (`succeeded`, `partial`, `failed`, `skipped`,
`not_applicable`, `not_started`) and the reason.

A module that completed and found nothing is **not** the same as a module
that never ran, and the matrix never conflates them. The engines that are
part of the plan but are not integrated in this release are listed as
`not_integrated_engines`, so the surface they would have covered is visibly
unknown rather than quietly absent.

## Consequences

**Positive.**

- A reader can always tell *why* a case looks the way it does: the score
  says what the evidence says, the opacity says what could not be seen, and
  the coverage says why.
- An incomplete analysis changes the *reading* of the score rather than the
  score itself, and the change is visible in the coverage matrix.
- The three values can evolve independently: a new scoring policy does not
  invalidate a coverage matrix, and a new engine does not invalidate a
  stored score.

**Negative.**

- Three numbers cost more to read than one. The API and the analyst view
  therefore always return them together, each with the interpretation and
  the limitations that keep it from being read as something else.
- A gap in the analysis now *shows up* as a gap. A project that wanted a
  reassuring single number will find the coverage matrix refusing to
  provide one. That is the point.

**Neutral.**

- `analysis_runs.score`, `.opacity` and `.coverage` keep their place as a
  *pointer* to the most recent computation. The history lives in the three
  tables, which are never rewritten.

## Alternatives rejected

- **One combined "risk" number.** Rejected: it cannot be explained, and it
  is indistinguishable from a probability claim.
- **Folding the opacity into the score as a penalty.** Rejected: it would
  make a *failure of our tooling* look like a finding about the
  application, and it would let a failed analysis raise a score.
- **Folding the coverage into the score as a discount.** Rejected for the
  same reason, and it would make the score depend on how many engines an
  operator happened to request.
- **Letting an AI brief recompute or adjust the score.** Rejected by
  ADR-010 and enforced in the computation: an AI-classified observation
  never contributes to a severity, a strength, a confidence or a
  corroboration, and a group that carries only AI interpretations is
  refused outright.
