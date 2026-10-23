# The analysis surface: what DroidTrace's three numbers mean

This document is for the analyst who opens a case and sees three numbers.
It says what each one is, what it is not, and how to read them together.

The three values are defined in
[ADR-013](../decisions/ADR-013-triage-priority-opacity-and-coverage.md). The
implementation is in the shared evidence contract
(`droidtrace_evidence.scoring`, `droidtrace_evidence.coverage`,
`droidtrace_evidence.opacity`) and the backend service
(`droidtrace.services.scoring_service`).

---

## 1. The triage priority

> *"Which of the supported evidence should I look at first?"*

A bounded 0–100 ranking produced by a documented, deterministic policy from
the **grouped** findings of one analysis run.

### What it is not

- **It is not a probability that the application is malware.** No labelled
  corpus exists in this project, no calibration was performed, and the
  policy says so in the text that travels with every score.
- **It is not a risk score.** Nothing here is a likelihood.
- **It is not a verdict.** A high score says the supported evidence
  warrants attention sooner; a low score says it does not, which is *not*
  the same as the application being safe.

### How it is computed

Each **group** of findings — the evidence contract's own grouping, so two
engines reporting the same issue are one group — contributes:

```
severity weight × evidence-strength factor × confidence factor
  × classification factor × corroboration factor × suppression factor
```

and the total is the sum of the contributions that survived, bounded by the
policy's caps. Every factor is recorded on the contribution, together with a
sentence explaining it.

| Factor | What it does | Where it comes from |
|---|---|---|
| severity weight | 5 (info) … 85 (critical); 20 for an unreported severity | the policy |
| evidence-strength factor | 1.0 (confirmed) … 0.4 (weak); 0.5 for unknown | the policy |
| confidence factor | 0.6 … 1.0, mapped from the engine's own 0–1 confidence | the policy |
| classification factor | 1.0 observed, 1.0 inferred, 0.5 heuristic, 0 for an AI interpretation | the policy |
| corroboration factor | 1.0 by default; 1.5 for the first *declared-independent* engine pair | the policy, per pair |
| suppression factor | 1.0, or 0 / a smaller factor when a suppression rule matches | the policy's rules |

### The things that will not surprise you

- **A duplicate observation does not inflate the score.** The unit is the
  *group*, and a finding is identified by its fingerprint within its engine.
  Two engines that report the same thing are two observations — that is
  corroboration, not duplication — but they are still one contribution.
- **A missing severity is not a clean one.** An unreported severity uses the
  policy's documented `unknown` weight (20), which is neither the minimum
  nor the maximum, and the contribution says it used the fallback.
- **A missing confidence is not zero.** An engine that said nothing about
  its certainty is treated exactly like one that reported the bottom of the
  range.
- **An AI interpretation never contributes.** It cannot raise a severity, a
  strength, a confidence or a corroboration. A group that carries *only* an
  AI interpretation is refused outright and listed as not scored.
- **The engine's own score is never blended in.** It is reported beside the
  contribution as source-provided information.
- **A suppression never deletes anything.** The finding, its report and its
  evidence stay exactly where they were; only the number changes, and the
  rule that changed it is named.
- **A saturated score says so.** When the contributions exceed the policy's
  total cap, the score is bounded and the result carries a warning: a
  saturated score is a floor on the evidence, not a measure of it.
- **A truncated score says so too.** When more groups would contribute than
  the policy allows, the groups that contribute most are kept, the rest are
  listed as not scored, and the count is reported.

---

## 2. The analysis opacity

> *"How much of this artifact's behaviour could not be observed?"*

A 0–100 value with two causes kept apart:

| Component | Meaning |
|---|---|
| **concealment** | the artifact itself resisted inspection: packed, protected, obfuscated, built to frustrate analysis |
| **analysis limit** | the analysis could not inspect it: a module failed, was skipped, was partially completed, or the input was not supported |

The reported value is the **larger** of the two. They are never multiplied
or added, because there is no evidence that they are independent and
inventing that independence would be a fabricated calculation.

**Opacity is not a claim about the application.** A packed application is
not thereby malicious, and an application whose certificate chain could not
be read is not thereby suspicious. Opacity measures the size of the gap
between what the artifact does and what DroidTrace could see.

**Opacity never changes the triage priority.** A concealed artifact does not
get a higher priority, and an unexamined artifact does not get a lower one.

### What the state means

| State | Meaning |
|---|---|
| `measured` | every intended module completed |
| `limited` | some intended modules completed and some did not |
| `indeterminate` | nothing was inspected at all — the value says so, and the warning says what it does and does not mean |

---

## 3. The analysis coverage

> *"What did the analysis actually look at?"*

A **matrix**, one row per intended analysis module, with the state it
reached and the reason.

| State | What it means |
|---|---|
| `succeeded` | the module ran and reported — it may have found nothing |
| `partial` | the module ran but did not finish its work |
| `failed` | the module was supposed to run and did not |
| `skipped` | the module did not run: its tool was not available |
| `not_applicable` | the module does not apply to this artifact — nothing was analysed and nothing was found |
| `not_started` | the module was intended and never started |

**A module that completed and found nothing is not the same as a module
that never ran**, and the matrix never conflates them. The modules that are
part of the analysis plan but are not integrated in this release are listed
as `not_integrated_engines`: no analysis was performed for them, and the
surface they would have covered is simply unknown.

---

## 4. Reading the three together

| Situation | What it means |
|---|---|
| Score 0, coverage `measured` | the analysis looked and the supported evidence says nothing needs attention first. It is **not** a clean bill of health. |
| Score 0, coverage `indeterminate` | nothing was inspected. The score carries a warning that says so. Do not read the 0 as a result. |
| Score 80, coverage `limited` | the supported evidence is strong, but part of the artifact was never looked at. The score is a floor. |
| Score 20, opacity 60 | the artifact resists analysis. The score is low because the *evidence* is weak, not because the application is benign — the opacity says how much of it nobody could see. |
| Score 100 (saturated) | the evidence exceeds the scale. The warning says so. |

The rule underneath all of them: **an empty analysis is not a clean
analysis**, and a number without its coverage next to it is a number without
its meaning.

---

## 5. What this release does not do

These are the honest limits of the current implementation. They are stated
here so that nobody has to infer them from a number.

- **No calibration.** The weights and bands are operational defaults. They
  have not been evaluated against a labelled corpus of benign and malicious
  applications, and no accuracy, precision, recall or probability claim is
  made for them.
- **Corroboration is closed by default.** An operator has to name the pairs
  of engines they have established to be genuinely independent. The shipped
  policy names none, so no corroboration bonus is granted at all: two
  engines that share a signature library are one source wearing two names,
  and DroidTrace does not pretend otherwise.
- **Three concealment dimensions are not measurable yet.** Archive
  readability, split presence and bytecode availability are not reported by
  any integrated engine, so no signal is invented for them. They are
  listed in the opacity's limitations.
- **The "not integrated" list is the plan, not a promise.** `sca`,
  `certificates`, `evasion`, `droidtrace-static`, `zip_inventory`,
  `nested_artifacts`, `entropy_analysis`, `packer_signals` and `elf_jni`
  are part of the analysis plan and are not integrated in this release.
  Their surface is unknown, and the coverage matrix says so.
- **The scores are recomputed on request.** The score of a case is the one
  computed for its most recent analysis run. Recomputing under a changed
  policy produces a new result; the previous one is never rewritten.

---

## 6. Where to look when something looks wrong

| Question | Where the answer is |
|---|---|
| Why is this number what it is? | the contribution's `explanation` and its factors — `GET /api/v1/scoring/cases/{case}/scores/{id}/contributions` |
| Which policy produced it? | `policy_name`, `policy_version`, `policy_digest` on the score |
| Which evidence did it come from? | `supporting_finding_ids` and `evidence_references` on the contribution |
| What was guessed? | `applied_fallbacks` on the score |
| What could not be seen? | the opacity's `signals` and the coverage's `gaps` |
| What was not looked at? | the coverage's `modules` and `not_integrated_engines` |
| What was suppressed, and by whom? | the contribution's `suppression_source` — the rule, its reason, its policy and who raised it |
