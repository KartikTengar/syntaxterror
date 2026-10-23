# RESEARCH-CARD-008 — Research-Grade ML / Calibrated Scores

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Research-grade ML or calibrated scores, only if
  representative labelled data and evaluation methodology exist"; §3.3
- **Related:** ADR-009 (no accuracy claims without a fit-for-purpose
  corpus); Phase 5 scoring (the current deterministic scorer remains
  the product's scoring system — this card is a research experiment,
  not a replacement)

## 1. Problem statement

The plan's gate is precise: **only proceed if representative labelled
data and an evaluation methodology exist**. The deterministic scorer
(Phase 5) is a fixed-weight rubric; an ML scorer could, in principle,
produce a probability that a case is of interest. But a probability
label with no calibration study against a labelled corpus is a false-
confidence machine: analysts will read `0.87` as "87% likely
malicious", which the model was not trained to say. The question:
what would a calibrated, honest ML score actually claim, and what
evidence would support that claim?

## 2. User value

- If built and calibrated: a second, probabilistic signal beside the
  deterministic scorer, with explicit confidence intervals and a stated
  calibration curve (predicted 0.8 → observed fraction).
- If *not* built: the card's value is a documented decision that
  "calibrated ML scores are deferred because no labelled corpus exists"
  — which protects the product from a future engineer quietly adding
  a threshold-gate "suspicious" label with no evaluation.

## 3. Dependency graph

- **A labelled corpus:** cases with human labels of "interesting /
  not-interesting" for a *named* task (not "malicious" in the absolute
  sense — the task must be bounded, e.g. "this case contains a
  dynamically-loaded DEX of unknown provenance"). This corpus does not
  exist.
- An evaluation methodology: train/test split, cross-validation
  strategy, calibration metric (reliability diagram / Brier score),
  and a stated decision threshold with its operating point on the ROC.
  Not defined.
- A feature set: which DroidTrace artifacts (findings, scores,
  traces) are input to the model. The feature engineering itself is a
  design decision requiring the corpus before it's meaningful.

## 4. Evidence to be produced (if built)

Per model version: the training corpus digest, the feature list, the
calibration curve (not just AUC), the Brier score, the operating
point's precision/recall at the threshold, and a confusion matrix on
a held-out test set that was *never* used for tuning. The shipped
claim is "the model's 0.8 output corresponds to an observed
fraction-of-positives of X% on the test set" — never "this case is
80% likely to be malware".

## 5. False-positive modes

- **Overfit to the labelled corpus:** the corpus reflects the lab's
  samples, not the field; a model that scores 0.95 on all 200 labelled
  "positive" samples and 0.05 on all "negative" samples may be
  memorizing, not generalizing. The card's §9 count requirement
  (≥ 5,000 labels across ≥ 100 distinct apps) is a floor, not a
  guarantee.
- **Calibration drift:** a model calibrated on corpus v1 degrades
  silently on corpus v2; a re-calibration trigger (distribution shift
  on a monitoring set) must be documented, or the model is only as
  calibrated as its last check.
- **Threshold gaming:** without a fixed, published operating point,
  the threshold will drift toward whatever maximizes a local metric.
  The operating point and its justification are part of the model's
  version, not a runtime parameter.
- **Feature leakage:** using a trace-segment feature that is only
  available after dynamic analysis, in a model that is also applied
  to static-only cases, silently changes the model's meaning between
  contexts. The model's input contract must be fixed.

## 6. Resource budget

Inference: bounded — a tree-ensemble or small network over DroidTrace's
existing features is < 50 ms per case. Training: not on the API path;
offline only, with the training script and corpus digest recorded.
The budget question is the corpus: 5,000 human labels at ~30 s/label
is ~42 analyst-hours before the first model is meaningful. That is the
real cost gate.

## 7. Upstream / literature review (to complete when work starts)

Calibrated risk-scoring in malware analysis (existing literature on
calibration for DNN-based malware classifiers), the known limits of
transfer-learning across obfuscation families, and the statistical
methods for reliability-diagram reporting. No upstream ML tool is
assumed; the model architecture is a design decision made *after* the
corpus, not before.

## 8. Licences

The model itself is a first-party artifact. The ML library (scikit-
learn / XGBoost / a small PyTorch model) must be chosen and added to
`inventory.json` with pin and licence. XGBoost and scikit-learn are
BSD-2/3-clause; PyTorch is BSD-3 with an open-source-friendly
commercial use path — all three are permissive for this use case.

## 9. Dataset requirements

- ≥ 5,000 human-labelled cases across ≥ 100 distinct apps.
- Labels are for a *named task* (e.g. "case contains a dynamically-
  loaded DEX"), not "malicious in the absolute sense".
- Labels are human-verified; no detector-generated labels.
- A train/test split with the test set held out from all tuning
  decisions (plan §3.4: "Do not use the same sample prompts to tune
  and claim generalization" — the same principle applies to the
  corpus).

## 10. Test plan

Fixtures: a known "positive" case (must score above the operating
point), a known "negative" case (must score below), a case outside the
corpus distribution (must be flagged "out-of-distribution" or scored
with an explicit "low confidence" flag, not silently scored), and an
empty case (must not produce a false "benign" score — `no_findings`
is a distinct state, not a negative label).

## 11. Acceptance threshold

Ship only when: (a) the labelled corpus meets §9; (b) the calibration
curve and Brier score are published with the model version; (c) the
operating point and its justification are part of the model's version
string; (d) out-of-distribution cases are flagged, not scored;
(e) the deterministic scorer (Phase 5) remains the product's primary
scoring system — the ML score is an *additional, explicitly-labeled*
signal, never a replacement. Until then, no ML score is shown anywhere
in the product; the card's value is the documented deferral.
