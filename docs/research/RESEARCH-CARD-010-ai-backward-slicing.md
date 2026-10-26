# RESEARCH-CARD-010 — AI Backward-Slice Context Extraction + Supported-Claim Metric

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Backward-slicing/call-graph context extraction for AI
  claim generation and a human-reviewed hallucination/unsupported-claim regression
  programme"; §3.4
- **Related:** ADR-016 (no call/reference/data-flow graph is sent to the AI
  path today; source-to-sink claims are unsupported by design);
  Phase 13's claim-support packet workflow (the harness exists; the 8-record
  packet was reviewed by one analyst on 2026-10-26 with 6/7 checker agreement,
  but this card's two-reviewer metric programme has not convened)
- **Immediate prerequisite:** the 8-record Phase 13 packet was completed on
  2026-10-26 (`docs/ai/brief-claim-reviewed-2026-10-22.jsonl`). A supported-claim
  metric for this card still requires a second independent reviewer per claim
  and a representative claim set; the single-reviewer Phase 13 packet is not
  that metric programme.

## 1. Problem statement

ADR-016 accepted that the AI brief path sends findings (static
observations) but not a call/reference/data-flow graph, because no
such graph exists at method level today. The plan's §3.4 proposes two
coupled extensions: (a) **backward-slice context extraction** —
given a finding, trace the data/control flow backward to its
sources, so the AI's context is not just "finding X exists" but
"finding X's source is a WebView `loadUrl` call from a user-controllable
intent extra"; and (b) a **human-reviewed supported-claim metric** —
a reproducible programme where an analyst reviews AI-generated claims
against the extracted context and labels each claim "supported /
unsupported / out-of-context", with the metric tracked per
model/provider/prompt/schema version.

The two are coupled because backward-slice quality determines whether
the supported-claim metric is measuring *context quality* or just
*claim plausibility*; a context that is too narrow makes every claim
look supported; a context that is too wide makes claims look
out-of-context even when the reasoning is correct.

## 2. User value

- The AI brief moves from "here are the findings" to "here is why
  finding X matters, tracing back to its source" — which is what
  analysts actually need to write a report paragraph without
  re-reading the raw findings.
- The supported-claim metric gives the product a **measurable,
  versioned quality gate** for the AI path: a regression that drops
  the supported-claim rate below the published threshold is caught
  by the metric, not by an analyst noticing the brief got worse.

## 3. Dependency graph

- **A method-level call/reference graph** — does not exist today.
  Phase 4's androguard output gives the class-level call graph;
  method-level data-flow requires either an angr pass (card 004's
  tooling decision) or a new Soot/WALA-style analysis. This is the
  hardest prerequisite; the card's feasibility depends on it.
- Phase 13's claim-support packet workflow (harness, annotation schema,
  CLI, versioned packet, review guide) — **exists**. The 8-record packet was
  reviewed by one analyst on 2026-10-26, but this card requires two reviewers
  per claim; the single-reviewer data does not meet that standard.
- The AI provider contract (which models/providers are in scope,
  prompt and schema version pinning) — partially defined in Phase 10;
  the metric requires pinning the *exact* prompt and schema version
  for each run, not just the model name.

## 4. Evidence to be produced (if built)

- A **backward-slice report** per finding: the backward trace from
  the finding's location to its sources, with each hop labelled
  (call / data-dependence / reference) and the tool version recorded.
  No verdict on the source's safety — only "the data flows from X
  to Y via Z hops".
- A **supported-claim metric report** per model/provider/prompt/
  schema version: the total claims generated, the count per label
  (supported / unsupported / out-of-context), the supported-claim
  rate, and the raw annotation records (versioned, replayable).
  The rate is a *labelled* rate: "of the N claims in this versioned
  run, M were labelled supported by the reviewer" — not "the model
  is M/N% accurate".

## 5. False-positive modes

- **Context too narrow → false "supported":** if the backward slice
  stops 2 hops before the actual source, a claim that looks
  supported in the narrow window is actually out-of-context. The
  slice depth is a tunable parameter; the metric must be reported
  *at the depth used*, and depth changes are a new version.
- **Context too wide → false "out-of-context":** a 50-hop slice that
  includes the entire call stack makes plausible claims look
  out-of-context because the window is so wide the model's reasoning
  can't be pinned to a specific source. Both extremes are
  parameter choices that must be versioned, not fixed in advance.
- **Metric gaming by prompt:** plan §3.4 explicitly forbids
  "using the same sample prompts to tune and claim
  generalization". The supported-claim metric's prompt set for
  tuning must be disjoint from the prompt set used for the general
  claim. The metric report records both sets.
- **Reviewer drift:** an analyst's "supported" label is a judgement,
  not a measurement; two reviewers may disagree. The programme
  requires a minimum of 2 reviewers per claim and a disagreement
  log; a single-reviewer programme does not meet the "human-reviewed"
  standard in plan §5 item 3.

## 6. Resource budget

Backward-slice computation: depends on the call-graph tool chosen
(see §3); an angr-based pass on a medium APK is 5–60 s per finding.
The supported-claim metric: human-time bounded — 2 reviewers ×
N claims × ~2 min/claim. For N = 200 claims per version, that is
~133 analyst-hours per metric run. The metric is a periodic
programme, not a per-case feature.

## 7. Upstream / literature review (to complete when work starts)

Prior work on backward-slicing for vulnerability detection (Soot,
WALA, ANDROIDSOUP-style tools), and the literature on calibrated
LLM evaluation for code-analysis claims (the "supported-claim rate"
as a hallucination metric is analogous to the faithfulness metrics
used in RAG evaluation). No upstream tool is assumed; the slice
engine is a design decision gated on card 004's tooling choice.

## 8. Licences

The call-graph tool (if angr-based) is GPL-3.0 (same constraint as
card 004 and 009 — must be a subprocess, in line with the quark-
engine pattern in `inventory.json`). The metric harness is
first-party; no new licence constraint.

## 9. Dataset requirements

- **Immediate:** the 8 records in
  `docs/ai/brief-claim-review-packet-v1.json` were reviewed by one analyst on
  2026-10-26. This card still requires a second independent review of each
  claim and a larger representative set. That is the first evidence the metric
  programme can produce, and it must happen before any supported-claim rate
  is claimed.
- **For the metric programme:** ≥ 200 claims per model/provider/
  prompt/schema version, reviewed by ≥ 2 analysts, with the
  disagreement log retained.
- **For the slice engine:** a corpus of findings with known
  ground-truth source locations (≥ 200 findings across ≥ 20 apps)
  to validate the slice's recall (did the slice reach the actual
  source?) before it is used as the AI's context.

## 10. Test plan

Fixtures: a finding with a known 3-hop backward slice (the slice
must reach the source in exactly the expected hops); a finding with
no source (the slice must terminate and report `no_source_found`,
not `source: unknown`); a claim labelled "supported" by both
reviewers (counted as supported); a claim with a reviewer
disagreement (counted as "disputed" in the metric report, not
silently averaged).

## 11. Acceptance threshold

Ship the **metric programme** only when: (a) the 8-record packet is reviewed
and archived (a single-reviewer pass was completed on 2026-10-26; a second
independent pass is still required); (b) ≥ 2 reviewers per claim with
the disagreement log retained; (c) the tuning prompt set is disjoint
from the generalization set; (d) the report names the model,
provider, prompt version, schema version, slice depth, and
calibration threshold for every supported-claim rate it shows.

Ship the **slice engine** only when: (a) the call-graph tool is
chosen and pinned in `inventory.json`; (b) ≥ 200 findings with
known ground-truth sources validate the slice's recall; (c) every
slice report names the tool version and depth. The two can ship
independently; the metric programme does not require the slice
engine, and the slice engine does not require the metric programme,
but the plan pairs them because the slice quality is what makes the
metric meaningful.
