# Phase 13 Claim-Support Human Review Guide

- **Packet:** [`brief-claim-review-packet-v1.json`](brief-claim-review-packet-v1.json)
- **Reviewer worksheet:** [`BRIEF_CLAIM_REVIEW_WORKSHEET.md`](BRIEF_CLAIM_REVIEW_WORKSHEET.md) — extracts all 8 pending claims and a blank decision record; it is not a review.
- **Packet schema:** `shared/evidence-contracts/brief-claim-review-packet-v1.schema.json`
- **Packet version:** `1.0`
- **Dataset version:** `2026-10-22.1`
- **Review guide version:** `1.0`
- **Status:** **Prepared, not reviewed.** All 8 records are `pending`; no human identity, timestamp or judgment has been supplied.
- **Gate status:** Human-reviewed claim-support metric remains **BLOCKED** until a real reviewer completes the packet and the exported labels are evaluated.

## 1. Why this packet exists

The Phase 13 harness can evaluate the deterministic claim-support checker, but the checked-in sample is synthetic. The existing result correctly says `human_reviewed_dataset_available=false`. This packet provides an attributable review workflow without changing the harness or inventing human labels.

The packet separates:

- **Candidate label:** machine-derived from the existing synthetic fixture. It is not evidence that a human agreed.
- **Human review:** empty until a person records a judgment through the CLI.
- **Review history:** appended for every action, including a later correction or adjudication.

## 2. Scope and known gaps

The packet contains **8 claims**, not the preferred initial target of 30. The available fixture does not support more records without fabricating evidence. The recorded gaps are:

1. No evidence excerpts are available, so semantic entailment cannot be judged from this packet alone.
2. No record represents a citation that resolves but misstates the relationship.
3. No record represents conflicting evidence.
4. No record represents a claim tied to a specific missing or incomplete coverage module.
5. Fewer than 30 records are available. No records were invented to reach that number.

The packet does cover directly supported claims, invalid and missing citations, a cross-case reference, a classification-incompatible inference, an insufficient-evidence claim, a grounded recommendation and prompt-injection text. It is a workflow test, not a representative benchmark.

All case and finding identifiers are synthetic. The packet contains no real APK, case data, engine output or reviewer identity.

## 3. Review rules

1. **A real person must review each record independently.** Do not ask an agent, script or model to fill the human fields. Do not use a role name, team name or placeholder as the reviewer identity.
2. **Read the claim, claim type, allowed findings, citations and fixture note.** Decide what the deterministic support checker *should* do. Do not assume the candidate label is correct.
3. **Judge citation and claim-type support, not general truth.** This harness checks whether a citation resolves to an allowed finding and whether the evidence classification is compatible. It does not prove semantic entailment.
4. **Use `manual_review` when the correct harness outcome is "a human must judge this".** The claim is a recorded judgment and is exported, but it is counted as uncertain/unresolved in the agreement result, not as a supported or rejected label.
5. **Use `unresolved` only when you cannot make a defensible decision from the available context.** Unresolved records block export and cannot become human labels. This is different from `manual_review`, which is a recorded judgment.
6. **Explain the decision.** A rationale is mandatory. It is exported as `expected_reason`.
7. **Handle disagreement explicitly.** If a second reviewer records a different judgment, the packet requires adjudication notes. Both decisions remain in the history.
8. **Do not hand-edit the packet.** Use the CLI so timestamps, history and validation remain consistent.

## 4. Commands

Run from the repository root with the backend virtual environment. The examples deliberately show no reviewer identity to copy.

```bash
cd backend
.venv/bin/python -m droidtrace.tools.review_claims status \
  --packet ../docs/ai/brief-claim-review-packet-v1.json
```

Record one decision:

```bash
.venv/bin/python -m droidtrace.tools.review_claims record \
  --packet ../docs/ai/brief-claim-review-packet-v1.json \
  --claim-id supported-observed \
  --reviewer "<your name>" \
  --judgment supported \
  --rationale "<why the judgment follows from the supplied evidence context>"
```

Record that you cannot decide:

```bash
.venv/bin/python -m droidtrace.tools.review_claims record \
  --packet ../docs/ai/brief-claim-review-packet-v1.json \
  --claim-id "<claim-id>" \
  --reviewer "<your name>" \
  --rationale "<what is missing>" \
  --unresolved \
  --adjudication-notes "<what must be supplied before adjudication>"
```

Adjudicate a disagreement:

```bash
.venv/bin/python -m droidtrace.tools.review_claims record \
  --packet ../docs/ai/brief-claim-review-packet-v1.json \
  --claim-id "<claim-id>" \
  --reviewer "<adjudicator name>" \
  --judgment rejected \
  --rationale "<decision and its basis>" \
  --adjudication-notes "<how the disagreement was resolved>"
```

Export only after every record is reviewed:

```bash
.venv/bin/python -m droidtrace.tools.review_claims export \
  --packet ../docs/ai/brief-claim-review-packet-v1.json \
  --output ../docs/ai/brief-claim-reviewed-2026-10-22.jsonl
```

Evaluate the exported labels:

```bash
.venv/bin/python -m droidtrace.tools.evaluate_claims \
  ../docs/ai/brief-claim-reviewed-2026-10-22.jsonl
```

The export command refuses pending or unresolved records, and refuses to overwrite an existing file unless `--force` is supplied. The evaluate command exits `0` when every determinate label agrees with the checker, `1` on a mismatch and `2` on a malformed file.

## 5. Result interpretation

When the packet is complete, `evaluate_claims` reports:

- `human_reviewed_dataset_available=true` only when every exported record has `human_reviewed`, a reviewer and a review timestamp.
- `human_reviewed_claims=8`.
- `fixture_agreement_*` as agreement with the supplied labels. The name is retained for harness compatibility; it is not model accuracy.
- `unresolved_or_uncertain_claims` for `manual_review` labels.

This still does not measure model accuracy. The annotations contain no model output, provider or model version. Do not describe the result as a model-support rate, hallucination rate or accuracy metric. A model benchmark requires a separate packet containing model outputs and the same human judgments.

## 6. Current blocker

No real person reviewed this packet during the closure work. Therefore:

- the packet remains `pending`;
- no `human_reviewed` annotation exists;
- no support or agreement metric was produced;
- Phase 13 checklist item 7 and the human-review readiness gate remain **BLOCKED**.

The precise remaining dependency is a person completing all 8 records, exporting the labels and running the evaluation command above. If the available context is insufficient, the honest outcome is `unresolved`, not a fabricated judgment.
