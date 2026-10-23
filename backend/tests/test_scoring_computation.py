"""Tests for the deterministic triage-score computation (Phase 10 Slice B).

These are the property tests the phase asks for: the same inputs under the
same configuration produce the same score, a duplicate observation does not
move the score, a change in the evidence is explained by the contribution
that changed, and an unknown is never given an arbitrary default in either
direction.

They are written against the *published* contract, so they also prove that
the contract the backend imports is the contract the shared source holds.
"""

from __future__ import annotations

import pytest
from droidtrace_evidence.coverage import CoverageState, ModuleRecord, compute_coverage
from droidtrace_evidence.opacity import compute_opacity
from droidtrace_evidence.scoring import (
    ContributionState,
    ExclusionReason,
    ScoreableFinding,
    ScoreableGroup,
    compute_triage_score,
)
from droidtrace_evidence.scoring_policy import ScoringPolicy

NORMALIZER_VERSION = "1.0.0"

FINDING_A = "a" * 64
FINDING_B = "b" * 64
FINDING_C = "c" * 64
GROUP_ID = "d" * 64
OTHER_GROUP_ID = "e" * 64


def _policy(**overrides: object) -> ScoringPolicy:
    payload: dict[str, object] = {
        "policy_name": "droidtrace-default",
        "policy_version": "1.0.0",
    }
    payload.update(overrides)
    return ScoringPolicy(**payload)  # type: ignore[arg-type]


def _finding(**overrides: object) -> ScoreableFinding:
    payload: dict[str, object] = {
        "finding_id": FINDING_A,
        "engine": "quark",
        "rule_id": "quark:rule:read_sms",
        "category": "permission",
        "issue_key": "android.permission.READ_SMS",
        "severity": "high",
        "evidence_strength": "single_source",
        "evidence_classification": "observed",
        "confidence": 0.8,
        "evidence_reference_count": 1,
        "raw_output_object_id": "raw-report-object-1",
    }
    payload.update(overrides)
    return ScoreableFinding(**payload)  # type: ignore[arg-type]


def _group(*findings: ScoreableFinding, **overrides: object) -> ScoreableGroup:
    payload: dict[str, object] = {
        "group_id": GROUP_ID,
        "issue_key": "android.permission.READ_SMS",
        "kind": "same_rule_duplicate",
        "findings": findings,
    }
    payload.update(overrides)
    return ScoreableGroup(**payload)  # type: ignore[arg-type]


def _score(groups: tuple[ScoreableGroup, ...], policy: ScoringPolicy | None = None):
    return compute_triage_score(policy or _policy(), groups, normalizer_version=NORMALIZER_VERSION)


def _contribution(result, issue_key: str):
    """The contribution of one group, looked up by its issue key."""
    matches = [item for item in result.contributions if item.issue_key == issue_key]
    assert len(matches) == 1
    return matches[0]


# ── Determinism ────────────────────────────────────────────────────────────


def test_the_same_input_produces_the_same_score() -> None:
    group = _group(_finding())
    first = _score((group,))
    second = _score((group,))
    assert first.score == second.score
    assert first.band == second.band


def test_the_same_input_produces_the_same_explanation() -> None:
    group = _group(_finding())
    first = _score((group,))
    second = _score((group,))
    assert [item.explanation for item in first.contributions] == [
        item.explanation for item in second.contributions
    ]


def test_the_order_of_the_groups_does_not_change_the_score() -> None:
    first_group = _group(_finding())
    second_group = _group(
        _finding(
            finding_id=FINDING_C,
            rule_id="quark:rule:camera",
            issue_key="android.permission.CAMERA",
            severity="medium",
        ),
        group_id=OTHER_GROUP_ID,
        issue_key="android.permission.CAMERA",
    )
    assert _score((first_group, second_group)).score == _score((second_group, first_group)).score


def test_the_order_of_the_members_within_a_group_does_not_change_the_score() -> None:
    one = _finding()
    two = _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1")
    assert _score((_group(one, two),)).score == _score((_group(two, one),)).score


def test_the_result_carries_the_identity_of_the_policy_that_produced_it() -> None:
    result = _score((_group(_finding()),))
    assert result.policy_name == "droidtrace-default"
    assert result.policy_version == "1.0.0"
    assert len(result.policy_digest) == 64
    assert result.schema_version
    assert result.evidence_schema_version
    assert result.normalizer_version == NORMALIZER_VERSION


def test_a_changed_policy_produces_a_different_digest_on_the_same_input() -> None:
    group = _group(_finding())
    assert (
        _score((group,), _policy()).policy_digest
        != _score((group,), _policy(policy_version="1.0.1")).policy_digest
    )


# ── Duplicate resistance ───────────────────────────────────────────────────


def test_the_same_finding_twice_does_not_inflate_the_score() -> None:
    once = _score((_group(_finding()),))
    twice = _score((_group(_finding(), _finding()),))
    assert once.score == twice.score


def test_the_same_finding_under_different_engines_is_still_one_contribution() -> None:
    """The group is one issue, so it contributes once."""
    group = _group(
        _finding(),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1"),
    )
    result = _score((group,))
    assert len(result.contributions) == 1
    assert result.contributions[0].contribution_count == 2
    assert result.contributions[0].engines == ("androguard", "quark")


def test_a_duplicate_does_not_change_the_explanation() -> None:
    once = _score((_group(_finding()),)).contributions[0]
    twice = _score((_group(_finding(), _finding()),)).contributions[0]
    assert once.amount == twice.amount
    assert once.supporting_finding_ids == twice.supporting_finding_ids


def test_two_distinct_groups_both_contribute() -> None:
    group = _group(_finding())
    other = _group(
        _finding(
            finding_id=FINDING_C,
            rule_id="quark:rule:camera",
            issue_key="android.permission.CAMERA",
            severity="medium",
        ),
        group_id=OTHER_GROUP_ID,
        issue_key="android.permission.CAMERA",
    )
    result = _score((group, other))
    assert len(result.contributions) == 2
    assert result.score == pytest.approx(
        result.contributions[0].amount + result.contributions[1].amount
    )


# ── The arithmetic ─────────────────────────────────────────────────────────


def test_the_contribution_is_the_product_of_the_documented_factors() -> None:
    """60 (high) x 0.7 (single source) x 0.92 (confidence) x 1.0 (observed)."""
    result = _score((_group(_finding()),))
    contribution = result.contributions[0]
    assert contribution.severity_weight == 60.0
    assert contribution.strength_factor == 0.7
    assert contribution.confidence_factor == pytest.approx(0.92)
    assert contribution.classification_factor == 1.0
    assert contribution.amount == pytest.approx(38.64)


def test_the_score_never_leaves_the_declared_scale() -> None:
    result = _score(
        (
            _group(
                _finding(
                    severity="critical",
                    evidence_strength="confirmed",
                    confidence=1.0,
                )
            ),
        )
    )
    assert 0.0 <= result.score <= 100.0


def test_a_group_cannot_outweigh_its_cap() -> None:
    policy = _policy(caps={"group_cap": 20.0})
    result = _score(
        (
            _group(
                _finding(
                    severity="critical",
                    evidence_strength="confirmed",
                    confidence=1.0,
                )
            ),
        ),
        policy,
    )
    contribution = result.contributions[0]
    assert contribution.amount == 20.0
    assert contribution.applied_cap == 20.0
    assert contribution.state is ContributionState.CAPPED
    assert "capped" in contribution.explanation


def test_the_total_cannot_exceed_the_total_cap() -> None:
    policy = _policy(caps={"group_cap": 50.0, "total_cap": 60.0})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
                severity="critical",
                evidence_strength="confirmed",
                confidence=1.0,
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 4)
    )
    result = _score(groups, policy)
    assert result.score == 60.0


# ── Unknowns are never an arbitrary default ────────────────────────────────


def test_an_unknown_severity_uses_the_documented_fallback_and_says_so() -> None:
    result = _score((_group(_finding(severity="unknown")),))
    contribution = result.contributions[0]
    assert contribution.severity == "unknown"
    assert contribution.severity_weight == 20.0
    assert result.applied_fallbacks
    assert "unknown" in result.applied_fallbacks[0]


def test_an_unknown_severity_is_neither_the_minimum_nor_the_maximum() -> None:
    lowest = _score((_group(_finding(severity="info")),))
    unknown = _score((_group(_finding(severity="unknown")),))
    highest = _score((_group(_finding(severity="critical")),))
    assert lowest.score < unknown.score < highest.score


def test_a_missing_confidence_uses_the_documented_fallback_and_says_so() -> None:
    result = _score((_group(_finding(confidence=None)),))
    contribution = result.contributions[0]
    assert contribution.confidence_was_fallback is True
    assert contribution.confidence is None
    assert any("confidence" in message for message in result.applied_fallbacks)


def test_a_missing_confidence_is_neither_zero_nor_the_full_weight() -> None:
    """The policy's documented behaviour: silence is the bottom of the range.

    An engine that said nothing about its certainty is treated exactly like
    an engine that reported the lowest confidence — no better and no worse.
    """
    without = _score((_group(_finding(confidence=None)),))
    with_zero = _score((_group(_finding(confidence=0.0)),))
    with_one = _score((_group(_finding(confidence=1.0)),))
    assert with_zero.score == without.score
    assert with_zero.score < with_one.score


def test_an_unsupported_severity_is_refused_rather_than_guessed() -> None:
    result = _score((_group(_finding(severity="severe-ish")),))
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.NOT_SCORED
    assert contribution.exclusion_reason is ExclusionReason.UNSUPPORTED_SEVERITY
    assert result.score == 0.0


def test_an_unsupported_evidence_strength_is_refused_rather_than_guessed() -> None:
    result = _score((_group(_finding(evidence_strength="pretty sure")),))
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.NOT_SCORED
    assert contribution.exclusion_reason is ExclusionReason.UNSUPPORTED_STRENGTH


def test_the_strongest_member_of_a_group_decides_its_severity() -> None:
    group = _group(
        _finding(severity="low"),
        _finding(finding_id=FINDING_B, engine="androguard", severity="critical"),
    )
    contribution = _score((group,)).contributions[0]
    assert contribution.severity == "critical"
    assert contribution.severity_weight == 85.0


# ── Evidence, AI and traceability ──────────────────────────────────────────


def test_a_finding_without_an_evidence_reference_is_refused() -> None:
    result = _score((_group(_finding(evidence_reference_count=0, raw_output_object_id=None)),))
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.NOT_SCORED
    assert contribution.exclusion_reason is ExclusionReason.NO_EVIDENCE_REFERENCE
    assert result.score == 0.0


def test_an_ai_interpretation_alone_is_not_scored() -> None:
    result = _score((_group(_finding(evidence_classification="ai_interpretation")),))
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.NOT_SCORED
    assert contribution.exclusion_reason is ExclusionReason.CLASSIFICATION_EXCLUDED
    assert result.score == 0.0


def test_an_ai_interpretation_does_not_discount_a_group_that_is_also_observed() -> None:
    group = _group(
        _finding(evidence_classification="observed"),
        _finding(
            finding_id=FINDING_B,
            engine="ai-brief",
            evidence_classification="ai_interpretation",
        ),
    )
    result = _score((group,))
    assert result.contributions[0].classification == "observed"
    assert result.score > 0.0


def test_an_ai_interpretation_can_be_opted_into_but_only_explicitly() -> None:
    policy = _policy(
        evidence_requirements={"include_ai_interpretations": True, "ai_interpretation_factor": 0.25}
    )
    result = _score((_group(_finding(evidence_classification="ai_interpretation")),), policy)
    assert result.score > 0.0
    assert result.contributions[0].classification_factor == 0.25


def test_opting_into_ai_interpretations_without_weighting_them_is_refused() -> None:
    """An included but weightless contribution is a silent zero."""
    with pytest.raises(ValueError, match="silent zero"):
        _policy(evidence_requirements={"include_ai_interpretations": True})


def test_a_heuristic_is_discounted_rather_than_excluded() -> None:
    result = _score((_group(_finding(evidence_classification="heuristic")),))
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.INCLUDED
    assert contribution.classification_factor == 0.5


def test_every_contribution_traces_to_its_rule_and_its_evidence() -> None:
    result = _score((_group(_finding()),))
    contribution = result.contributions[0]
    assert contribution.rule_id == "quark:rule:read_sms"
    assert contribution.evidence_references == ("raw-report-object-1",)
    assert contribution.supporting_finding_ids == (FINDING_A,)
    assert len(contribution.contribution_id) == 64


def test_the_engine_native_score_is_reported_but_never_blended_in() -> None:
    """ADR-010 and plan item 4: the engine's own scale stays separate."""
    with_native = _score((_group(_finding(native_score=9.5, native_severity="HIGH")),))
    without_native = _score((_group(_finding()),))
    assert with_native.score == without_native.score
    native = with_native.contributions[0].native_scores
    assert native[0]["native_score"] == 9.5
    assert native[0]["native_severity"] == "HIGH"


# ── Corroboration ──────────────────────────────────────────────────────────


def test_agreement_between_engines_earns_no_bonus_by_default() -> None:
    group = _group(
        _finding(),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1"),
    )
    contribution = _score((group,)).contributions[0]
    assert contribution.corroboration_factor == 1.0
    assert "not declared" in contribution.corroboration_source


def test_a_declared_independent_pair_earns_the_bonus() -> None:
    policy = _policy(corroboration={"independent_source_pairs": [["androguard", "quark"]]})
    group = _group(
        _finding(),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1"),
    )
    contribution = _score((group,), policy).contributions[0]
    assert contribution.corroboration_factor == 1.5
    assert "declared-independent" in contribution.corroboration_source


def test_an_undeclared_pair_is_not_treated_as_independent() -> None:
    policy = _policy(corroboration={"independent_source_pairs": [["quark", "apkid"]]})
    group = _group(
        _finding(),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1"),
    )
    contribution = _score((group,), policy).contributions[0]
    assert contribution.corroboration_factor == 1.0


def test_the_corroboration_bonus_is_bounded() -> None:
    policy = _policy(
        corroboration={
            "independent_source_pairs": [["androguard", "quark"], ["quark", "apkid"]],
            "max_independent_pairs": 1,
        }
    )
    group = _group(
        _finding(),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard:rule:1"),
        _finding(finding_id=FINDING_C, engine="apkid", rule_id="apkid:rule:1"),
    )
    contribution = _score((group,), policy).contributions[0]
    assert contribution.corroboration_factor == 1.5
    assert "capped at 1" in contribution.corroboration_source


# ── Suppression ────────────────────────────────────────────────────────────


def _suppression(**overrides: object) -> dict[str, object]:
    rule: dict[str, object] = {
        "rule_id": "sup-1",
        "match_field": "issue_key",
        "match_value": "android.permission.READ_SMS",
        "effect": "exclude",
        "policy_name": "droidtrace-default",
        "reason": "a known false positive for this application family",
        "created_by": "operator@example",
    }
    rule.update(overrides)
    return rule


def test_a_suppressed_group_contributes_nothing_but_stays_visible() -> None:
    policy = _policy(suppressions=[_suppression()])
    result = _score((_group(_finding()),), policy)
    contribution = result.contributions[0]
    assert result.score == 0.0
    assert contribution.state is ContributionState.SUPPRESSED
    assert contribution.exclusion_reason is ExclusionReason.SUPPRESSED_BY_POLICY
    assert "sup-1" in contribution.suppression_source


def test_a_suppressed_group_keeps_the_amount_it_would_have_had() -> None:
    """The evidence is not erased: the reader sees what was taken out."""
    policy = _policy(suppressions=[_suppression()])
    suppressed = _score((_group(_finding()),), policy).contributions[0]
    unscored = _score((_group(_finding()),)).contributions[0]
    assert suppressed.raw_amount == unscored.amount
    assert suppressed.amount == 0.0


def test_a_de_emphasised_group_is_discounted_and_still_visible() -> None:
    policy = _policy(suppressions=[_suppression(effect="de_emphasize", de_emphasis_factor=0.25)])
    result = _score((_group(_finding()),), policy)
    contribution = result.contributions[0]
    assert contribution.state is ContributionState.SUPPRESSED_DE_EMPHASIZED
    assert contribution.amount == pytest.approx(9.66)
    assert result.score == pytest.approx(9.66)


def test_a_suppression_that_matches_nothing_changes_nothing() -> None:
    policy = _policy(suppressions=[_suppression(match_value="android.permission.OTHER")])
    assert _score((_group(_finding()),), policy).score == _score((_group(_finding()),)).score


def test_a_suppression_only_matches_exactly() -> None:
    policy = _policy(suppressions=[_suppression(match_value="android.permission.READ_SM")])
    assert _score((_group(_finding()),), policy).score == _score((_group(_finding()),)).score


# ── Truncation ─────────────────────────────────────────────────────────────


def test_truncation_is_reported_rather_than_hidden() -> None:
    policy = _policy(caps={"max_contributed_groups": 2, "truncation_marker_limit": 2})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 6)
    )
    result = _score(groups, policy)
    assert result.truncated_group_count == 3
    assert result.warnings
    assert "not scored" in result.warnings[0]


def test_a_truncated_group_is_marked_as_not_scored() -> None:
    policy = _policy(caps={"max_contributed_groups": 1, "truncation_marker_limit": 5})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 4)
    )
    result = _score(groups, policy)
    truncated = [
        item
        for item in result.contributions
        if item.exclusion_reason is ExclusionReason.GROUP_TRUNCATED
    ]
    assert len(truncated) == 2
    assert all(item.amount == 0.0 for item in truncated)


def test_the_truncation_marker_limit_bounds_the_explanation() -> None:
    policy = _policy(caps={"max_contributed_groups": 1, "truncation_marker_limit": 1})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 5)
    )
    result = _score(groups, policy)
    truncated = [
        item
        for item in result.contributions
        if item.exclusion_reason is ExclusionReason.GROUP_TRUNCATED
    ]
    assert result.truncated_group_count == 3
    assert len(truncated) == 1


# ── Deltas are explained ───────────────────────────────────────────────────


def test_removing_a_group_lowers_the_score_by_that_group_contribution() -> None:
    first = _group(_finding())
    second = _group(
        _finding(
            finding_id=FINDING_C,
            rule_id="quark:rule:camera",
            issue_key="android.permission.CAMERA",
            severity="medium",
        ),
        group_id=OTHER_GROUP_ID,
        issue_key="android.permission.CAMERA",
    )
    both = _score((first, second))
    only_first = _score((first,))
    camera = _contribution(both, "android.permission.CAMERA")
    assert both.score - only_first.score == pytest.approx(camera.amount)


def test_adding_a_group_raises_the_score_by_that_group_contribution() -> None:
    first = _group(_finding())
    second = _group(
        _finding(
            finding_id=FINDING_C,
            rule_id="quark:rule:camera",
            issue_key="android.permission.CAMERA",
            severity="medium",
        ),
        group_id=OTHER_GROUP_ID,
        issue_key="android.permission.CAMERA",
    )
    only_first = _score((first,))
    both = _score((first, second))
    camera = _contribution(both, "android.permission.CAMERA")
    assert both.score - only_first.score == pytest.approx(camera.amount)


def test_the_contribution_of_a_group_is_the_difference_it_makes() -> None:
    """The explanation of a group accounts for the whole of its effect."""
    group = _group(_finding())
    with_group = _score((group,))
    without_group = _score(())
    assert with_group.score - without_group.score == pytest.approx(
        with_group.contributions[0].amount
    )


# ── The result says what it is not ─────────────────────────────────────────


def test_the_result_carries_the_interpretation_and_the_limitations() -> None:
    result = _score((_group(_finding()),))
    assert "not a probability" in result.interpretation.lower()
    assert "provisional" in result.limitations.lower()


def test_the_result_never_calls_itself_a_probability() -> None:
    result = _score((_group(_finding()),))
    text = " ".join(
        [
            result.interpretation,
            result.limitations,
            result.band_meaning,
            *[item.explanation for item in result.contributions],
        ]
    ).lower()
    for word in ("probability of malware", "percent accuracy", "calibrated probability"):
        assert word not in text


# ── The review findings, as regression tests ──────────────────────────────


def test_the_truncation_marker_limit_does_not_leave_contributions_included() -> None:
    """Every truncated group is a not-scored contribution of zero.

    A contribution that keeps its amount while not being summed makes the
    explanation disagree with the score, and a reader who adds the
    amounts up gets a different number from the one that was stored.
    """
    policy = _policy(caps={"max_contributed_groups": 2, "truncation_marker_limit": 1})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 6)
    )
    result = _score(groups, policy)
    kept = [item for item in result.contributions if item.amount > 0]
    assert len(kept) == 2
    assert result.truncated_group_count == 3
    # Nothing that is not summed keeps a positive amount.
    for item in result.contributions:
        if item.state != ContributionState.INCLUDED:
            assert item.amount == 0.0
    # The amounts that are shown add up to the score.
    assert sum(item.amount for item in kept) == pytest.approx(result.score)


def test_a_truncated_group_is_never_counted_as_included() -> None:
    policy = _policy(caps={"max_contributed_groups": 1, "truncation_marker_limit": 5})
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 4)
    )
    result = _score(groups, policy)
    included = [item for item in result.contributions if item.state is ContributionState.INCLUDED]
    assert len(included) == 1
    assert result.included_count == 1


def test_the_total_cap_is_reported_rather_than_applied_silently() -> None:
    """A saturated score is a floor on the evidence, and it says so."""
    groups = tuple(
        _group(
            _finding(
                finding_id=f"{index:064d}",
                rule_id=f"rule.{index}",
                issue_key=f"issue.{index}",
            ),
            group_id=f"{index:064d}",
            issue_key=f"issue.{index}",
        )
        for index in range(1, 4)
    )
    result = _score(groups)
    assert result.score == 100.0
    assert any("saturated" in warning for warning in result.warnings)


def test_an_ai_interpretation_cannot_raise_the_severity_of_a_group() -> None:
    """ADR-010: an AI interpretation never modifies a canonical score."""
    group = _group(
        _finding(finding_id=FINDING_A, severity="info"),
        _finding(
            finding_id=FINDING_B,
            engine="ai-brief",
            rule_id="ai.rule:1",
            severity="critical",
            evidence_classification="ai_interpretation",
        ),
    )
    result = _score((group,))
    contribution = result.contributions[0]
    assert contribution.severity == "info"
    assert contribution.severity_weight == 5.0
    # The AI observation is not listed as supporting the contribution.
    assert contribution.supporting_finding_ids == (FINDING_A,)


def test_an_ai_interpretation_cannot_raise_the_confidence_of_a_group() -> None:
    group = _group(
        _finding(finding_id=FINDING_A, confidence=0.1),
        _finding(
            finding_id=FINDING_B,
            engine="ai-brief",
            rule_id="ai.rule:1",
            confidence=1.0,
            evidence_classification="ai_interpretation",
        ),
    )
    contribution = _score((group,)).contributions[0]
    assert contribution.confidence == 0.1
    assert contribution.confidence_was_fallback is False


def test_an_engine_scoped_suppression_does_not_depend_on_the_finding_order() -> None:
    """The same evidence must score the same way whatever it sorts like."""
    policy = _policy(
        suppressions=[
            {
                "rule_id": "sup-engine",
                "match_field": "engine",
                "match_value": "quark",
                "effect": "exclude",
                "policy_name": "droidtrace-default",
                "reason": "a known false positive for this application family",
                "created_by": "operator@example",
            }
        ]
    )
    quark = _finding(finding_id=FINDING_B, engine="quark", rule_id="quark.rule:1")
    androguard = _finding(finding_id=FINDING_A, engine="androguard", rule_id="androguard.rule:1")
    first = _score((_group(quark, androguard),), policy)
    second = _score((_group(androguard, quark),), policy)
    assert first.score == second.score
    assert first.contributions[0].state is ContributionState.SUPPRESSED
    assert second.contributions[0].state is ContributionState.SUPPRESSED


def test_the_explanation_names_the_corroboration_factor() -> None:
    """The sentence has to let a reader reproduce the arithmetic."""
    policy = _policy(corroboration={"independent_source_pairs": [["androguard", "quark"]]})
    group = _group(
        _finding(finding_id=FINDING_A),
        _finding(finding_id=FINDING_B, engine="androguard", rule_id="androguard.rule:1"),
    )
    contribution = _score((group,), policy).contributions[0]
    assert contribution.corroboration_factor == 1.5
    assert "corroboration factor 1.5" in contribution.explanation


def test_two_engines_reporting_the_same_fingerprint_are_two_observations() -> None:
    """A shared fingerprint is corroboration, not duplication."""
    group = _group(
        _finding(finding_id=FINDING_A, engine="quark"),
        _finding(finding_id=FINDING_A, engine="androguard", rule_id="androguard.rule:1"),
    )
    contribution = _score((group,)).contributions[0]
    assert contribution.contribution_count == 2
    assert contribution.engines == ("androguard", "quark")


def test_an_ai_interpretation_cannot_corroborate_a_canonical_observation() -> None:
    """An AI brief must not raise a canonical score, not even by a bonus.

    ADR-010: an AI interpretation never modifies a canonical finding or a
    score. A corroboration bonus is a modification of the score, so the
    engine that produced the AI interpretation must not count as a
    corroborating source.
    """
    policy = _policy(corroboration={"independent_source_pairs": [["ai-brief", "quark"]]})
    observed_only = _group(
        _finding(finding_id=FINDING_A, engine="quark", severity="info", confidence=0.1)
    )
    with_ai = _group(
        _finding(finding_id=FINDING_A, engine="quark", severity="info", confidence=0.1),
        _finding(
            finding_id=FINDING_B,
            engine="ai-brief",
            rule_id="ai.rule:1",
            severity="info",
            confidence=0.1,
            evidence_classification="ai_interpretation",
        ),
    )
    without = _score((observed_only,), policy).contributions[0]
    with_brief = _score((with_ai,), policy).contributions[0]
    assert without.corroboration_factor == 1.0
    assert with_brief.corroboration_factor == 1.0
    assert with_brief.amount == pytest.approx(without.amount)
    assert "ai-brief" not in with_brief.engines


def test_a_partially_completed_module_is_not_an_indeterminate_analysis() -> None:
    """A module that completed part of its work did inspect part of the artifact."""
    coverage = compute_coverage(
        ("androguard",),
        (ModuleRecord(module="androguard", outcome="partial"),),
    )
    assert coverage.state is CoverageState.LIMITED
    assert coverage.completed_module_percent == 50.0


def test_a_module_that_does_not_apply_is_not_counted_against_the_completed_share() -> None:
    """A fully measured analysis must not report itself as half covered."""
    coverage = compute_coverage(
        ("androguard", "sca"),
        (
            ModuleRecord(module="androguard", outcome="succeeded_with_findings"),
            ModuleRecord(module="sca", outcome="unsupported_input"),
        ),
    )
    assert coverage.completed_module_percent == 100.0
    assert coverage.gaps == ()


def test_the_opacity_of_a_fully_measured_analysis_is_not_a_phantom_gap() -> None:
    coverage = compute_coverage(
        ("androguard", "sca"),
        (
            ModuleRecord(module="androguard", outcome="succeeded_with_findings"),
            ModuleRecord(module="sca", outcome="unsupported_input"),
        ),
    )
    result = compute_opacity((), coverage)
    assert result.limit_score == 0.0
    assert result.score == 0.0


def test_the_opacity_of_a_partially_covered_analysis_does_not_claim_nothing_was_seen() -> None:
    coverage = compute_coverage(
        ("androguard",), (ModuleRecord(module="androguard", outcome="partial"),)
    )
    result = compute_opacity((), coverage)
    assert result.state is not CoverageState.INDETERMINATE
    assert not any("none of the artifact could be observed" in w for w in result.warnings)


def test_a_truncated_group_is_the_least_relevant_one() -> None:
    """The cap keeps the groups that contribute most, not the ones that sort first."""
    policy = _policy(caps={"max_contributed_groups": 1, "truncation_marker_limit": 5})
    critical = _group(
        _finding(
            finding_id=FINDING_A,
            rule_id="rule.critical",
            issue_key="zzz.critical",
            severity="critical",
            evidence_strength="confirmed",
            confidence=1.0,
        ),
        group_id="1" * 64,
        issue_key="zzz.critical",
    )
    trivial = _group(
        _finding(
            finding_id=FINDING_B,
            rule_id="rule.info",
            issue_key="aaa.info",
            severity="info",
            evidence_strength="weak",
            confidence=0.0,
        ),
        group_id="2" * 64,
        issue_key="aaa.info",
    )
    result = _score((trivial, critical), policy)
    assert result.truncated_group_count == 1
    kept = [item for item in result.contributions if item.amount > 0]
    assert len(kept) == 1
    assert kept[0].issue_key == "zzz.critical"
