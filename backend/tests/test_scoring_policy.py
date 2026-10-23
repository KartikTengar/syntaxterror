"""Tests for the versioned triage-scoring policy (Phase 10 Slice A).

The policy is the *meaning* of a DroidTrace triage score, so these tests are
about the rules that make the meaning honest rather than about the
arithmetic:

* a policy is an identity — a stable digest that changes when any value that
  can influence a score changes, and does not change when nothing does,
* an unknown is never silently extreme — every fallback sits between the
  minimum and the maximum,
* a malformed policy is refused rather than silently replaced by a default,
* nothing in the policy may be read as a probability.

The arithmetic itself is covered by ``test_scoring_computation.py``.
"""

from __future__ import annotations

import json

import pytest
from droidtrace_evidence.scoring_policy import (
    SCORING_POLICY_SCHEMA_VERSION,
    CapsPolicy,
    ConfidencePolicy,
    CorroborationPolicy,
    EvidenceRequirements,
    EvidenceStrengthFactors,
    PolicyError,
    PriorityBand,
    ScoringPolicy,
    SeverityWeights,
    SuppressionRule,
    canonical_policy_document,
    load_scoring_policy,
    load_scoring_policy_json,
    scoring_configuration_digest,
)

POLICY_NAME = "droidtrace-default"


def _policy(**overrides: object) -> ScoringPolicy:
    payload: dict[str, object] = {
        "policy_name": POLICY_NAME,
        "policy_version": "1.0.0",
    }
    payload.update(overrides)
    return ScoringPolicy(**payload)  # type: ignore[arg-type]


# ── Identity ───────────────────────────────────────────────────────────────


def test_the_digest_is_stable_for_the_same_policy() -> None:
    assert scoring_configuration_digest(_policy()) == scoring_configuration_digest(_policy())


def test_the_digest_does_not_depend_on_the_field_order() -> None:
    first = load_scoring_policy({"policy_name": POLICY_NAME, "policy_version": "1.0.0"})
    second = load_scoring_policy({"policy_version": "1.0.0", "policy_name": POLICY_NAME})
    assert scoring_configuration_digest(first) == scoring_configuration_digest(second)


@pytest.mark.parametrize(
    "overrides",
    [
        {"policy_version": "1.0.1"},
        {"severity_weights": {"critical": 80.0}},
        {"caps": {"group_cap": 50.0}},
        {"evidence_strength_factors": {"single_source": 0.6}},
        {"confidence": {"unknown_factor": 0.5}},
        {"corroboration": {"independent_source_bonus": 1.6}},
        {"evidence_requirements": {"heuristic_factor": 0.4}},
    ],
)
def test_any_value_that_can_change_a_score_changes_the_digest(overrides: dict[str, object]) -> None:
    assert scoring_configuration_digest(_policy()) != scoring_configuration_digest(
        _policy(**overrides)
    )


def test_the_digest_covers_the_schema_version() -> None:
    """A future schema must not inherit an old digest."""
    document = canonical_policy_document(_policy())
    assert "schema_version" in document
    assert document["schema_version"] == SCORING_POLICY_SCHEMA_VERSION


def test_the_canonical_document_is_json_serialisable() -> None:
    """The policy is data: it must survive a round trip through JSON."""
    policy = _policy()
    document = canonical_policy_document(policy)
    assert json.loads(json.dumps(document)) == document


# ── Unknowns are never silently extreme ───────────────────────────────────


def test_the_unknown_severity_weight_is_neither_the_minimum_nor_the_maximum() -> None:
    weights = SeverityWeights()
    assert weights.info < weights.unknown < weights.critical
    assert weights.low < weights.unknown < weights.high


def test_the_unknown_strength_factor_is_neither_zero_nor_one() -> None:
    factors = EvidenceStrengthFactors()
    assert 0.0 < factors.unknown < 1.0
    assert factors.weak < factors.unknown < factors.single_source


def test_the_unknown_confidence_factor_is_neither_zero_nor_one() -> None:
    confidence = ConfidencePolicy()
    assert 0.0 < confidence.unknown_factor < 1.0


def test_an_unknown_confidence_is_flagged_as_a_fallback() -> None:
    factor, was_fallback = ConfidencePolicy().factor_for(None)
    assert was_fallback is True
    assert factor == ConfidencePolicy().unknown_factor


def test_a_reported_confidence_is_not_a_fallback() -> None:
    factor, was_fallback = ConfidencePolicy().factor_for(0.5)
    assert was_fallback is False
    assert factor == pytest.approx(0.8)


def test_the_confidence_map_is_bounded() -> None:
    """A reported 0 is not zero and a reported 1 is not more than one."""
    confidence = ConfidencePolicy()
    lowest, _ = confidence.factor_for(0.0)
    highest, _ = confidence.factor_for(1.0)
    assert lowest == confidence.reported_scale_low
    assert highest == confidence.reported_scale_high


# ── Corroboration is closed by default ─────────────────────────────────────


def test_corroboration_is_closed_by_default() -> None:
    assert CorroborationPolicy().independent_source_pairs == ()
    assert CorroborationPolicy().undeclared_source_factor == 1.0


def test_an_independent_pair_is_stored_in_a_canonical_order() -> None:
    policy = CorroborationPolicy(independent_source_pairs=(("quark", "androguard"),))
    assert policy.independent_source_pairs == (("androguard", "quark"),)


def test_the_order_an_operator_typed_a_pair_does_not_change_the_digest() -> None:
    first = _policy(corroboration={"independent_source_pairs": [["quark", "androguard"]]})
    second = _policy(corroboration={"independent_source_pairs": [["androguard", "quark"]]})
    assert scoring_configuration_digest(first) == scoring_configuration_digest(second)


def test_a_self_pair_is_refused() -> None:
    with pytest.raises(ValueError, match="two different engines"):
        CorroborationPolicy(independent_source_pairs=(("quark", "quark"),))


def test_a_repeated_pair_is_collapsed() -> None:
    policy = CorroborationPolicy(
        independent_source_pairs=(("quark", "androguard"), ("androguard", "quark"))
    )
    assert policy.independent_source_pairs == (("androguard", "quark"),)


# ── Refusal of malformed policies ──────────────────────────────────────────


def test_a_policy_with_a_non_monotonic_severity_scale_is_refused() -> None:
    with pytest.raises(ValueError, match="must not decrease with severity"):
        SeverityWeights(info=5.0, low=15.0, medium=35.0, high=60.0, critical=30.0)


def test_a_policy_with_a_group_cap_above_the_total_cap_is_refused() -> None:
    with pytest.raises(ValueError, match="unreachable"):
        CapsPolicy(group_cap=80.0, total_cap=50.0)


def test_a_policy_with_an_inverted_confidence_map_is_refused() -> None:
    with pytest.raises(ValueError, match="must not be below its low end"):
        ConfidencePolicy(reported_scale_low=0.9, reported_scale_high=0.5)


def test_a_policy_with_a_duplicate_suppression_id_is_refused() -> None:
    rule = {
        "rule_id": "dup",
        "match_field": "issue_key",
        "match_value": "a.b.c",
        "effect": "exclude",
        "policy_name": POLICY_NAME,
        "reason": "a reason long enough to pass the floor",
        "created_by": "operator",
    }
    with pytest.raises(ValueError, match="rule ids must be unique"):
        _policy(suppressions=[rule, {**rule, "match_value": "x.y.z"}])


def test_two_rules_matching_the_same_target_with_different_effects_are_refused() -> None:
    with pytest.raises(ValueError, match="different effects"):
        _policy(
            suppressions=[
                {
                    "rule_id": "a",
                    "match_field": "issue_key",
                    "match_value": "a.b.c",
                    "effect": "exclude",
                    "policy_name": POLICY_NAME,
                    "reason": "a reason long enough to pass the floor",
                    "created_by": "operator",
                },
                {
                    "rule_id": "b",
                    "match_field": "issue_key",
                    "match_value": "a.b.c",
                    "effect": "de_emphasize",
                    "policy_name": POLICY_NAME,
                    "reason": "a reason long enough to pass the floor",
                    "created_by": "operator",
                },
            ]
        )


def test_a_suppression_without_a_reason_is_refused() -> None:
    with pytest.raises(ValueError):
        SuppressionRule(
            rule_id="r",
            match_field="issue_key",
            match_value="a.b.c",
            effect="exclude",
            policy_name=POLICY_NAME,
            reason="",
            created_by="operator",
        )


def test_a_policy_with_a_repeated_band_name_is_refused() -> None:
    with pytest.raises(ValueError, match="band names must be unique"):
        _policy(
            bands=[
                PriorityBand(name="routine", lower=0, meaning="a meaning long enough to pass"),
                PriorityBand(name="routine", lower=20, meaning="a meaning long enough to pass"),
            ]
        )


def test_a_policy_whose_lowest_band_does_not_start_at_zero_is_refused() -> None:
    with pytest.raises(ValueError, match="must start at"):
        _policy(
            bands=[
                PriorityBand(name="elevated", lower=20, meaning="a meaning long enough to pass"),
                PriorityBand(name="urgent", lower=60, meaning="a meaning long enough to pass"),
            ]
        )


def test_a_policy_with_an_unsupported_schema_version_is_refused() -> None:
    with pytest.raises(PolicyError, match="unsupported scoring policy schema version"):
        load_scoring_policy(
            {
                "policy_name": POLICY_NAME,
                "policy_version": "1.0.0",
                "schema_version": "99.0",
            }
        )


def test_a_malformed_document_is_refused_rather_than_defaulted() -> None:
    with pytest.raises(PolicyError, match="was rejected"):
        load_scoring_policy({"policy_name": POLICY_NAME})


def test_a_document_with_an_unknown_field_is_refused() -> None:
    with pytest.raises(PolicyError, match="was rejected"):
        load_scoring_policy({"policy_name": POLICY_NAME, "policy_version": "1.0.0", "surprise": 1})


def test_invalid_json_is_refused_with_a_readable_message() -> None:
    with pytest.raises(PolicyError, match="not valid JSON"):
        load_scoring_policy_json("{not json")


# ── The bands ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0.0, "routine"),
        (19.99, "routine"),
        (20.0, "elevated"),
        (39.99, "elevated"),
        (40.0, "priority"),
        (60.0, "urgent"),
        (80.0, "immediate"),
        (100.0, "immediate"),
    ],
)
def test_a_score_falls_into_the_documented_band(score: float, band: str) -> None:
    assert _policy().band_for(score) == band


def test_a_score_above_the_scale_is_clamped_into_the_top_band() -> None:
    assert _policy().band_for(1000.0) == "immediate"


def test_every_band_has_a_meaning_that_does_not_say_probability() -> None:
    for band in _policy().bands:
        assert "probabilit" not in band.meaning.lower()
        assert "malware" not in band.meaning.lower()
        assert "malicious" not in band.meaning.lower()


# ── The interpretation text ────────────────────────────────────────────────


def test_the_interpretation_says_the_score_is_not_a_probability() -> None:
    policy = _policy()
    assert "not a probability" in policy.interpretation.lower()
    assert "malware" in policy.interpretation.lower()


def test_the_limitations_say_the_thresholds_are_provisional() -> None:
    policy = _policy()
    assert "provisional" in policy.limitations.lower()
    assert "accuracy" in policy.limitations.lower()
    assert "precision" in policy.limitations.lower()


def test_a_policy_may_not_say_it_is_a_probability() -> None:
    """The operator may not smuggle a probability claim into the text."""
    with pytest.raises(ValueError, match="asserts a calibrated prediction"):
        _policy(
            interpretation=(
                "This is the probability that the application is malware, calculated "
                "to eighty per cent accuracy on a representative corpus."
            )
        )


def test_a_policy_may_not_say_it_is_calibrated_in_its_limitations() -> None:
    with pytest.raises(ValueError, match="asserts a calibrated prediction"):
        _policy(
            limitations=(
                "The score was measured against a labelled corpus and reaches a "
                "precision of ninety four per cent on benign samples."
            )
        )


def test_a_band_meaning_may_not_assert_a_prediction() -> None:
    with pytest.raises(ValueError, match="asserts a calibrated prediction"):
        _policy(
            bands=[
                PriorityBand(name="routine", lower=0, meaning="a meaning long enough to pass"),
                PriorityBand(
                    name="elevated",
                    lower=20,
                    meaning=(
                        "The probability that this application is malware is elevated, "
                        "which we know because the accuracy of our corpus is high."
                    ),
                ),
            ]
        )


def test_the_loader_reports_a_refused_policy_as_a_policy_error() -> None:
    """The documented entry point fails with the documented error type."""
    with pytest.raises(PolicyError, match="was rejected"):
        load_scoring_policy(
            {
                "policy_name": POLICY_NAME,
                "policy_version": "1.0.0",
                "bands": [
                    {"name": "elevated", "lower": 20, "meaning": "a meaning long enough to pass"},
                    {"name": "urgent", "lower": 60, "meaning": "a meaning long enough to pass"},
                ],
            }
        )


def test_the_loader_reports_a_probability_claim_as_a_policy_error() -> None:
    with pytest.raises(PolicyError, match="asserts a calibrated prediction"):
        load_scoring_policy(
            {
                "policy_name": POLICY_NAME,
                "policy_version": "1.0.0",
                "interpretation": (
                    "This is the probability that the application is malware, and the "
                    "accuracy of the measurement is excellent."
                ),
            }
        )


# ── The evidence requirements ──────────────────────────────────────────────


def test_an_ai_interpretation_is_excluded_by_default() -> None:
    assert EvidenceRequirements().include_ai_interpretations is False
    assert EvidenceRequirements().ai_interpretation_factor == 0.0


def test_evidence_references_are_required_by_default() -> None:
    assert EvidenceRequirements().require_evidence_reference is True


def test_a_heuristic_is_discounted_rather_than_excluded() -> None:
    requirements = EvidenceRequirements()
    assert 0.0 < requirements.heuristic_factor < 1.0


# ── The review findings, as regression tests ──────────────────────────────


def test_the_top_band_does_not_assert_a_corroboration_the_policy_never_grants() -> None:
    """The default policy declares no independent pairs, so no bonus is ever granted."""
    policy = _policy()
    assert policy.corroboration.independent_source_pairs == ()
    immediate = next(band for band in policy.bands if band.name == "immediate")
    assert "corroborat" not in immediate.meaning.lower()


def test_no_band_claims_how_common_something_is() -> None:
    """An unmeasured population claim is an accuracy claim."""
    policy = _policy()
    for band in policy.bands:
        assert "expected in a large share" not in band.meaning.lower()
        assert "prevalence" not in band.meaning.lower() or "no claim" in band.meaning.lower()


def test_a_disclaimer_in_one_sentence_does_not_license_a_claim_in_the_next() -> None:
    """The calibration guard is checked sentence by sentence."""
    with pytest.raises(ValueError, match="asserts a calibrated prediction"):
        _policy(
            interpretation=(
                "This score is not a probability of malware, but it has ninety per cent "
                "accuracy on our corpus."
            )
        )


def test_a_disclaimer_in_the_same_sentence_is_accepted() -> None:
    _policy(
        interpretation=(
            "This triage priority is not a probability that the application is malware, "
            "and it makes no accuracy claim of any kind."
        )
    )


def test_direct_construction_reports_a_validation_error() -> None:
    """Pydantic wraps the validator's error; the loader is what raises PolicyError."""
    with pytest.raises(ValueError, match="band names must be unique"):
        _policy(
            bands=[
                PriorityBand(name="routine", lower=0, meaning="a meaning long enough to pass"),
                PriorityBand(name="routine", lower=20, meaning="a meaning long enough to pass"),
            ]
        )
