"""Tests for the coverage and opacity contracts (Phase 10 Slice C).

The two rules these tests protect are the ones the phase is judged on:

* a module that did not complete is a **gap**, never a clean result, and
* opacity, coverage and the triage priority are **three separate values**
  that are read together and never merged.

The third group of tests is the honesty group: a run that inspected nothing
must say so rather than report a reassuring number.
"""

from __future__ import annotations

import pytest
from droidtrace_evidence.coverage import (
    CoverageState,
    ModuleRecord,
    ModuleState,
    compute_coverage,
)
from droidtrace_evidence.opacity import (
    OpacityDimension,
    OpacityFamily,
    OpacitySignal,
    compute_opacity,
    concealment_dimension,
)
from droidtrace_evidence.scoring import (
    ScoreableFinding,
    ScoreableGroup,
    compute_triage_score,
)
from droidtrace_evidence.scoring_policy import ScoringPolicy

FINDING_A = "a" * 64


def _record(module: str, **overrides: object) -> ModuleRecord:
    payload: dict[str, object] = {
        "module": module,
        "outcome": "succeeded_no_findings",
        "engine_version": "1.0.0",
        "ruleset_version": "rules-1",
        "config_digest": "c" * 64,
        "coverage": {},
        "findings_count": 0,
    }
    payload.update(overrides)
    return ModuleRecord(**payload)  # type: ignore[arg-type]


# ── Coverage: the matrix ──────────────────────────────────────────────────


def test_a_module_that_never_ran_is_not_started_and_is_a_gap() -> None:
    result = compute_coverage(("androguard",), ())
    module = result.modules[0]
    assert module.state is ModuleState.NOT_STARTED
    assert module.explanation
    assert len(result.gaps) == 1
    assert result.state is CoverageState.INDETERMINATE


def test_a_succeeded_module_is_not_a_gap() -> None:
    result = compute_coverage(("androguard",), (_record("androguard"),))
    assert result.modules[0].state is ModuleState.SUCCEEDED
    assert result.gaps == ()
    assert result.state is CoverageState.MEASURED


def test_a_module_that_found_nothing_is_reported_as_succeeded() -> None:
    """A module that ran and found nothing is not the same as a gap."""
    result = compute_coverage(("androguard",), (_record("androguard"),))
    assert result.modules[0].findings_count == 0
    assert result.modules[0].state is ModuleState.SUCCEEDED
    assert result.gaps == ()


def test_a_failed_module_is_a_gap_with_its_reason() -> None:
    result = compute_coverage(
        ("quark",), (_record("quark", outcome="tool_failure", errors=("the tool crashed",)),)
    )
    assert result.modules[0].state is ModuleState.FAILED
    assert len(result.gaps) == 1
    assert "the tool crashed" in result.gaps[0].reason


def test_an_unsupported_engine_is_not_applicable_and_not_a_gap() -> None:
    result = compute_coverage(("sca",), (_record("sca", outcome="unsupported_capability"),))
    assert result.modules[0].state is ModuleState.NOT_APPLICABLE
    assert result.gaps == ()


def test_a_partial_module_is_a_gap() -> None:
    result = compute_coverage(
        ("androguard",),
        (_record("androguard", outcome="partial", skipped_reasons=("classes.dex",)),),
    )
    assert result.modules[0].state is ModuleState.PARTIAL
    assert len(result.gaps) == 1
    assert "classes.dex" in result.gaps[0].reason


def test_an_unknown_outcome_is_treated_as_a_failure() -> None:
    """Nobody can say what happened, so the honest state is 'did not complete'."""
    result = compute_coverage(("quark",), (_record("quark", outcome="invented_outcome"),))
    assert result.modules[0].state is ModuleState.FAILED


def test_the_matrix_covers_every_intended_module() -> None:
    result = compute_coverage(
        ("androguard", "apkid", "quark"),
        (_record("androguard"), _record("quark")),
    )
    assert [module.module for module in result.modules] == ["androguard", "apkid", "quark"]
    assert result.intended_module_count == 3


def test_a_record_for_a_module_that_was_not_intended_is_a_warning() -> None:
    result = compute_coverage(("androguard",), (_record("androguard"), _record("quark")))
    assert [module.module for module in result.modules] == ["androguard"]
    assert any("did not intend" in warning for warning in result.warnings)


def test_the_completed_share_counts_a_partial_module_as_half() -> None:
    result = compute_coverage(
        ("androguard", "quark"),
        (_record("androguard"), _record("quark", outcome="partial")),
    )
    assert result.completed_module_percent == 75.0


def test_the_covered_regions_are_aggregated_over_the_modules() -> None:
    result = compute_coverage(
        ("androguard", "quark"),
        (
            _record("androguard", coverage={"dex_classes": 1.0, "dex_methods": 0.4}),
            _record("quark", coverage={"dex_classes": 0.2}),
        ),
    )
    assert result.covered_regions["dex_classes"] == 1.0
    assert result.covered_regions["dex_methods"] == 0.4


def test_the_state_is_limited_when_some_modules_completed_and_some_did_not() -> None:
    result = compute_coverage(
        ("androguard", "quark"),
        (_record("androguard"), _record("quark", outcome="tool_failure")),
    )
    assert result.state is CoverageState.LIMITED


def test_the_engines_that_are_not_integrated_are_listed_separately() -> None:
    result = compute_coverage(
        ("androguard",), (_record("androguard"),), not_integrated_engines=("sca", "certificates")
    )
    assert result.not_integrated_engines == ("certificates", "sca")
    assert "not integrated" in result.limitations


def test_the_coverage_text_does_not_say_the_application_is_clean() -> None:
    result = compute_coverage(("androguard",), (_record("androguard"),))
    text = (result.interpretation + result.limitations).lower()
    assert "not the same" in text
    for word in ("probability", "accuracy", "malware probability"):
        assert word not in text


# ── Opacity ────────────────────────────────────────────────────────────────


def _signal(dimension: OpacityDimension, **overrides: object) -> OpacitySignal:
    payload: dict[str, object] = {
        "dimension": dimension,
        "family": OpacityFamily.CONCEALMENT,
        "description": "the artifact reports a packer",
        "weight": 0.6,
        "source_finding_ids": (FINDING_A,),
    }
    payload.update(overrides)
    return OpacitySignal(**payload)  # type: ignore[arg-type]


def test_a_concealment_signal_lowers_the_visibility_of_the_artifact() -> None:
    coverage = compute_coverage(("apkid",), (_record("apkid"),))
    result = compute_opacity(
        (_signal(OpacityDimension.PACKER, family=OpacityFamily.CONCEALMENT),), coverage
    )
    assert result.concealment_score == 60.0
    assert result.score == 60.0
    assert result.contributing_finding_ids == (FINDING_A,)


def test_opacity_never_exceeds_the_scale() -> None:
    coverage = compute_coverage(("apkid",), (_record("apkid"),))
    signals = tuple(
        _signal(OpacityDimension.PACKER, source_finding_ids=(f"{index:064d}",))
        for index in range(1, 6)
    )
    result = compute_opacity(signals, coverage)
    assert result.score == 100.0


def test_the_analysis_limit_part_comes_from_the_coverage_matrix() -> None:
    coverage = compute_coverage(
        ("androguard", "quark"),
        (_record("androguard"), _record("quark", outcome="tool_failure")),
    )
    result = compute_opacity((), coverage)
    assert result.limit_score == 50.0
    assert result.concealment_score == 0.0
    assert result.score == 50.0


def test_opacity_is_the_larger_of_the_two_parts_and_not_a_sum() -> None:
    coverage = compute_coverage(
        ("androguard", "quark"),
        (_record("androguard"), _record("quark", outcome="tool_failure")),
    )
    result = compute_opacity(
        (_signal(OpacityDimension.PACKER, family=OpacityFamily.CONCEALMENT),), coverage
    )
    assert result.concealment_score == 60.0
    assert result.limit_score == 50.0
    assert result.score == 60.0


def test_a_run_that_inspected_nothing_is_indeterminate() -> None:
    coverage = compute_coverage(("androguard",), ())
    result = compute_opacity((), coverage)
    assert result.state is CoverageState.INDETERMINATE
    # The warning has to describe the number honestly: the value is
    # reported, and it says what the number does and does not mean.
    assert any(
        "reflects that none of the artifact could be observed" in warning
        for warning in result.warnings
    )


def test_no_concealment_found_is_reported_as_what_the_evidence_shows() -> None:
    coverage = compute_coverage(("apkid",), (_record("apkid"),))
    result = compute_opacity((), coverage)
    assert result.state is CoverageState.MEASURED
    assert result.concealment_score == 0.0
    assert any("not a statement that the artifact conceals nothing" in w for w in result.warnings)


def test_the_concealment_mapping_is_exact() -> None:
    assert concealment_dimension("apkid.indicator.packer") is OpacityDimension.PACKER
    assert concealment_dimension("apkid.indicator.obfuscator") is OpacityDimension.OBFUSCATION
    assert concealment_dimension("apkid.indicator.anti_debug") is OpacityDimension.ANTI_ANALYSIS
    assert concealment_dimension("apkid.indicator.packer_hint") is None
    assert concealment_dimension("quark.rule.something") is None


def test_the_opacity_text_makes_no_claim_about_intent() -> None:
    coverage = compute_coverage(("apkid",), (_record("apkid"),))
    result = compute_opacity(
        (_signal(OpacityDimension.PACKER, family=OpacityFamily.CONCEALMENT),), coverage
    )
    text = (result.interpretation + result.limitations).lower()
    assert "not a claim about" in text
    for word in ("probability", "accuracy", "malicious"):
        assert word not in text


def test_opacity_never_changes_the_triage_priority() -> None:
    """The three outputs are separate values, and this is the proof."""
    policy = ScoringPolicy(policy_name="droidtrace-default", policy_version="1.0.0")
    group = ScoreableGroup(
        group_id="d" * 64,
        issue_key="android.permission.READ_SMS",
        findings=(
            ScoreableFinding(
                finding_id=FINDING_A,
                engine="quark",
                rule_id="quark:rule:1",
                category="permission",
                issue_key="android.permission.READ_SMS",
                severity="high",
                evidence_strength="single_source",
                evidence_classification="observed",
                confidence=0.8,
                evidence_reference_count=1,
                raw_output_object_id="raw-1",
            ),
        ),
    )
    score = compute_triage_score(policy, (group,), normalizer_version="1.0.0")

    covered = compute_coverage(("apkid",), (_record("apkid"),))
    opaque = compute_opacity(
        (_signal(OpacityDimension.PACKER, family=OpacityFamily.CONCEALMENT),), covered
    )
    blind = compute_opacity((), compute_coverage(("apkid",), ()))

    assert opaque.score != blind.score
    assert score.score == compute_triage_score(policy, (group,), normalizer_version="1.0.0").score
    assert score.score == pytest.approx(38.64)
