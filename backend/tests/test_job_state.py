"""The explicit job state machine (Phase 03).

Every allowed transition is exercised, and every disallowed one is rejected
with an explicit error rather than a silent overwrite.
"""

from __future__ import annotations

import pytest
from droidtrace.db.models import (
    AnalysisRunStatus,
    EngineOutcome,
    EngineRunStatus,
    ErrorCategory,
)
from droidtrace.services.errors import InvalidStateTransition
from droidtrace.services.job_state import (
    ANALYSIS_RUN_TRANSITIONS,
    ENGINE_RUN_TRANSITIONS,
    TERMINAL_ANALYSIS_RUN_STATUSES,
    TERMINAL_ENGINE_RUN_STATUSES,
    aggregate_analysis_status,
    assert_analysis_run_transition,
    assert_engine_run_transition,
    error_category_for_outcome,
    is_analysis_run_transition_allowed,
    is_engine_run_transition_allowed,
    is_retryable,
    is_terminal_analysis_run,
    is_terminal_engine_run,
    outcome_for_status,
    status_for_outcome,
)


def _all_engine_statuses() -> list[EngineRunStatus]:
    return list(EngineRunStatus)


def _all_analysis_statuses() -> list[AnalysisRunStatus]:
    return list(AnalysisRunStatus)


# --- allowed transitions ----------------------------------------------------


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (EngineRunStatus.QUEUED, EngineRunStatus.RUNNING),
        (EngineRunStatus.QUEUED, EngineRunStatus.CANCEL_REQUESTED),
        (EngineRunStatus.QUEUED, EngineRunStatus.CANCELLED),
        (EngineRunStatus.QUEUED, EngineRunStatus.TIMED_OUT),
        (EngineRunStatus.QUEUED, EngineRunStatus.FAILED),
        (EngineRunStatus.RUNNING, EngineRunStatus.SUCCEEDED),
        (EngineRunStatus.RUNNING, EngineRunStatus.PARTIAL),
        (EngineRunStatus.RUNNING, EngineRunStatus.FAILED),
        (EngineRunStatus.RUNNING, EngineRunStatus.SKIPPED),
        (EngineRunStatus.RUNNING, EngineRunStatus.CANCEL_REQUESTED),
        (EngineRunStatus.RUNNING, EngineRunStatus.CANCELLED),
        (EngineRunStatus.RUNNING, EngineRunStatus.TIMED_OUT),
        (EngineRunStatus.RUNNING, EngineRunStatus.RETRY_SCHEDULED),
        (EngineRunStatus.RETRY_SCHEDULED, EngineRunStatus.QUEUED),
        (EngineRunStatus.RETRY_SCHEDULED, EngineRunStatus.CANCELLED),
        (EngineRunStatus.RETRY_SCHEDULED, EngineRunStatus.FAILED),
        (EngineRunStatus.RETRY_SCHEDULED, EngineRunStatus.TIMED_OUT),
        (EngineRunStatus.RETRY_SCHEDULED, EngineRunStatus.CANCEL_REQUESTED),
        (EngineRunStatus.CANCEL_REQUESTED, EngineRunStatus.CANCELLED),
        (EngineRunStatus.CANCEL_REQUESTED, EngineRunStatus.FAILED),
        (EngineRunStatus.CANCEL_REQUESTED, EngineRunStatus.TIMED_OUT),
    ],
)
def test_allowed_engine_run_transitions(current: EngineRunStatus, target: EngineRunStatus) -> None:
    assert is_engine_run_transition_allowed(current, target)
    assert_engine_run_transition(current, target)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (AnalysisRunStatus.PENDING, AnalysisRunStatus.QUEUED),
        (AnalysisRunStatus.PENDING, AnalysisRunStatus.CANCELLED),
        (AnalysisRunStatus.PENDING, AnalysisRunStatus.FAILED),
        (AnalysisRunStatus.PENDING, AnalysisRunStatus.CANCEL_REQUESTED),
        (AnalysisRunStatus.QUEUED, AnalysisRunStatus.RUNNING),
        (AnalysisRunStatus.QUEUED, AnalysisRunStatus.CANCELLED),
        (AnalysisRunStatus.QUEUED, AnalysisRunStatus.FAILED),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.SUCCEEDED),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.PARTIAL),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.FAILED),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.SKIPPED),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.CANCELLED),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.TIMED_OUT),
        (AnalysisRunStatus.RUNNING, AnalysisRunStatus.RETRY_SCHEDULED),
        (AnalysisRunStatus.RETRY_SCHEDULED, AnalysisRunStatus.QUEUED),
        (AnalysisRunStatus.RETRY_SCHEDULED, AnalysisRunStatus.RUNNING),
        (AnalysisRunStatus.CANCEL_REQUESTED, AnalysisRunStatus.CANCELLED),
        (AnalysisRunStatus.CANCEL_REQUESTED, AnalysisRunStatus.FAILED),
    ],
)
def test_allowed_analysis_run_transitions(
    current: AnalysisRunStatus, target: AnalysisRunStatus
) -> None:
    assert is_analysis_run_transition_allowed(current, target)
    assert_analysis_run_transition(current, target)


# --- rejected transitions ---------------------------------------------------


def test_every_disallowed_engine_run_transition_is_rejected() -> None:
    """Any pair that is not explicitly allowed must be refused."""
    for current in _all_engine_statuses():
        for target in _all_engine_statuses():
            if current == target:
                continue
            allowed = is_engine_run_transition_allowed(current, target)
            declared = target in ENGINE_RUN_TRANSITIONS.get(current, frozenset())
            assert allowed == declared
            if not allowed:
                with pytest.raises(InvalidStateTransition):
                    assert_engine_run_transition(current, target)


def test_every_disallowed_analysis_run_transition_is_rejected() -> None:
    for current in _all_analysis_statuses():
        for target in _all_analysis_statuses():
            if current == target:
                continue
            allowed = is_analysis_run_transition_allowed(current, target)
            declared = target in ANALYSIS_RUN_TRANSITIONS.get(current, frozenset())
            assert allowed == declared
            if not allowed:
                with pytest.raises(InvalidStateTransition):
                    assert_analysis_run_transition(current, target)


@pytest.mark.parametrize("status", sorted(TERMINAL_ENGINE_RUN_STATUSES, key=lambda s: s.value))
def test_terminal_engine_run_states_have_no_outgoing_transitions(
    status: EngineRunStatus,
) -> None:
    for target in _all_engine_statuses():
        assert not is_engine_run_transition_allowed(status, target)
    assert is_terminal_engine_run(status)


@pytest.mark.parametrize("status", sorted(TERMINAL_ANALYSIS_RUN_STATUSES, key=lambda s: s.value))
def test_terminal_analysis_run_states_have_no_outgoing_transitions(
    status: AnalysisRunStatus,
) -> None:
    for target in _all_analysis_statuses():
        assert not is_analysis_run_transition_allowed(status, target)
    assert is_terminal_analysis_run(status)


def test_a_terminal_task_cannot_be_reverted_by_a_late_update() -> None:
    """The core anti-zombie-worker guarantee."""
    for terminal in TERMINAL_ENGINE_RUN_STATUSES:
        assert not is_engine_run_transition_allowed(terminal, EngineRunStatus.RUNNING)
        assert not is_engine_run_transition_allowed(terminal, EngineRunStatus.QUEUED)
        assert not is_engine_run_transition_allowed(terminal, EngineRunStatus.SUCCEEDED)


def test_a_running_task_cannot_go_back_to_queued() -> None:
    assert not is_engine_run_transition_allowed(EngineRunStatus.RUNNING, EngineRunStatus.QUEUED)
    assert not is_analysis_run_transition_allowed(
        AnalysisRunStatus.RUNNING, AnalysisRunStatus.QUEUED
    )


# --- aggregation ------------------------------------------------------------


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([], AnalysisRunStatus.PENDING),
        ([EngineRunStatus.QUEUED], AnalysisRunStatus.QUEUED),
        ([EngineRunStatus.RUNNING], AnalysisRunStatus.RUNNING),
        (
            [EngineRunStatus.RUNNING, EngineRunStatus.QUEUED],
            AnalysisRunStatus.RUNNING,
        ),
        (
            [EngineRunStatus.RETRY_SCHEDULED],
            AnalysisRunStatus.RETRY_SCHEDULED,
        ),
        (
            [EngineRunStatus.SUCCEEDED],
            AnalysisRunStatus.SUCCEEDED,
        ),
        (
            [EngineRunStatus.SUCCEEDED, EngineRunStatus.SUCCEEDED],
            AnalysisRunStatus.SUCCEEDED,
        ),
        (
            [EngineRunStatus.SUCCEEDED, EngineRunStatus.FAILED],
            AnalysisRunStatus.PARTIAL,
        ),
        (
            [EngineRunStatus.SUCCEEDED, EngineRunStatus.TIMED_OUT],
            AnalysisRunStatus.PARTIAL,
        ),
        (
            [EngineRunStatus.SUCCEEDED, EngineRunStatus.PARTIAL],
            AnalysisRunStatus.PARTIAL,
        ),
        ([EngineRunStatus.FAILED], AnalysisRunStatus.FAILED),
        (
            [EngineRunStatus.FAILED, EngineRunStatus.FAILED],
            AnalysisRunStatus.FAILED,
        ),
        (
            [EngineRunStatus.FAILED, EngineRunStatus.SKIPPED],
            AnalysisRunStatus.FAILED,
        ),
        ([EngineRunStatus.SKIPPED], AnalysisRunStatus.SKIPPED),
        ([EngineRunStatus.TIMED_OUT], AnalysisRunStatus.TIMED_OUT),
        (
            [EngineRunStatus.TIMED_OUT, EngineRunStatus.FAILED],
            AnalysisRunStatus.TIMED_OUT,
        ),
        ([EngineRunStatus.CANCELLED], AnalysisRunStatus.CANCELLED),
        (
            [EngineRunStatus.CANCELLED, EngineRunStatus.SUCCEEDED],
            AnalysisRunStatus.CANCELLED,
        ),
        (
            [EngineRunStatus.CANCEL_REQUESTED, EngineRunStatus.RUNNING],
            AnalysisRunStatus.CANCEL_REQUESTED,
        ),
    ],
)
def test_job_status_aggregation(
    statuses: list[EngineRunStatus], expected: AnalysisRunStatus
) -> None:
    assert aggregate_analysis_status(statuses) == expected


def test_a_job_whose_tasks_all_failed_is_not_partial() -> None:
    """A failed analysis must never look like a partially successful one."""
    assert aggregate_analysis_status([EngineRunStatus.FAILED]) == AnalysisRunStatus.FAILED
    assert (
        aggregate_analysis_status([EngineRunStatus.FAILED, EngineRunStatus.FAILED])
        == AnalysisRunStatus.FAILED
    )


# --- outcome taxonomy -------------------------------------------------------


def test_a_failed_task_is_never_reported_as_a_clean_result() -> None:
    assert outcome_for_status(EngineRunStatus.FAILED) == EngineOutcome.TOOL_FAILURE
    assert status_for_outcome(EngineOutcome.TOOL_FAILURE) == EngineRunStatus.FAILED
    assert status_for_outcome(EngineOutcome.TOOL_UNAVAILABLE) == EngineRunStatus.FAILED
    assert status_for_outcome(EngineOutcome.INVALID_OUTPUT) == EngineRunStatus.FAILED
    assert status_for_outcome(EngineOutcome.INFRASTRUCTURE_FAILURE) == EngineRunStatus.FAILED


def test_outcome_and_status_never_disagree_about_success() -> None:
    for outcome in EngineOutcome:
        status = status_for_outcome(outcome)
        if outcome in (
            EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            EngineOutcome.SUCCEEDED_NO_FINDINGS,
        ):
            assert status == EngineRunStatus.SUCCEEDED
        elif outcome == EngineOutcome.PARTIAL:
            assert status == EngineRunStatus.PARTIAL
        elif outcome in (EngineOutcome.UNSUPPORTED_INPUT, EngineOutcome.UNSUPPORTED_CAPABILITY):
            assert status == EngineRunStatus.SKIPPED
        elif outcome == EngineOutcome.TIMEOUT:
            assert status == EngineRunStatus.TIMED_OUT
        elif outcome == EngineOutcome.CANCELLED:
            assert status == EngineRunStatus.CANCELLED
        elif outcome == EngineOutcome.NOT_STARTED:
            # Not started is not a failure: the task has not run yet.
            assert status == EngineRunStatus.QUEUED
        else:
            assert status == EngineRunStatus.FAILED


def test_error_categories_follow_the_outcome() -> None:
    assert error_category_for_outcome(EngineOutcome.TOOL_UNAVAILABLE) == ErrorCategory.TOOL_MISSING
    assert error_category_for_outcome(EngineOutcome.INVALID_OUTPUT) == ErrorCategory.INVALID_OUTPUT
    assert (
        error_category_for_outcome(EngineOutcome.INFRASTRUCTURE_FAILURE)
        == ErrorCategory.INFRASTRUCTURE
    )
    assert error_category_for_outcome(EngineOutcome.TIMEOUT) == ErrorCategory.TIMEOUT
    assert error_category_for_outcome(EngineOutcome.CANCELLED) == ErrorCategory.CANCELLED
    assert error_category_for_outcome(EngineOutcome.SUCCEEDED_WITH_FINDINGS) == ErrorCategory.NONE


def test_only_transient_failures_are_retried_automatically() -> None:
    assert is_retryable(ErrorCategory.TRANSIENT)
    assert is_retryable(ErrorCategory.INFRASTRUCTURE)
    assert not is_retryable(ErrorCategory.PERMANENT)
    assert not is_retryable(ErrorCategory.TOOL_MISSING)
    assert not is_retryable(ErrorCategory.INVALID_OUTPUT)
    assert not is_retryable(ErrorCategory.NONE)
    assert not is_retryable(ErrorCategory.TIMEOUT)
    assert not is_retryable(ErrorCategory.CANCELLED)
