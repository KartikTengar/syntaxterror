"""The explicit analysis-job state machine (Phase 03).

Every state change in DroidTrace goes through this module. The states and the
transitions between them are written down here rather than being implied by
the code that happens to assign a status, so that an invalid transition is an
*error* instead of a silent overwrite.

Two levels exist, mirroring the two persisted entities:

``AnalysisRun``
    The job an analyst submits. It owns the *dispatch* state (``PENDING`` ->
    ``QUEUED``), the *control* state (``CANCEL_REQUESTED``) and the aggregate
    result.

``EngineRun``
    The task an engine performs. It owns the execution states and is the unit
    of leasing, retrying and cancellation.

The coarse status answers "where is this in its lifecycle". The
:class:`~droidtrace.db.models.EngineOutcome` recorded alongside it answers "what
actually happened"; a task that did not complete is never reported as a
successful analysis with no findings.
"""

from __future__ import annotations

from droidtrace.db.models import (
    AnalysisRunStatus,
    EngineOutcome,
    EngineRunStatus,
    ErrorCategory,
)
from droidtrace.services.errors import InvalidStateTransition, ServiceError

# --- terminal states --------------------------------------------------------

TERMINAL_ENGINE_RUN_STATUSES: frozenset[EngineRunStatus] = frozenset(
    {
        EngineRunStatus.SUCCEEDED,
        EngineRunStatus.PARTIAL,
        EngineRunStatus.FAILED,
        EngineRunStatus.SKIPPED,
        EngineRunStatus.CANCELLED,
        EngineRunStatus.TIMED_OUT,
    }
)

TERMINAL_ANALYSIS_RUN_STATUSES: frozenset[AnalysisRunStatus] = frozenset(
    {
        AnalysisRunStatus.SUCCEEDED,
        AnalysisRunStatus.PARTIAL,
        AnalysisRunStatus.FAILED,
        AnalysisRunStatus.SKIPPED,
        AnalysisRunStatus.CANCELLED,
        AnalysisRunStatus.TIMED_OUT,
    }
)

# --- allowed transitions ----------------------------------------------------

# A task may be dispatched, run, retried, cancelled or finish. It may never
# leave a terminal state: a late worker update cannot resurrect a finished
# task, which is what stops a zombie worker from overwriting a result.
ENGINE_RUN_TRANSITIONS: dict[EngineRunStatus, frozenset[EngineRunStatus]] = {
    EngineRunStatus.QUEUED: frozenset(
        {
            EngineRunStatus.RUNNING,
            EngineRunStatus.CANCEL_REQUESTED,
            EngineRunStatus.CANCELLED,
            EngineRunStatus.TIMED_OUT,
            EngineRunStatus.FAILED,
        }
    ),
    EngineRunStatus.RUNNING: frozenset(
        {
            EngineRunStatus.SUCCEEDED,
            EngineRunStatus.PARTIAL,
            EngineRunStatus.FAILED,
            EngineRunStatus.SKIPPED,
            EngineRunStatus.CANCEL_REQUESTED,
            EngineRunStatus.CANCELLED,
            EngineRunStatus.TIMED_OUT,
            EngineRunStatus.RETRY_SCHEDULED,
        }
    ),
    # A task waiting for an automatic retry may be dispatched again, cancelled
    # or given up on.
    EngineRunStatus.RETRY_SCHEDULED: frozenset(
        {
            EngineRunStatus.QUEUED,
            EngineRunStatus.CANCEL_REQUESTED,
            EngineRunStatus.CANCELLED,
            EngineRunStatus.FAILED,
            EngineRunStatus.TIMED_OUT,
        }
    ),
    EngineRunStatus.CANCEL_REQUESTED: frozenset(
        {
            EngineRunStatus.CANCELLED,
            EngineRunStatus.FAILED,
            EngineRunStatus.TIMED_OUT,
            EngineRunStatus.SUCCEEDED,
            EngineRunStatus.PARTIAL,
        }
    ),
}

# The job mirrors the task lifecycle, with the addition of the dispatch state
# and of the aggregate result states.
ANALYSIS_RUN_TRANSITIONS: dict[AnalysisRunStatus, frozenset[AnalysisRunStatus]] = {
    AnalysisRunStatus.PENDING: frozenset(
        {
            AnalysisRunStatus.QUEUED,
            AnalysisRunStatus.CANCEL_REQUESTED,
            AnalysisRunStatus.CANCELLED,
            AnalysisRunStatus.FAILED,
        }
    ),
    AnalysisRunStatus.QUEUED: frozenset(
        {
            AnalysisRunStatus.RUNNING,
            AnalysisRunStatus.CANCEL_REQUESTED,
            AnalysisRunStatus.CANCELLED,
            AnalysisRunStatus.FAILED,
        }
    ),
    AnalysisRunStatus.RUNNING: frozenset(
        {
            AnalysisRunStatus.SUCCEEDED,
            AnalysisRunStatus.PARTIAL,
            AnalysisRunStatus.FAILED,
            AnalysisRunStatus.SKIPPED,
            AnalysisRunStatus.CANCEL_REQUESTED,
            AnalysisRunStatus.CANCELLED,
            AnalysisRunStatus.TIMED_OUT,
            AnalysisRunStatus.RETRY_SCHEDULED,
        }
    ),
    AnalysisRunStatus.RETRY_SCHEDULED: frozenset(
        {
            AnalysisRunStatus.QUEUED,
            AnalysisRunStatus.RUNNING,
            AnalysisRunStatus.CANCEL_REQUESTED,
            AnalysisRunStatus.CANCELLED,
            AnalysisRunStatus.FAILED,
        }
    ),
    AnalysisRunStatus.CANCEL_REQUESTED: frozenset(
        {
            AnalysisRunStatus.CANCELLED,
            AnalysisRunStatus.FAILED,
            AnalysisRunStatus.TIMED_OUT,
            AnalysisRunStatus.SUCCEEDED,
            AnalysisRunStatus.PARTIAL,
        }
    ),
}


def is_engine_run_transition_allowed(current: EngineRunStatus, target: EngineRunStatus) -> bool:
    """True when a task may move from ``current`` to ``target``."""
    allowed = ENGINE_RUN_TRANSITIONS.get(current)
    if allowed is None:
        # Terminal states have no outgoing transitions at all.
        return False
    return target in allowed


def is_analysis_run_transition_allowed(
    current: AnalysisRunStatus, target: AnalysisRunStatus
) -> bool:
    """True when a job may move from ``current`` to ``target``."""
    allowed = ANALYSIS_RUN_TRANSITIONS.get(current)
    if allowed is None:
        return False
    return target in allowed


def assert_engine_run_transition(current: EngineRunStatus, target: EngineRunStatus) -> None:
    """Raise :class:`InvalidStateTransition` unless the transition is allowed."""
    if not is_engine_run_transition_allowed(current, target):
        raise InvalidStateTransition(
            f"Invalid engine-run transition {current.value} -> {target.value}.",
            current=current.value,
            target=target.value,
        )


def assert_analysis_run_transition(current: AnalysisRunStatus, target: AnalysisRunStatus) -> None:
    """Raise :class:`InvalidStateTransition` unless the transition is allowed."""
    if not is_analysis_run_transition_allowed(current, target):
        raise InvalidStateTransition(
            f"Invalid analysis-run transition {current.value} -> {target.value}.",
            current=current.value,
            target=target.value,
        )


def is_terminal_engine_run(status: EngineRunStatus) -> bool:
    return status in TERMINAL_ENGINE_RUN_STATUSES


def is_terminal_analysis_run(status: AnalysisRunStatus) -> bool:
    return status in TERMINAL_ANALYSIS_RUN_STATUSES


# --- operator retry ---------------------------------------------------------

#: A terminal task may only be re-opened by an explicit operator retry.
#: This is deliberately *not* part of the general transition tables: a
#: terminal state is terminal for every automatic path, and in particular a
#: late worker update can never revive it. Re-opening a finished task is a
#: deliberate, audited decision by an operator, which is why it has its own
#: assertion and its own audit record.
OPERATOR_RETRY_SOURCES: frozenset[EngineRunStatus] = frozenset(
    {
        EngineRunStatus.FAILED,
        EngineRunStatus.TIMED_OUT,
        EngineRunStatus.CANCELLED,
    }
)

OPERATOR_RETRY_ANALYSIS_SOURCES: frozenset[AnalysisRunStatus] = frozenset(
    {
        AnalysisRunStatus.FAILED,
        AnalysisRunStatus.PARTIAL,
        AnalysisRunStatus.TIMED_OUT,
        AnalysisRunStatus.CANCELLED,
    }
)


def is_operator_retry_allowed(current: EngineRunStatus, target: EngineRunStatus) -> bool:
    """True when an operator may re-open this task."""
    return current in OPERATOR_RETRY_SOURCES and target == EngineRunStatus.QUEUED


def is_operator_analysis_retry_allowed(
    current: AnalysisRunStatus, target: AnalysisRunStatus
) -> bool:
    """True when an operator may re-open this job."""
    return current in OPERATOR_RETRY_ANALYSIS_SOURCES and target == AnalysisRunStatus.QUEUED


def assert_operator_retry_transition(current: EngineRunStatus, target: EngineRunStatus) -> None:
    """Raise unless an operator retry may move the task to ``target``."""
    if not is_operator_retry_allowed(current, target):
        raise InvalidStateTransition(
            f"Invalid operator-retry transition {current.value} -> {target.value}.",
            current=current.value,
            target=target.value,
        )


def assert_operator_analysis_retry_transition(
    current: AnalysisRunStatus, target: AnalysisRunStatus
) -> None:
    """Raise unless an operator retry may move the job to ``target``."""
    if not is_operator_analysis_retry_allowed(current, target):
        raise InvalidStateTransition(
            f"Invalid operator-retry transition {current.value} -> {target.value}.",
            current=current.value,
            target=target.value,
        )


# --- outcome taxonomy -------------------------------------------------------

#: Outcomes that mean "the engine completed the analysis".
COMPLETED_OUTCOMES: frozenset[EngineOutcome] = frozenset(
    {
        EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        EngineOutcome.SUCCEEDED_NO_FINDINGS,
    }
)

#: Outcomes that mean "the engine did not complete the analysis", which must
#: never be presented as a clean result.
INCOMPLETE_OUTCOMES: frozenset[EngineOutcome] = frozenset(
    {
        EngineOutcome.NOT_STARTED,
        EngineOutcome.PARTIAL,
        EngineOutcome.UNSUPPORTED_INPUT,
        EngineOutcome.UNSUPPORTED_CAPABILITY,
        EngineOutcome.TIMEOUT,
        EngineOutcome.CANCELLED,
        EngineOutcome.TOOL_UNAVAILABLE,
        EngineOutcome.TOOL_FAILURE,
        EngineOutcome.INVALID_OUTPUT,
        EngineOutcome.INFRASTRUCTURE_FAILURE,
    }
)


def outcome_for_status(status: EngineRunStatus) -> EngineOutcome:
    """The default outcome implied by a coarse status.

    Used when a caller reports a status without an explicit outcome, so that
    the two can never disagree in a way that implies a clean result.
    """
    if status == EngineRunStatus.SUCCEEDED:
        return EngineOutcome.SUCCEEDED_NO_FINDINGS
    if status == EngineRunStatus.PARTIAL:
        return EngineOutcome.PARTIAL
    if status == EngineRunStatus.SKIPPED:
        return EngineOutcome.UNSUPPORTED_INPUT
    if status == EngineRunStatus.CANCELLED:
        return EngineOutcome.CANCELLED
    if status == EngineRunStatus.TIMED_OUT:
        return EngineOutcome.TIMEOUT
    if status == EngineRunStatus.FAILED:
        return EngineOutcome.TOOL_FAILURE
    return EngineOutcome.NOT_STARTED


def status_for_outcome(outcome: EngineOutcome) -> EngineRunStatus:
    """The coarse status implied by an outcome."""
    mapping = {
        EngineOutcome.SUCCEEDED_WITH_FINDINGS: EngineRunStatus.SUCCEEDED,
        EngineOutcome.SUCCEEDED_NO_FINDINGS: EngineRunStatus.SUCCEEDED,
        EngineOutcome.PARTIAL: EngineRunStatus.PARTIAL,
        EngineOutcome.UNSUPPORTED_INPUT: EngineRunStatus.SKIPPED,
        EngineOutcome.UNSUPPORTED_CAPABILITY: EngineRunStatus.SKIPPED,
        EngineOutcome.TIMEOUT: EngineRunStatus.TIMED_OUT,
        EngineOutcome.CANCELLED: EngineRunStatus.CANCELLED,
        EngineOutcome.TOOL_UNAVAILABLE: EngineRunStatus.FAILED,
        EngineOutcome.TOOL_FAILURE: EngineRunStatus.FAILED,
        EngineOutcome.INVALID_OUTPUT: EngineRunStatus.FAILED,
        EngineOutcome.INFRASTRUCTURE_FAILURE: EngineRunStatus.FAILED,
        EngineOutcome.NOT_STARTED: EngineRunStatus.QUEUED,
    }
    return mapping[outcome]


def error_category_for_outcome(outcome: EngineOutcome) -> ErrorCategory:
    """The default error category implied by an outcome."""
    mapping = {
        EngineOutcome.NOT_STARTED: ErrorCategory.NONE,
        EngineOutcome.SUCCEEDED_WITH_FINDINGS: ErrorCategory.NONE,
        EngineOutcome.SUCCEEDED_NO_FINDINGS: ErrorCategory.NONE,
        EngineOutcome.PARTIAL: ErrorCategory.NONE,
        EngineOutcome.UNSUPPORTED_INPUT: ErrorCategory.PERMANENT,
        EngineOutcome.UNSUPPORTED_CAPABILITY: ErrorCategory.PERMANENT,
        EngineOutcome.TIMEOUT: ErrorCategory.TIMEOUT,
        EngineOutcome.CANCELLED: ErrorCategory.CANCELLED,
        EngineOutcome.TOOL_UNAVAILABLE: ErrorCategory.TOOL_MISSING,
        EngineOutcome.TOOL_FAILURE: ErrorCategory.PERMANENT,
        EngineOutcome.INVALID_OUTPUT: ErrorCategory.INVALID_OUTPUT,
        EngineOutcome.INFRASTRUCTURE_FAILURE: ErrorCategory.INFRASTRUCTURE,
    }
    return mapping[outcome]


def is_retryable(category: ErrorCategory) -> bool:
    """Whether retrying the same task could plausibly succeed.

    Only *transient* and *infrastructure* failures are retried automatically.
    A deterministic failure (a missing tool, a malformed input, a permanent
    tool error) is never retried: repeating it would burn the attempt budget
    to reach the same answer.
    """
    return category in (ErrorCategory.TRANSIENT, ErrorCategory.INFRASTRUCTURE)


# --- aggregation ------------------------------------------------------------


def aggregate_analysis_status(
    task_statuses: list[EngineRunStatus],
) -> AnalysisRunStatus:
    """Aggregate task states into the state of the job that owns them.

    The precedence is deliberately conservative: a job is only ``SUCCEEDED``
    when every task succeeded, and a job is only ``PARTIAL`` when it has at
    least one genuinely successful task *and* at least one failure. A job whose
    tasks all failed is ``FAILED`` — never ``PARTIAL``, and never anything
    that could be read as "nothing was found".
    """
    if not task_statuses:
        return AnalysisRunStatus.PENDING

    statuses = set(task_statuses)

    # A cancellation request anywhere dominates: the operator asked to stop.
    if AnalysisRunStatus.CANCELLED.value in {s.value for s in statuses}:
        return AnalysisRunStatus.CANCELLED
    if EngineRunStatus.CANCEL_REQUESTED in statuses:
        return AnalysisRunStatus.CANCEL_REQUESTED
    if EngineRunStatus.CANCELLED in statuses:
        return AnalysisRunStatus.CANCELLED

    # Work still in flight.
    if EngineRunStatus.RUNNING in statuses:
        return AnalysisRunStatus.RUNNING
    if EngineRunStatus.QUEUED in statuses:
        return AnalysisRunStatus.QUEUED
    if EngineRunStatus.RETRY_SCHEDULED in statuses:
        return AnalysisRunStatus.RETRY_SCHEDULED

    # Everything is terminal from here on.
    if EngineRunStatus.TIMED_OUT in statuses:
        if EngineRunStatus.SUCCEEDED in statuses or EngineRunStatus.PARTIAL in statuses:
            return AnalysisRunStatus.PARTIAL
        return AnalysisRunStatus.TIMED_OUT
    if EngineRunStatus.FAILED in statuses:
        if EngineRunStatus.SUCCEEDED in statuses or EngineRunStatus.PARTIAL in statuses:
            return AnalysisRunStatus.PARTIAL
        return AnalysisRunStatus.FAILED
    if EngineRunStatus.PARTIAL in statuses:
        if EngineRunStatus.SUCCEEDED in statuses:
            return AnalysisRunStatus.PARTIAL
        return AnalysisRunStatus.PARTIAL
    if EngineRunStatus.SUCCEEDED in statuses:
        return AnalysisRunStatus.SUCCEEDED
    if EngineRunStatus.SKIPPED in statuses:
        return AnalysisRunStatus.SKIPPED
    return AnalysisRunStatus.FAILED


__all__ = [
    "ANALYSIS_RUN_TRANSITIONS",
    "COMPLETED_OUTCOMES",
    "ENGINE_RUN_TRANSITIONS",
    "INCOMPLETE_OUTCOMES",
    "TERMINAL_ANALYSIS_RUN_STATUSES",
    "TERMINAL_ENGINE_RUN_STATUSES",
    "ServiceError",
    "aggregate_analysis_status",
    "assert_analysis_run_transition",
    "assert_engine_run_transition",
    "error_category_for_outcome",
    "is_analysis_run_transition_allowed",
    "is_engine_run_transition_allowed",
    "is_retryable",
    "is_terminal_analysis_run",
    "is_terminal_engine_run",
    "outcome_for_status",
    "status_for_outcome",
]
