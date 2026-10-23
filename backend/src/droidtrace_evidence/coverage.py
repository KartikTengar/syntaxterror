"""The analysis-coverage contract (Phase 10).

Coverage answers one question: **what did the analysis actually look at?**

It is a matrix, not a number, because the useful fact is not "87% covered"
but "the DEX was parsed, the certificate chain was not read, and the dynamic
capture never ran". A coverage matrix with one row per intended analysis
module and one column per outcome keeps those apart.

Three rules govern the model:

1. **A module that did not complete is a gap, not a clean result.** The
   states are distinct on purpose: ``succeeded`` means the module ran and
   reported, ``not_applicable`` means the module does not apply to this
   artifact, and ``failed`` means the module was supposed to run and did
   not. Collapsing any of them into "no findings" is the failure this
   model exists to prevent.

2. **The intended set is the analysis's own.** The matrix covers the
   modules the analysis was asked to run, taken from the analysis run
   itself. A module nobody asked for is not a gap, and a module that was
   asked for and never started is.

3. **Nothing here is a judgement about the application.** Coverage describes
   the *analysis*. The application it was pointed at may be entirely benign
   and still be only partly covered, and the matrix says so by describing
   modules rather than the artifact.

The computation lives here, in the contract, for the same reason the scoring
arithmetic does: a coverage matrix computed from a set of module records is
reproducible by anybody holding the contract, and the service that loads the
records cannot quietly change the arithmetic.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

#: The version of the coverage model.
COVERAGE_SCHEMA_VERSION = "1.0"


class ModuleState(str, Enum):
    """What one analysis module actually did.

    The states are the honest ones. ``succeeded`` is the only state that
    means "this module looked, and this is what it found"; every other
    state means something *other* than "nothing was found".
    """

    #: The module ran and reported. It may have found nothing.
    SUCCEEDED = "succeeded"
    #: The module ran but did not finish its work.
    PARTIAL = "partial"
    #: The module was supposed to run and did not.
    FAILED = "failed"
    #: The module did not run: its tool was not available.
    SKIPPED = "skipped"
    #: The module does not apply to this artifact.
    NOT_APPLICABLE = "not_applicable"
    #: The module was intended and never started.
    NOT_STARTED = "not_started"


class CoverageState(str, Enum):
    """How much the coverage matrix can be trusted as a whole."""

    #: Every intended module completed.
    MEASURED = "measured"
    #: Some intended modules completed and some did not.
    LIMITED = "limited"
    #: Nothing was inspected, so the matrix describes no surface at all.
    INDETERMINATE = "indeterminate"


#: How each engine outcome maps onto a module state.
#:
#: The mapping is the whole point of the model: an engine that timed out
#: did not report "no findings", and an engine that is not integrated in
#: this release did not analyse anything at all. Both must be visible.
OUTCOME_TO_STATE: dict[str, ModuleState] = {
    "succeeded_with_findings": ModuleState.SUCCEEDED,
    "succeeded_no_findings": ModuleState.SUCCEEDED,
    "partial": ModuleState.PARTIAL,
    "unsupported_input": ModuleState.NOT_APPLICABLE,
    "unsupported_capability": ModuleState.NOT_APPLICABLE,
    "timeout": ModuleState.FAILED,
    "cancelled": ModuleState.FAILED,
    "tool_unavailable": ModuleState.SKIPPED,
    "tool_failure": ModuleState.FAILED,
    "invalid_output": ModuleState.FAILED,
    "infrastructure_failure": ModuleState.FAILED,
    "not_started": ModuleState.NOT_STARTED,
}

#: The share of a partially completed module that is counted as covered.
#: A module that completed half its work is not the same as one that
#: completed none of it, and it is not the same as one that completed all
#: of it either.
PARTIAL_MODULE_CREDIT = 0.5


class ModuleRecord(BaseModel):
    """What the database says about one analysis module.

    This is the input the computation works on: the service builds one
    record per intended module and the matrix is derived from the records
    alone.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    module: str = Field(min_length=1, max_length=50)
    #: The canonical engine outcome, kept verbatim.
    outcome: str = Field(min_length=1, max_length=50)
    engine_version: str | None = Field(default=None, max_length=64)
    ruleset_version: str | None = Field(default=None, max_length=128)
    config_digest: str | None = Field(default=None, max_length=64)
    #: The module's own coverage report, e.g. which DEX methods were parsed.
    coverage: dict[str, float] = Field(default_factory=dict)
    errors: tuple[str, ...] = ()
    skipped_reasons: tuple[str, ...] = ()
    findings_count: int = Field(default=0, ge=0)
    duration_ms: int | None = Field(default=None, ge=0)
    engine_run_id: str | None = Field(default=None, max_length=64)


class CoverageModule(BaseModel):
    """One row of the matrix: an intended module and what it did."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    module: str
    state: ModuleState
    outcome: str
    engine_version: str | None = None
    ruleset_version: str | None = None
    config_digest: str | None = None
    coverage: dict[str, float] = Field(default_factory=dict)
    errors: tuple[str, ...] = ()
    skipped_reasons: tuple[str, ...] = ()
    findings_count: int = 0
    duration_ms: int | None = None
    engine_run_id: str | None = None
    #: One sentence saying what happened, so a reader does not have to
    #: interpret the state alone.
    explanation: str


class CoverageGap(BaseModel):
    """One intended module that did not complete, and why."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    module: str
    state: ModuleState
    #: The canonical engine outcome, so a reader can tell a module that was
    #: skipped because its tool was not installed from one that was skipped
    #: for any other reason.
    outcome: str = "not_started"
    reason: str


class CoverageResult(BaseModel):
    """The whole coverage matrix and what it means."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = COVERAGE_SCHEMA_VERSION
    modules: tuple[CoverageModule, ...] = ()
    intended_module_count: int = 0
    succeeded_count: int = 0
    partial_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
    not_applicable_count: int = 0
    not_started_count: int = 0
    #: The share of the intended modules that completed, in per cent. A
    #: partially completed module counts half.
    completed_module_percent: float = 0.0
    #: The artifact regions the analysis covered, aggregated over the
    #: modules that reported them.
    covered_regions: dict[str, float] = Field(default_factory=dict)
    gaps: tuple[CoverageGap, ...] = ()
    #: Engines that are part of the analysis plan but are not integrated in
    #: this release. No analysis was performed for them, and they are
    #: listed here rather than counted as covered.
    not_integrated_engines: tuple[str, ...] = ()
    state: CoverageState = CoverageState.INDETERMINATE
    interpretation: str = ""
    limitations: str = ""
    warnings: tuple[str, ...] = ()


def _state_for(outcome: str) -> ModuleState:
    """The module state an engine outcome implies.

    An outcome the model does not know is treated as a failure, not as a
    success: an unknown outcome means nobody can say what happened, and
    the honest state for that is "did not complete".
    """
    return OUTCOME_TO_STATE.get(outcome, ModuleState.FAILED)


def _explanation(record: ModuleRecord, state: ModuleState) -> str:
    """One sentence saying what this module did."""
    if state is ModuleState.SUCCEEDED:
        return f"'{record.module}' completed and reported {record.findings_count} finding(s)."
    if state is ModuleState.PARTIAL:
        reasons = ", ".join(record.skipped_reasons or record.errors)
        return (
            f"'{record.module}' completed only part of its work "
            f"(outcome '{record.outcome}')"
            + (f": {reasons}" if reasons else "")
            + ". What it did not cover is a gap, not a clean result."
        )
    if state is ModuleState.NOT_APPLICABLE:
        return (
            f"'{record.module}' does not apply to this artifact (outcome "
            f"'{record.outcome}'). Nothing was analysed and nothing was found."
        )
    if state is ModuleState.SKIPPED:
        reasons = ", ".join(record.skipped_reasons or record.errors)
        return (
            f"'{record.module}' did not run (outcome '{record.outcome}')"
            + (f": {reasons}" if reasons else "")
            + ". The surface it would have covered was not inspected."
        )
    if state is ModuleState.NOT_STARTED:
        return (
            f"'{record.module}' was intended but never started. The surface it would "
            "have covered was not inspected."
        )
    reasons = ", ".join(record.errors or record.skipped_reasons)
    return (
        f"'{record.module}' was supposed to run and did not (outcome "
        f"'{record.outcome}')" + (f": {reasons}" if reasons else "") + "."
    )


def compute_coverage(
    intended_modules: tuple[str, ...],
    records: tuple[ModuleRecord, ...],
    *,
    not_integrated_engines: tuple[str, ...] = (),
) -> CoverageResult:
    """Build the coverage matrix of one analysis run.

    The matrix has one row per intended module, in the order the analysis
    intended them, and every row says what that module did. A module with
    no record is ``not_started``: the analysis asked for it and nothing
    happened, which is different from never having asked.
    """
    warnings: list[str] = []
    by_module: dict[str, ModuleRecord] = {}
    for record in records:
        if record.module in by_module:
            warnings.append(f"'{record.module}' has more than one record; the last one is used.")
        by_module[record.module] = record

    unexpected = sorted(set(by_module) - set(intended_modules))
    if unexpected:
        warnings.append(
            "the analysis produced records for modules it did not intend: "
            + ", ".join(unexpected)
            + ". They are not part of the matrix."
        )

    modules: list[CoverageModule] = []
    for module in intended_modules:
        found = by_module.get(module)
        if found is None:
            modules.append(
                CoverageModule(
                    module=module,
                    state=ModuleState.NOT_STARTED,
                    outcome="not_started",
                    explanation=_explanation(
                        ModuleRecord(module=module, outcome="not_started"), ModuleState.NOT_STARTED
                    ),
                )
            )
            continue
        module_state = _state_for(found.outcome)
        modules.append(
            CoverageModule(
                module=module,
                state=module_state,
                outcome=found.outcome,
                engine_version=found.engine_version,
                ruleset_version=found.ruleset_version,
                config_digest=found.config_digest,
                coverage=dict(found.coverage),
                errors=tuple(found.errors),
                skipped_reasons=tuple(found.skipped_reasons),
                findings_count=found.findings_count,
                duration_ms=found.duration_ms,
                engine_run_id=found.engine_run_id,
                explanation=_explanation(found, module_state),
            )
        )

    counts = {state: sum(1 for module in modules if module.state is state) for state in ModuleState}
    intended_count = len(intended_modules)
    completed_credit = counts[ModuleState.SUCCEEDED] + (
        PARTIAL_MODULE_CREDIT * counts[ModuleState.PARTIAL]
    )
    # A module that does not apply to this artifact was never part of the
    # surface, so it is not part of the denominator: counting it would
    # report a fully measured analysis as half-covered, and would make
    # the opacity claim that half the behaviour could not be observed.
    applicable_count = intended_count - counts[ModuleState.NOT_APPLICABLE]
    completed_percent = (
        round(100.0 * completed_credit / applicable_count, 2) if applicable_count else 0.0
    )

    covered_regions: dict[str, float] = {}
    for entry in modules:
        for region, value in entry.coverage.items():
            current = covered_regions.get(region)
            covered_regions[region] = value if current is None else max(current, value)
    covered_regions = dict(sorted(covered_regions.items()))

    gaps = tuple(
        CoverageGap(
            module=module.module,
            state=module.state,
            outcome=module.outcome,
            reason=module.explanation,
        )
        for module in modules
        if module.state not in (ModuleState.SUCCEEDED, ModuleState.NOT_APPLICABLE)
    )

    if intended_count == 0 or (
        counts[ModuleState.SUCCEEDED] == 0 and counts[ModuleState.PARTIAL] == 0
    ):
        # Nothing was inspected at all. A module that completed part of its
        # work *did* inspect part of the artifact, so the matrix describes
        # a real surface and is not indeterminate.
        coverage_state = CoverageState.INDETERMINATE
    elif gaps:
        coverage_state = CoverageState.LIMITED
    else:
        coverage_state = CoverageState.MEASURED

    return CoverageResult(
        schema_version=COVERAGE_SCHEMA_VERSION,
        modules=tuple(modules),
        intended_module_count=intended_count,
        succeeded_count=counts[ModuleState.SUCCEEDED],
        partial_count=counts[ModuleState.PARTIAL],
        failed_count=counts[ModuleState.FAILED],
        skipped_count=counts[ModuleState.SKIPPED],
        not_applicable_count=counts[ModuleState.NOT_APPLICABLE],
        not_started_count=counts[ModuleState.NOT_STARTED],
        completed_module_percent=completed_percent,
        covered_regions=covered_regions,
        gaps=gaps,
        not_integrated_engines=tuple(sorted(not_integrated_engines)),
        state=coverage_state,
        interpretation=(
            "This coverage matrix records which analysis modules this run was "
            "intended to use and what each of them actually did. A module that "
            "completed and found nothing is not the same as a module that never "
            "ran, and the two are never counted as the same here. Read this "
            "together with the analysis opacity: a low coverage share means less "
            "of the artifact was inspected, whatever the triage priority says."
        ),
        limitations=(
            "Coverage describes the analysis, not the application. An application "
            "may be entirely benign and still be only partly covered, and the "
            "modules listed as not integrated in this release were never run at "
            "all, so the surface they would have covered is simply unknown."
        ),
        warnings=tuple(warnings),
    )


__all__ = [
    "COVERAGE_SCHEMA_VERSION",
    "CoverageGap",
    "CoverageModule",
    "CoverageResult",
    "CoverageState",
    "ModuleRecord",
    "ModuleState",
    "OUTCOME_TO_STATE",
    "PARTIAL_MODULE_CREDIT",
    "compute_coverage",
]
