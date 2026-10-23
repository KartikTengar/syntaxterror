"""The analysis-opacity contract (Phase 10).

Opacity answers one question: **how much of this artifact's behaviour could
not be observed?**

It is deliberately *not* a claim about the application. A packed application
is not thereby malicious, an application whose certificate chain could not be
read is not thereby suspicious, and an analysis that failed to run half its
modules has not thereby discovered anything. Opacity measures the size of
the gap between what the artifact does and what the analysis could see, and
it is reported next to the coverage that explains the gap.

Two independent things can make behaviour unobservable, and the model keeps
them apart because they mean opposite things to an analyst:

* **Concealment** — the artifact itself resisted inspection: it is packed,
  protected, obfuscated, or built to frustrate analysis.
* **Analysis limits** — the analysis could not inspect it: a module was
  unavailable, failed, was skipped, or the input was not supported.

The two are never multiplied or added together. There is no evidence that
they are independent, and inventing that independence would be a fabricated
calculation. The reported value is the **larger** of the two, and both are
reported separately so that a reader can always see which one it was.

The third rule is the one the project rules care most about: **opacity never
feeds the triage priority.** A concealed artifact does not get a higher
priority score, and an unexamined artifact does not get a lower one. They
are separate outputs that are read together.

The computation lives here, in the contract, so that the number is
reproducible from the same inputs by anybody holding it.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from droidtrace_evidence.coverage import CoverageResult, CoverageState

#: The version of the opacity model.
OPACITY_SCHEMA_VERSION = "1.0"

#: The upper bound of the opacity scale.
OPACITY_MAXIMUM = 100.0


class OpacityFamily(str, Enum):
    """Which side of the gap a signal belongs to."""

    #: The artifact resisted inspection.
    CONCEALMENT = "concealment"
    #: The analysis could not inspect the artifact.
    LIMIT = "limit"


class OpacityDimension(str, Enum):
    """One specific reason behaviour could not be observed."""

    #: The artifact is packed.
    PACKER = "packer"
    #: The artifact is obfuscated.
    OBFUSCATION = "obfuscation"
    #: The artifact is protected by a commercial or open protector.
    PROTECTOR = "protector"
    #: The artifact resists analysis (anti-VM, anti-debug, anti-disassembly).
    ANTI_ANALYSIS = "anti_analysis"
    #: The engine's executable was not available in this deployment.
    ENGINE_UNAVAILABLE = "engine_unavailable"
    #: The engine ran and failed.
    ENGINE_FAILED = "engine_failed"
    #: The engine completed only part of its work.
    ENGINE_PARTIAL = "engine_partial"
    #: The engine was not run.
    ENGINE_SKIPPED = "engine_skipped"
    #: The input was not supported by the engine.
    UNSUPPORTED_INPUT = "unsupported_input"


#: Which family each dimension belongs to.
DIMENSION_FAMILY: dict[OpacityDimension, OpacityFamily] = {
    OpacityDimension.PACKER: OpacityFamily.CONCEALMENT,
    OpacityDimension.OBFUSCATION: OpacityFamily.CONCEALMENT,
    OpacityDimension.PROTECTOR: OpacityFamily.CONCEALMENT,
    OpacityDimension.ANTI_ANALYSIS: OpacityFamily.CONCEALMENT,
    OpacityDimension.ENGINE_UNAVAILABLE: OpacityFamily.LIMIT,
    OpacityDimension.ENGINE_FAILED: OpacityFamily.LIMIT,
    OpacityDimension.ENGINE_PARTIAL: OpacityFamily.LIMIT,
    OpacityDimension.ENGINE_SKIPPED: OpacityFamily.LIMIT,
    OpacityDimension.UNSUPPORTED_INPUT: OpacityFamily.LIMIT,
}

#: The weight of one signal of each dimension.
#:
#: The weights are an ordering, not a measurement: a packer is a stronger
#: statement about what an analysis can see than an obfuscator is, because
#: a packer changes what is there to be read at all. They are *not* a
#: likelihood and no corpus exists to calibrate them.
DIMENSION_WEIGHT: dict[OpacityDimension, float] = {
    OpacityDimension.PACKER: 0.6,
    OpacityDimension.PROTECTOR: 0.6,
    OpacityDimension.OBFUSCATION: 0.4,
    OpacityDimension.ANTI_ANALYSIS: 0.5,
    OpacityDimension.ENGINE_UNAVAILABLE: 0.0,
    OpacityDimension.ENGINE_FAILED: 0.0,
    OpacityDimension.ENGINE_PARTIAL: 0.0,
    OpacityDimension.ENGINE_SKIPPED: 0.0,
    OpacityDimension.UNSUPPORTED_INPUT: 0.0,
}

#: The rule identifiers that report a concealment trait, and the dimension
#: each of them belongs to.
#:
#: The mapping is explicit and closed. An engine whose rule identifiers are
#: not listed contributes *no* concealment signal, because a guess would be
#: a fabricated observation. Adding an engine to this table is a change to
#: the opacity model and bumps its version.
CONCEALMENT_RULES: tuple[tuple[str, OpacityDimension], ...] = (
    ("apkid.indicator.packer", OpacityDimension.PACKER),
    ("apkid.indicator.protector", OpacityDimension.PROTECTOR),
    ("apkid.indicator.obfuscator", OpacityDimension.OBFUSCATION),
    ("apkid.indicator.anti_vm", OpacityDimension.ANTI_ANALYSIS),
    ("apkid.indicator.anti_debug", OpacityDimension.ANTI_ANALYSIS),
    ("apkid.indicator.anti_disassembly", OpacityDimension.ANTI_ANALYSIS),
)


def concealment_dimension(rule_id: str) -> OpacityDimension | None:
    """The concealment dimension a rule reports, when it reports one.

    The match is exact on the rule identifier. A rule that is *almost* one
    of the listed identifiers does not report concealment, because the
    difference between "anti_debug" and "anti_debugger_hint" is exactly the
    difference between an observation and a guess.
    """
    for prefix, dimension in CONCEALMENT_RULES:
        if rule_id == prefix:
            return dimension
    return None


class OpacitySignal(BaseModel):
    """One piece of evidence that something could not be observed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dimension: OpacityDimension
    family: OpacityFamily
    #: What was observed, in one sentence.
    description: str = Field(min_length=1, max_length=1024)
    #: How much this signal says about the gap. Zero for the analysis-side
    #: dimensions, which are counted through the coverage matrix instead.
    weight: float = Field(ge=0.0, le=1.0)
    #: The findings that reported it.
    source_finding_ids: tuple[str, ...] = ()
    #: The engine runs that reported it.
    source_engine_run_ids: tuple[str, ...] = ()


class OpacityResult(BaseModel):
    """The whole opacity result and what it means."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = OPACITY_SCHEMA_VERSION
    #: The extent to which behaviour could not be observed, 0 to 100.
    score: float = 0.0
    #: The concealment part: what the artifact itself did to hide.
    concealment_score: float = 0.0
    #: The analysis-limit part: what the analysis could not do.
    limit_score: float = 0.0
    #: The score of each dimension that was observed.
    dimension_scores: dict[str, float] = Field(default_factory=dict)
    state: CoverageState = CoverageState.INDETERMINATE
    signals: tuple[OpacitySignal, ...] = ()
    contributing_finding_ids: tuple[str, ...] = ()
    contributing_engine_run_ids: tuple[str, ...] = ()
    interpretation: str = ""
    limitations: str = ""
    warnings: tuple[str, ...] = ()


def _dimension_scores(signals: tuple[OpacitySignal, ...]) -> dict[str, float]:
    """The score of each dimension that was observed.

    A dimension's score is the sum of the weights of its signals, capped at
    the maximum. The cap is what stops a pile of traits from producing a
    number that means more than "fully concealed".
    """
    weights: dict[OpacityDimension, float] = {}
    for signal in signals:
        weights[signal.dimension] = weights.get(signal.dimension, 0.0) + signal.weight
    return {
        dimension.value: round(min(OPACITY_MAXIMUM, 100.0 * total), 2)
        for dimension, total in sorted(weights.items(), key=lambda item: item[0].value)
    }


def _limit_dimension(state_value: str, outcome: str) -> OpacityDimension | None:
    """The analysis-limit dimension a module gap belongs to.

    The outcome is consulted as well as the state, so that a module whose
    tool was not installed is distinguished from one that was skipped for
    any other reason: the first is a deployment fact and the second is not.
    """
    if state_value == "skipped" and outcome == "tool_unavailable":
        return OpacityDimension.ENGINE_UNAVAILABLE
    mapping = {
        "failed": OpacityDimension.ENGINE_FAILED,
        "skipped": OpacityDimension.ENGINE_SKIPPED,
        "partial": OpacityDimension.ENGINE_PARTIAL,
        "not_applicable": OpacityDimension.UNSUPPORTED_INPUT,
        "not_started": OpacityDimension.ENGINE_SKIPPED,
    }
    return mapping.get(state_value)


def compute_opacity(
    signals: tuple[OpacitySignal, ...],
    coverage: CoverageResult,
) -> OpacityResult:
    """Compute the opacity of one analysed artifact.

    The analysis-limit part is taken from the coverage matrix rather than
    from the signals, so the two outputs cannot disagree about which
    modules did not complete.
    """
    warnings: list[str] = []
    all_signals = list(signals)

    # The analysis-side limits come from the coverage matrix: every module
    # that did not complete is a hole in what the analysis could see.
    for gap in coverage.gaps:
        dimension = _limit_dimension(gap.state.value, gap.outcome)
        if dimension is None:
            continue
        all_signals.append(
            OpacitySignal(
                dimension=dimension,
                family=OpacityFamily.LIMIT,
                description=gap.reason,
                weight=0.0,
                source_engine_run_ids=(),
            )
        )

    scores = _dimension_scores(tuple(all_signals))
    concealment_score = max(
        (
            value
            for dimension, value in scores.items()
            if DIMENSION_FAMILY[OpacityDimension(dimension)] is OpacityFamily.CONCEALMENT
        ),
        default=0.0,
    )
    limit_score = round(100.0 - coverage.completed_module_percent, 2)
    if limit_score < 0.0:
        limit_score = 0.0

    score = max(concealment_score, limit_score)

    if coverage.state is CoverageState.INDETERMINATE:
        state = CoverageState.INDETERMINATE
        warnings.append(
            "no analysis module completed, so nothing is known about this artifact's "
            f"opacity. The value {round(score, 2)} reflects that none of the artifact "
            "could be observed, not a measurement of concealment: whether this "
            "artifact hides anything is unknown, and the state says so."
        )
    elif coverage.state is CoverageState.LIMITED:
        state = CoverageState.LIMITED
    else:
        state = CoverageState.MEASURED

    if (
        not any(signal.family is OpacityFamily.CONCEALMENT for signal in all_signals)
        and coverage.state is CoverageState.MEASURED
    ):
        warnings.append(
            "no concealment trait was reported by the modules that ran. This is what "
            "the evidence shows, not a statement that the artifact conceals nothing: "
            "only the modules that ran could have reported one."
        )

    finding_ids = tuple(
        sorted({finding for signal in all_signals for finding in signal.source_finding_ids})
    )
    engine_run_ids = tuple(
        sorted({run for signal in all_signals for run in signal.source_engine_run_ids})
    )

    return OpacityResult(
        schema_version=OPACITY_SCHEMA_VERSION,
        score=round(score, 2),
        concealment_score=concealment_score,
        limit_score=limit_score,
        dimension_scores=scores,
        state=state,
        signals=tuple(all_signals),
        contributing_finding_ids=finding_ids,
        contributing_engine_run_ids=engine_run_ids,
        interpretation=(
            "This opacity value is the extent to which the behaviour of this artifact "
            "could not be observed by this analysis. It is not a claim about the "
            "application's intent, and it is not part of the triage priority: a "
            "concealed artifact and an unexamined artifact are both gaps in what "
            "DroidTrace could see, and neither of them is evidence of malice. Read it "
            "with the coverage matrix, which says which modules produced the gap."
        ),
        limitations=(
            "The opacity value can only describe what the analysis was able to look "
            "at. The concealment part depends on the modules that ran: an artifact "
            "that is packed in a way no integrated module detects reads as transparent "
            "here. Archive readability, split presence and bytecode availability are "
            "not measurable in this release, because no integrated engine reports "
            "them, and no signal is invented for them."
        ),
        warnings=tuple(warnings),
    )


__all__ = [
    "CONCEALMENT_RULES",
    "DIMENSION_FAMILY",
    "DIMENSION_WEIGHT",
    "OPACITY_MAXIMUM",
    "OPACITY_SCHEMA_VERSION",
    "OpacityDimension",
    "OpacityFamily",
    "OpacityResult",
    "OpacitySignal",
    "compute_opacity",
    "concealment_dimension",
]
