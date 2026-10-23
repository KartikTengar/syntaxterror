"""The deterministic triage-score computation (Phase 10).

The service in the backend loads the records and persists the result; this
module is the arithmetic, so that a score can be reproduced from the policy
digest and the same input by anybody holding the shared contract. That is
the whole point of putting the math here rather than in the service.

The computation has exactly one shape:

    every grouped finding contributes, each contribution is capped and
    explained, and the total is the sum of the contributions that survived

What it deliberately does *not* have is a term that rewards an engine for
having run. A skipped engine contributes nothing and is reported by the
coverage service as a gap; an analysis with no findings after supported
checks explains itself differently from one that never completed those
checks. Neither of those statements is made here, because neither of them
is a score.

Three properties are tested rather than asserted in a docstring:

* **Duplicate resistance.** Findings are deduplicated by their stable
  fingerprint within a group, so the same observation repeated by the same
  engine with a different temporary row id does not move the score. This
  is the reason the group identity is the fingerprint and not the row id.
* **Determinism.** The contributions are sorted by a stable key before
  they are summed, so the total does not depend on the order the
  database returned rows in.
* **Unknowns are visible.** A contribution computed from a fallback
  records which fallback it used, and a contribution that was not scored
  records why. The explanation is part of the result, not a debug aid.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from droidtrace_evidence.models import (
    EvidenceClassification,
    EvidenceStrength,
    NormalizedSeverity,
)
from droidtrace_evidence.scoring_policy import (
    SCORING_POLICY_SCHEMA_VERSION,
    SCORING_SERVICE_VERSION,
    TRIAGE_SCORE_MAXIMUM,
    ScoringPolicy,
    SuppressionRule,
    scoring_configuration_digest,
)
from droidtrace_evidence.version import EVIDENCE_CONTRACT_VERSION

#: The number of decimal places every intermediate value is rounded to.
#: Without it, the same input summed in a different order can differ in
#: the last bits, and "same input, same score" would be false.
CALCULATION_PRECISION = 6

#: The ordinal of a normalized severity, for the "strongest member wins" rule.
#:
#: The order is the order of *how much the report says*, not the order of
#: the operational weights. ``unknown`` is first because an engine that said
#: nothing is the weakest possible report, so any actual severity beats it
#: and the policy's documented ``unknown`` weight is used only when nothing
#: better was reported.
_SEVERITY_ORDINAL: tuple[str, ...] = (
    NormalizedSeverity.UNKNOWN.value,
    NormalizedSeverity.INFO.value,
    NormalizedSeverity.LOW.value,
    NormalizedSeverity.MEDIUM.value,
    NormalizedSeverity.HIGH.value,
    NormalizedSeverity.CRITICAL.value,
)

#: The ordinal of an evidence strength, for the "strongest member wins" rule.
#: ``unknown`` is first for the same reason as above: silence is not a weak
#: statement, it is no statement.
_STRENGTH_ORDINAL: tuple[str, ...] = (
    EvidenceStrength.UNKNOWN.value,
    EvidenceStrength.WEAK.value,
    EvidenceStrength.SINGLE_SOURCE.value,
    EvidenceStrength.CORROBORATED.value,
    EvidenceStrength.CONFIRMED.value,
)

#: The ordinal of an evidence classification. An AI interpretation is the
#: weakest classification, so a group that also carries a real observation
#: is scored on the observation, and a group that carries *only* an AI
#: interpretation is excluded by the policy (ADR-010).
_CLASSIFICATION_ORDINAL: tuple[str, ...] = (
    EvidenceClassification.AI_INTERPRETATION.value,
    EvidenceClassification.HEURISTIC.value,
    EvidenceClassification.INFERRED.value,
    EvidenceClassification.OBSERVED.value,
)

_SCALE_QUANTUM = Decimal(10) ** -CALCULATION_PRECISION
_MAXIMUM = Decimal(str(TRIAGE_SCORE_MAXIMUM))


class ContributionState(str, Enum):
    """What happened to one grouped finding in the score.

    These are first-class values and not booleans, because "excluded" and
    "not scored" are different statements: a suppressed contribution was
    suppressed on purpose and stays visible, while a not-scored
    contribution was refused by the policy and says why.
    """

    INCLUDED = "included"
    CAPPED = "capped"
    NOT_SCORED = "not_scored"
    SUPPRESSED = "suppressed"
    SUPPRESSED_DE_EMPHASIZED = "suppressed_de_emphasized"


class ExclusionReason(str, Enum):
    """Why a grouped finding did not contribute a positive amount."""

    SUPPRESSED_BY_POLICY = "suppressed_by_policy"
    CLASSIFICATION_EXCLUDED = "classification_excluded"
    NO_EVIDENCE_REFERENCE = "no_evidence_reference"
    UNSUPPORTED_SEVERITY = "unsupported_severity"
    UNSUPPORTED_STRENGTH = "unsupported_strength"
    UNSUPPORTED_CLASSIFICATION = "unsupported_classification"
    GROUP_TRUNCATED = "group_truncated"


def _quantum(value: float | Decimal) -> Decimal:
    """A value reduced to the calculation precision, deterministically."""
    return Decimal(str(value)).quantize(_SCALE_QUANTUM, ROUND_HALF_EVEN)


def _round(value: Decimal) -> float:
    """A calculation precision back to a float, for JSON serialisation."""
    return float(_quantum(value))


def _clamp(value: Decimal) -> Decimal:
    """Keep a value on the declared scale."""
    return max(Decimal(0), min(_MAXIMUM, value))


def _severity_ordinal(value: str) -> int:
    try:
        return _SEVERITY_ORDINAL.index(value)
    except ValueError:
        return -1


def _strength_ordinal(value: str) -> int:
    try:
        return _STRENGTH_ORDINAL.index(value)
    except ValueError:
        return -1


def _classification_ordinal(value: str) -> int:
    try:
        return _CLASSIFICATION_ORDINAL.index(value)
    except ValueError:
        return -1


# ── The input model ────────────────────────────────────────────────────────


class ScoreableFinding(BaseModel):
    """One finding reduced to what the score needs.

    The backend builds these from the persisted ``Finding`` rows. The
    reduction is deliberate and lossless for scoring: the finding's own
    payload is never copied into a score table, only its identity and the
    handful of policy inputs travel with the contribution.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str = Field(min_length=64, max_length=64)
    engine: str = Field(min_length=1, max_length=50)
    rule_id: str = Field(min_length=1, max_length=512)
    category: str = Field(min_length=1, max_length=64)
    issue_key: str = Field(min_length=1, max_length=2048)
    severity: str = Field(min_length=1, max_length=32)
    evidence_strength: str = Field(min_length=1, max_length=32)
    evidence_classification: str = Field(min_length=1, max_length=32)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    #: How many evidence references the finding carries. Zero means the
    #: finding asserts something with nothing behind it.
    evidence_reference_count: int = Field(default=0, ge=0)
    #: The raw reports the finding's evidence points at. These are the
    #: references a contribution traces to, so a finding that cites its
    #: evidence only through its evidence items still traces.
    evidence_object_ids: tuple[str, ...] = ()
    #: The engine's own values, kept strictly as source-provided
    #: information and never blended into the DroidTrace priority.
    native_score: float | None = None
    native_severity: str | None = Field(default=None, max_length=128)
    #: The raw report the observation was derived from, when there is one.
    raw_output_object_id: str | None = Field(default=None, max_length=64)


class ScoreableGroup(BaseModel):
    """A group of findings that describe the same underlying issue.

    The group identity is the evidence contract's own group id, computed
    from the subject artifact digest and the normalized issue key. Two
    findings in one group are, by construction, the same issue: that is
    what makes "one contribution per group" the deduplication rule of this
    phase rather than a heuristic.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: str | None = Field(default=None, min_length=64, max_length=64)
    issue_key: str = Field(min_length=1, max_length=2048)
    #: The kind of group from the evidence contract, when it was grouped.
    kind: str | None = Field(default=None, max_length=32)
    findings: tuple[ScoreableFinding, ...]

    def __post_init__(self) -> None:
        """A group of one is illegal: it carries no deduplication meaning."""
        if not self.findings:
            raise ValueError("a scoreable group must contain at least one finding")


# ── The result model ───────────────────────────────────────────────────────


class ScoreContribution(BaseModel):
    """What one grouped finding contributed, and everything that decided it.

    Every field here is an audit value. The ``explanation`` field is a short
    human-readable sentence naming the weight, the factors and any cap that
    was applied, so an analyst can read why the number is what it is
    without replaying the arithmetic.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    contribution_id: str
    group_id: str | None = None
    issue_key: str
    rule_id: str
    category: str
    engines: tuple[str, ...] = ()
    supporting_finding_ids: tuple[str, ...] = ()
    contribution_count: int = 0

    severity: str
    severity_source: str
    evidence_strength: str
    evidence_strength_source: str
    classification: str
    classification_source: str
    confidence: float | None = None
    confidence_source: str
    confidence_was_fallback: bool = False

    severity_weight: float
    strength_factor: float
    confidence_factor: float
    classification_factor: float
    corroboration_factor: float
    corroboration_source: str
    suppression_factor: float
    suppression_source: str

    #: The amount this group would have contributed before the group cap
    #: and before any suppression. A suppressed group keeps this value so
    #: the reader can see what was taken out and why.
    raw_amount: float
    applied_cap: float | None = None
    amount: float
    state: ContributionState
    exclusion_reason: ExclusionReason | None = None
    explanation: str
    evidence_references: tuple[str, ...] = ()
    native_scores: tuple[dict[str, object], ...] = ()


class ScoreResult(BaseModel):
    """The complete, reproducible triage score and its explanation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    score: float
    band: str
    band_meaning: str
    policy_name: str
    policy_version: str
    policy_digest: str
    schema_version: str
    service_version: str
    evidence_schema_version: str
    normalizer_version: str
    interpretation: str
    limitations: str

    contributions: tuple[ScoreContribution, ...] = ()
    included_count: int = 0
    capped_count: int = 0
    suppressed_count: int = 0
    not_scored_count: int = 0
    #: The grouped findings the policy refused to score because it would
    #: have had to score more than ``max_contributed_groups``. A truncated
    #: score says so; it never reports the first N as the whole answer.
    truncated_group_count: int = 0
    #: Every fallback that was applied, so a reader can see what was guessed.
    applied_fallbacks: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


# ── The helpers ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Evaluated:
    """A group after the policy's factors were applied, before capping."""

    contribution: ScoreContribution
    sort_key: tuple[str, str, str]
    fallbacks: tuple[str, ...]


def _deduplicate(findings: tuple[ScoreableFinding, ...]) -> tuple[ScoreableFinding, ...]:
    """One contribution per stable finding identity.

    A finding's temporary database row id is not its identity: its
    fingerprint is. Two rows of the *same* engine with the same fingerprint
    are the same observation, and counting them twice is exactly what this
    phase exists to prevent.

    Two *different* engines that produced the same fingerprint are not a
    duplicate: they are two independent observations of the same thing, and
    they are what corroboration counts. Collapsing them would destroy the
    evidence the phase is built to weigh, so the key is the engine together
    with the fingerprint. Keeping the first by sorted order makes the choice
    deterministic.
    """
    unique = sorted({(finding.engine, finding.finding_id): finding for finding in findings}.items())
    return tuple(finding for _, finding in unique)


def _strongest_member(
    findings: tuple[ScoreableFinding, ...],
    attribute: str,
    ordinal: Callable[[str], int],
) -> tuple[str, str]:
    """The strongest value a group's members report, and where it came from.

    The group speaks with the strongest voice its members have: a group is
    one issue, so if one engine observed it conclusively and another
    heuristically, the issue was conclusively observed. The ``source`` is
    recorded so a reader can tell a reported value from a fallback.

    An empty string means that *no* member reported a value the policy
    understands. That is different from a member reporting ``unknown``,
    which is a value the policy does understand and has a documented
    fallback for.
    """
    best = findings[0]
    best_rank = ordinal(str(getattr(best, attribute)))
    for candidate in findings[1:]:
        rank = ordinal(str(getattr(candidate, attribute)))
        if rank > best_rank:
            best, best_rank = candidate, rank
    if best_rank < 0:
        return "", f"no member reported a {attribute.replace('_', ' ')} the policy understands"
    return str(getattr(best, attribute)), (
        f"the strongest {attribute.replace('_', ' ')} the group's {len(findings)} "
        "member(s) reported"
    )


def _highest_confidence(findings: tuple[ScoreableFinding, ...]) -> tuple[float | None, str]:
    """The highest confidence any member reported, or ``None``.

    Taking the highest is a documented choice, not a default: a group that
    one engine described confidently and another did not report a
    confidence for at all is scored on the engine that did. When *no*
    member reported one, the policy's fallback applies and the fact is
    recorded on the contribution.
    """
    reported = [finding.confidence for finding in findings if finding.confidence is not None]
    if reported:
        return max(reported), "the highest confidence any member reported"
    return None, "no member of this group reported a confidence value"


def _independent_pair_count(engines: tuple[str, ...], policy: ScoringPolicy) -> tuple[int, str]:
    """How many *declared-independent* pairs the group's engines form.

    This is the honest core of corroboration. The count is the number of
    distinct engine pairs that appear in the policy's
    ``independent_source_pairs`` list, bounded by
    ``max_independent_pairs``. An operator who declares no pairs gets zero
    pairs and no bonus, which is the default and the safe answer: two
    engines that share a signature library are one source wearing two
    names, and DroidTrace does not pretend otherwise.
    """
    distinct = sorted(set(engines))
    declared = {frozenset(pair) for pair in policy.corroboration.independent_source_pairs}
    matched: list[frozenset[str]] = []
    for index, left in enumerate(distinct):
        for right in distinct[index + 1 :]:
            pair = frozenset((left, right))
            if pair in declared and pair not in matched:
                matched.append(pair)
    if not matched:
        if len(distinct) > 1:
            return 0, (
                "no corroboration bonus was granted: these engines are not declared "
                "independent in the policy, and DroidTrace does not assume independence "
                "it has not been told about"
            )
        return 0, "a single engine cannot corroborate itself"
    limit = policy.corroboration.max_independent_pairs
    applied = matched[:limit]
    source = (
        f"{len(applied)} declared-independent engine pair(s) corroborate this issue: "
        + ", ".join("/".join(sorted(pair)) for pair in applied)
    )
    if len(matched) > limit:
        source += f" (capped at {limit} pair(s) by the policy)"
    return len(applied), source


def _corroboration_factor(count: int, policy: ScoringPolicy) -> Decimal:
    """The multiplier for ``count`` declared-independent corroborations.

    The first independent pair contributes ``independent_source_bonus``
    and each further pair contributes ``additional_independent_bonus``
    again, so growth is bounded by ``max_independent_pairs`` and can never
    be made arbitrary by adding engines.
    """
    if count <= 0:
        return Decimal(str(policy.corroboration.undeclared_source_factor))
    factor = Decimal(str(policy.corroboration.independent_source_bonus))
    for _ in range(1, count):
        factor *= Decimal(str(policy.corroboration.additional_independent_bonus))
    return factor


def _rule_matches(
    rule: SuppressionRule, group_id: str | None, findings: tuple[ScoreableFinding, ...]
) -> ScoreableFinding | None:
    """The member a suppression rule matches, when it matches one.

    The match is exact and case-sensitive: a rule that is *almost* the
    target of a suppression does not suppress. A rule that hides materially
    different evidence is the failure mode this phase guards against.

    Every member is tried, not only the group's primary finding. A rule
    that names an engine suppresses that engine's observation wherever it
    sits in the group; matching only the primary would make the effect of a
    rule depend on the order two fingerprints happen to sort in.
    """
    for finding in findings:
        if rule.match_field == "issue_key":
            matched = finding.issue_key == rule.match_value
        elif rule.match_field == "rule_id":
            matched = finding.rule_id == rule.match_value
        elif rule.match_field == "category":
            matched = finding.category == rule.match_value
        elif rule.match_field == "engine":
            matched = finding.engine == rule.match_value
        else:
            matched = group_id is not None and group_id == rule.match_value
        if matched:
            return finding
    return None


def _suppression_match(
    group_id: str | None,
    findings: tuple[ScoreableFinding, ...],
    policy: ScoringPolicy,
) -> tuple[float, str]:
    """The suppression factor for one group, and which rule applied.

    A suppressed group keeps its identity and its evidence; only the number
    it contributes changes, and the rule that changed it is named. Where
    two rules match, the one with the lower rule id wins, so the outcome
    is deterministic and does not depend on list order.
    """
    if not policy.suppressions:
        return 1.0, "no suppression rule matched"
    exclude: SuppressionRule | None = None
    emphasis: SuppressionRule | None = None
    matched_member: ScoreableFinding | None = None
    for rule in policy.suppressions:
        member = _rule_matches(rule, group_id, findings)
        if member is None:
            continue
        if rule.effect == "exclude":
            if exclude is None or rule.rule_id < exclude.rule_id:
                exclude = rule
                matched_member = member
        elif emphasis is None or rule.rule_id < emphasis.rule_id:
            emphasis = rule
            matched_member = member
    if exclude is not None:
        return 0.0, (
            f"suppressed by rule '{exclude.rule_id}' (effect=exclude): {exclude.reason} "
            f"[policy {exclude.policy_name}, raised by {exclude.created_by}]; the finding, "
            "its report and its evidence are untouched"
            + (
                f". The rule matched the observation of engine '{matched_member.engine}'"
                if matched_member is not None and exclude.match_field == "engine"
                else ""
            )
        )
    if emphasis is not None:
        return emphasis.de_emphasis_factor, (
            f"de-emphasised by rule '{emphasis.rule_id}' "
            f"(factor={emphasis.de_emphasis_factor}): {emphasis.reason} "
            f"[policy {emphasis.policy_name}, raised by {emphasis.created_by}]"
            + (
                f". The rule matched the observation of engine '{matched_member.engine}'"
                if matched_member is not None and emphasis.match_field == "engine"
                else ""
            )
        )
    return 1.0, "no suppression rule matched"


def _classification_factor(
    value: str, policy: ScoringPolicy
) -> tuple[Decimal, ExclusionReason | None]:
    """The factor for a classification, and why it may be excluded.

    Per ADR-010 an AI interpretation is excluded by default: it must never
    modify a canonical finding or a score. Everything else is discounted
    rather than excluded, because an inference is weaker than an
    observation but is not worthless.
    """
    requirements = policy.evidence_requirements
    if value == EvidenceClassification.OBSERVED.value:
        return Decimal(str(requirements.observed_factor)), None
    if value == EvidenceClassification.INFERRED.value:
        return Decimal(str(requirements.inferred_factor)), None
    if value == EvidenceClassification.HEURISTIC.value:
        return Decimal(str(requirements.heuristic_factor)), None
    if value == EvidenceClassification.AI_INTERPRETATION.value:
        if not requirements.include_ai_interpretations:
            return Decimal(0), ExclusionReason.CLASSIFICATION_EXCLUDED
        return Decimal(str(requirements.ai_interpretation_factor)), None
    return Decimal(0), ExclusionReason.UNSUPPORTED_CLASSIFICATION


def _contribution_id(group: ScoreableGroup, primary: ScoreableFinding) -> str:
    """The stable identity of one contribution.

    Derived from the group identity and the primary finding, so the same
    group always produces the same contribution id and two score results
    can be compared contribution by contribution.
    """
    material = "|".join(
        (
            "droidtrace-contribution-v1",
            group.group_id or group.issue_key,
            group.issue_key,
            primary.rule_id,
            primary.finding_id,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _explain(
    *,
    state: ContributionState,
    exclusion: ExclusionReason | None,
    severity: str,
    severity_weight: Decimal,
    strength_factor: Decimal,
    confidence_factor: Decimal,
    confidence_was_fallback: bool,
    classification_factor: Decimal,
    corroboration_factor: Decimal,
    corroboration_source: str,
    suppression_factor: Decimal,
    suppression_source: str,
    applied_cap: float | None,
    finding_count: int,
    engine_count: int,
) -> str:
    """One sentence that says what the number is and what decided it.

    Every factor that changed the amount is named, including the ones that
    did not apply: an analyst who reads the sentence must be able to
    reproduce the arithmetic from it, and a factor that is missing from the
    sentence is a factor the reader cannot check.
    """
    parts = [
        f"{finding_count} finding(s) from {engine_count} engine(s) describe one issue",
        f"severity='{severity}' (weight {severity_weight})",
        f"evidence-strength factor {strength_factor}",
        "confidence factor "
        + str(confidence_factor)
        + (" — fallback, no member reported a confidence" if confidence_was_fallback else ""),
        f"classification factor {classification_factor}",
        f"corroboration factor {corroboration_factor}",
    ]
    if corroboration_factor != 1:
        parts.append(f"corroboration factor {corroboration_factor} ({corroboration_source})")
    if suppression_factor != 1:
        parts.append(f"suppression factor {suppression_factor} ({suppression_source})")
    if applied_cap is not None:
        parts.append(f"capped at {applied_cap} by the group cap")
    if exclusion is ExclusionReason.SUPPRESSED_BY_POLICY:
        parts.append("contributed nothing because a suppression rule excluded it")
    elif exclusion is ExclusionReason.CLASSIFICATION_EXCLUDED:
        parts.append(
            "not scored because the policy excludes AI interpretations by default (ADR-010)"
        )
    elif exclusion is ExclusionReason.NO_EVIDENCE_REFERENCE:
        parts.append("not scored because it carries no evidence reference to trace")
    elif exclusion is ExclusionReason.UNSUPPORTED_SEVERITY:
        parts.append("not scored because its severity is outside the policy's vocabulary")
    elif exclusion is ExclusionReason.UNSUPPORTED_STRENGTH:
        parts.append("not scored because its evidence strength is outside the vocabulary")
    elif exclusion is ExclusionReason.UNSUPPORTED_CLASSIFICATION:
        parts.append("not scored because its classification is outside the vocabulary")
    elif exclusion is ExclusionReason.GROUP_TRUNCATED:
        parts.append("not scored because the policy caps the number of contributed groups")
    elif state is ContributionState.CAPPED:
        parts.append("the contribution was capped, not excluded: the evidence stands")
    return "; ".join(parts) + "."


def _evaluate_group(group: ScoreableGroup, policy: ScoringPolicy) -> _Evaluated:
    """Apply the policy to one group of findings."""
    findings = _deduplicate(group.findings)
    primary = findings[0]

    # The members that may influence the score. An AI interpretation is
    # excluded from them when the policy excludes AI interpretations
    # (ADR-010): it must never raise the severity of a group, never
    # strengthen its evidence and never confirm its confidence. A group
    # that carries *only* an AI interpretation therefore has no member left
    # to score, and is refused as a whole.
    ai_excluded = not policy.evidence_requirements.include_ai_interpretations
    scoring_members = tuple(
        finding
        for finding in findings
        if not (
            ai_excluded
            and finding.evidence_classification == EvidenceClassification.AI_INTERPRETATION.value
        )
    )
    excluded_ai = [finding for finding in findings if finding not in scoring_members]
    members = scoring_members or findings

    severity, severity_source = _strongest_member(members, "severity", _severity_ordinal)
    strength, strength_source = _strongest_member(members, "evidence_strength", _strength_ordinal)
    classification, classification_source = _strongest_member(
        members, "evidence_classification", _classification_ordinal
    )
    confidence, confidence_source = _highest_confidence(members)
    suppression_factor, suppression_source = _suppression_match(group.group_id, findings, policy)

    # The engines that *contributed*. An AI interpretation that the policy
    # excludes is not one of them: an AI brief must not be able to
    # corroborate a canonical observation, let alone raise its score
    # (ADR-010).
    engines = tuple(sorted({finding.engine for finding in members}))
    pair_count, corroboration_source = _independent_pair_count(engines, policy)

    evidence_references = tuple(
        sorted(
            {
                reference
                for finding in members
                for reference in (
                    *finding.evidence_object_ids,
                    *(
                        (finding.raw_output_object_id,)
                        if finding.raw_output_object_id is not None
                        else ()
                    ),
                )
            }
        )
    )
    reference_count = sum(finding.evidence_reference_count for finding in members)
    native_scores: tuple[dict[str, object], ...] = tuple(
        {
            "engine": finding.engine,
            "rule_id": finding.rule_id,
            "native_severity": finding.native_severity,
            "native_score": finding.native_score,
            "note": (
                "the engine's own value, reported as source-provided information and "
                "never blended into the DroidTrace triage priority"
            ),
        }
        for finding in findings
        if finding.native_score is not None or finding.native_severity is not None
    )

    fallbacks: list[str] = []
    exclusion: ExclusionReason | None = None

    if excluded_ai and not scoring_members:
        # Nothing but AI interpretations: the group is refused whole.
        exclusion = ExclusionReason.CLASSIFICATION_EXCLUDED
    elif excluded_ai:
        fallbacks.append(
            "evidence: the group also carries AI interpretation(s), which the policy "
            "excludes by default (ADR-010). They did not contribute to the severity, "
            "the evidence strength, the confidence or the amount of this contribution",
        )

    # ── The severity weight ──
    severity_weight = Decimal(str(policy.severity_weights.unknown))
    if not severity:
        exclusion = ExclusionReason.UNSUPPORTED_SEVERITY
    elif severity == NormalizedSeverity.UNKNOWN.value:
        fallbacks.append(
            "severity: the strongest severity the group reported is 'unknown'; the "
            "policy's documented 'unknown' weight was used, which is neither the "
            "minimum nor the maximum",
        )
    else:
        severity_weight = Decimal(str(getattr(policy.severity_weights, severity)))

    # ── The evidence-strength factor ──
    if not strength:
        exclusion = exclusion or ExclusionReason.UNSUPPORTED_STRENGTH
        strength_factor = Decimal(0)
    elif strength == EvidenceStrength.UNKNOWN.value:
        fallbacks.append(
            "evidence strength: the strongest strength the group reported is 'unknown'; "
            "the policy's documented 'unknown' factor was used, which is neither zero "
            "nor the full weight",
        )
        strength_factor = Decimal(str(policy.evidence_strength_factors.unknown))
    else:
        strength_factor = Decimal(str(getattr(policy.evidence_strength_factors, strength)))

    # ── The classification factor ──
    classification_factor, classification_exclusion = _classification_factor(classification, policy)
    if classification_exclusion is not None:
        exclusion = exclusion or classification_exclusion

    # ── The confidence factor ──
    confidence_value, confidence_fallback = policy.confidence.factor_for(confidence)
    confidence_factor = Decimal(str(confidence_value))
    if confidence_fallback:
        fallbacks.append(
            "confidence: no member reported a confidence value; the policy's documented "
            "fallback factor was used, which is neither zero nor the full weight",
        )

    # ── The evidence requirement ──
    if policy.evidence_requirements.require_evidence_reference and not (
        evidence_references or reference_count
    ):
        exclusion = exclusion or ExclusionReason.NO_EVIDENCE_REFERENCE
        fallbacks.append(
            "evidence: no member carries an evidence reference, so the policy refused "
            "to score a claim it cannot trace",
        )

    # ── The amount, before any cap and before any suppression ──
    raw_amount = (
        severity_weight
        * strength_factor
        * confidence_factor
        * classification_factor
        * _corroboration_factor(pair_count, policy)
    )
    raw_amount = _quantum(raw_amount)

    applied_cap: float | None = None
    capped_amount = raw_amount
    if raw_amount > Decimal(str(policy.caps.group_cap)):
        capped_amount = Decimal(str(policy.caps.group_cap))
        applied_cap = policy.caps.group_cap

    # ── The state ──
    # The state is decided by what the policy concluded, not by how big the
    # number is. A suppressed group is distinguished from a capped one,
    # because a capped group still stands and a suppressed one was decided.
    amount = capped_amount
    if exclusion is not None:
        state = ContributionState.NOT_SCORED
        amount = Decimal(0)
    elif suppression_factor == 0.0:
        state = ContributionState.SUPPRESSED
        exclusion = ExclusionReason.SUPPRESSED_BY_POLICY
        amount = Decimal(0)
    elif suppression_factor < 1.0:
        state = ContributionState.SUPPRESSED_DE_EMPHASIZED
        amount = _quantum(capped_amount * Decimal(str(suppression_factor)))
    elif applied_cap is not None:
        state = ContributionState.CAPPED
    else:
        state = ContributionState.INCLUDED

    contribution = ScoreContribution(
        contribution_id=_contribution_id(group, primary),
        group_id=group.group_id,
        issue_key=group.issue_key,
        rule_id=primary.rule_id,
        category=primary.category,
        engines=engines,
        supporting_finding_ids=tuple(finding.finding_id for finding in members),
        contribution_count=len(members),
        severity=severity or NormalizedSeverity.UNKNOWN.value,
        severity_source=severity_source,
        evidence_strength=strength or EvidenceStrength.UNKNOWN.value,
        evidence_strength_source=strength_source,
        classification=classification or EvidenceClassification.HEURISTIC.value,
        classification_source=classification_source,
        confidence=confidence,
        confidence_source=(
            confidence_source
            + (" (the policy fallback was applied)" if confidence_fallback else "")
        ),
        confidence_was_fallback=confidence_fallback,
        severity_weight=_round(severity_weight),
        strength_factor=_round(strength_factor),
        confidence_factor=_round(confidence_factor),
        classification_factor=_round(classification_factor),
        corroboration_factor=_round(_corroboration_factor(pair_count, policy)),
        corroboration_source=corroboration_source,
        suppression_factor=suppression_factor,
        suppression_source=suppression_source,
        raw_amount=_round(raw_amount),
        applied_cap=applied_cap,
        amount=_round(_clamp(amount)),
        state=state,
        exclusion_reason=exclusion,
        explanation=_explain(
            state=state,
            exclusion=exclusion,
            severity=severity or NormalizedSeverity.UNKNOWN.value,
            severity_weight=severity_weight,
            strength_factor=strength_factor,
            confidence_factor=confidence_factor,
            confidence_was_fallback=confidence_fallback,
            classification_factor=classification_factor,
            corroboration_factor=_corroboration_factor(pair_count, policy),
            corroboration_source=corroboration_source,
            suppression_factor=Decimal(str(suppression_factor)),
            suppression_source=suppression_source,
            applied_cap=applied_cap,
            finding_count=len(members),
            engine_count=len({finding.engine for finding in members}),
        ),
        evidence_references=evidence_references,
        native_scores=native_scores,
    )
    return _Evaluated(
        contribution=contribution,
        sort_key=(group.issue_key, primary.rule_id, primary.finding_id),
        fallbacks=tuple(fallbacks),
    )


def _as_truncated(contribution: ScoreContribution) -> ScoreContribution:
    """A contribution that was not scored because the policy ran out of room."""
    return contribution.model_copy(
        update={
            "amount": 0.0,
            "applied_cap": None,
            "state": ContributionState.NOT_SCORED,
            "exclusion_reason": ExclusionReason.GROUP_TRUNCATED,
            "explanation": (
                f"{contribution.explanation} This group was not scored: the policy caps "
                "the number of groups that may contribute to a score, and this one fell "
                "outside the cap. It is reported here so the score is not mistaken for a "
                "summary of every group the analysis found."
            ),
        }
    )


def compute_triage_score(
    policy: ScoringPolicy,
    groups: tuple[ScoreableGroup, ...],
    *,
    normalizer_version: str,
    evidence_schema_version: str = EVIDENCE_CONTRACT_VERSION,
    service_version: str = SCORING_SERVICE_VERSION,
    extra_warnings: tuple[str, ...] = (),
) -> ScoreResult:
    """Compute the triage priority for one set of grouped findings.

    The whole function is deterministic: it is a pure function of the policy
    and the input. It does not read the clock, the environment, the database
    or the filesystem, so the same input and the same policy always produce
    the same score and the same explanation.
    """
    # A deterministic input order for the work and for the explanation:
    # issue key, then group id. The total does not depend on it, but a
    # reader comparing two results does.
    ordered_groups = sorted(groups, key=lambda item: (item.issue_key, item.group_id or ""))
    evaluated = [_evaluate_group(group, policy) for group in ordered_groups]

    contributing = [index for index, item in enumerate(evaluated) if item.contribution.amount > 0]
    limit = policy.caps.max_contributed_groups
    truncated_indices: list[int] = []
    if len(contributing) > limit:
        # The groups that survive the cap are the ones that contribute most,
        # not the ones that happen to sort first. The order is total, so
        # the choice does not depend on the order the rows arrived in.
        contributing.sort(
            key=lambda index: (-evaluated[index].contribution.amount, evaluated[index].sort_key)
        )
        truncated_indices = contributing[limit:]
        contributing = contributing[:limit]
        # Every group that fell outside the cap becomes a *not scored*
        # contribution with an amount of zero, so the explanation and the
        # score always reconcile: a reader who adds up the amounts of the
        # contributions gets the score. Only a bounded number of them are
        # listed individually, and the warning names how many there were.
        for index in truncated_indices:
            item = evaluated[index]
            evaluated[index] = _Evaluated(
                contribution=_as_truncated(item.contribution),
                sort_key=item.sort_key,
                fallbacks=item.fallbacks,
            )

    # The total is the sum of the contributions that survived, taken in a
    # fixed order, and bounded by the policy's total cap.
    total = Decimal(0)
    for index in sorted(contributing, key=lambda entry: evaluated[entry].sort_key):
        total += Decimal(str(evaluated[index].contribution.amount))
    # The uncapped total is kept as it is, so that a total above the cap
    # can be reported rather than silently bounded. The policy's cap is
    # validated to be at most the scale maximum, so applying it is what
    # keeps the score on the scale.
    uncapped_total = _quantum(total)
    total = min(uncapped_total, Decimal(str(policy.caps.total_cap)))

    truncated_set = set(truncated_indices)
    marker_set = set(truncated_indices[: policy.caps.truncation_marker_limit])
    contributions = tuple(
        evaluated[index].contribution
        for index in range(len(evaluated))
        if index not in truncated_set or index in marker_set
    )
    warnings: list[str] = []
    if truncated_indices:
        warnings.append(
            f"{len(truncated_indices)} grouped finding(s) were not scored because the "
            f"policy caps the number of contributed groups at {limit}. The groups that "
            "were scored are the ones that contribute most; the rest were left out. "
            "The score is the sum of the groups that were scored and is not a summary "
            "of every group this analysis found; treat it as a lower bound on the "
            "evidence not represented."
        )
    if uncapped_total > Decimal(str(policy.caps.total_cap)):
        warnings.append(
            f"the contributions totalled {uncapped_total} and the policy's total cap of "
            f"{policy.caps.total_cap} was applied, so the score is saturated. A "
            "saturated score is a floor on the evidence and not a measure of it: it "
            "says the evidence exceeds the scale, not that the artifacts are equally "
            "severe."
        )

    fallback_messages = sorted({message for item in evaluated for message in item.fallbacks})

    score = _round(total)
    return ScoreResult(
        score=score,
        band=policy.band_for(score),
        band_meaning=policy.band_meaning(score),
        policy_name=policy.policy_name,
        policy_version=policy.policy_version,
        policy_digest=scoring_configuration_digest(policy),
        schema_version=SCORING_POLICY_SCHEMA_VERSION,
        service_version=service_version,
        evidence_schema_version=evidence_schema_version,
        normalizer_version=normalizer_version,
        interpretation=policy.interpretation,
        limitations=policy.limitations,
        contributions=contributions,
        included_count=sum(1 for item in contributions if item.state is ContributionState.INCLUDED),
        capped_count=sum(1 for item in contributions if item.state is ContributionState.CAPPED),
        suppressed_count=sum(
            1
            for item in contributions
            if item.state
            in (ContributionState.SUPPRESSED, ContributionState.SUPPRESSED_DE_EMPHASIZED)
        ),
        not_scored_count=sum(
            1 for item in contributions if item.state is ContributionState.NOT_SCORED
        ),
        truncated_group_count=len(truncated_indices),
        applied_fallbacks=tuple(fallback_messages),
        warnings=tuple(warnings) + tuple(extra_warnings),
    )


__all__ = [
    "CALCULATION_PRECISION",
    "ContributionState",
    "ExclusionReason",
    "SCORING_SERVICE_VERSION",
    "ScoreContribution",
    "ScoreResult",
    "ScoreableFinding",
    "ScoreableGroup",
    "compute_triage_score",
]
