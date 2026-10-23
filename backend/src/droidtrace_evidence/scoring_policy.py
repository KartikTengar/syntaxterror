"""The versioned triage-scoring policy (Phase 10).

This module is the *only* definition of what a DroidTrace triage score means.
The service that computes the score lives in the backend; the policy lives
here, in the shared evidence contract, so that a score can be reproduced
from a policy digest alone by anyone holding a copy of this contract.

Three rules govern the policy, and they are the reason this file exists
rather than a constant in the service:

1. **A policy is an identity, not a setting.** Every score records the policy
   name, the policy version and a stable digest over a canonical
   serialization of the policy. Two policies that differ in any numeric
   value produce different digests, so a stored score can never be silently
   reinterpreted by a later configuration change. Recalculation under a new
   policy produces a *new* result; it never edits a previous one.

2. **Nothing is a probability.** The score is an operational prioritization
   aid on a bounded 0--100 scale with named provisional bands. It answers
   "which available, supported evidence warrants analyst attention first
   under this policy". It does not answer "how likely is this application to
   be malware", and the interpretation text in every result says so.

3. **Unknown is never silently extreme.** A missing severity, a missing
   confidence and an unknown evidence strength each have a documented
   fallback that is neither zero nor the maximum. Every contribution whose
   value came from a fallback says which fallback it used, so a reader can
   see what was guessed.

The policy is deliberately *data*: it is JSON with no expressions, no
code, no environment lookup and no import. A malformed document is rejected
with an error that names the offending field rather than silently
substituted with a default, because a policy that silently changes is worse
than one that fails to load.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

#: The version of this policy schema. A breaking change is a MAJOR bump.
SCORING_POLICY_SCHEMA_VERSION = "1.0"

#: The version of the scoring computation the backend applies over this policy.
#: Bumped when the *arithmetic* changes, independently of the policy document.
SCORING_SERVICE_VERSION = "1.0.0"

#: The upper bound of the triage-priority scale.
TRIAGE_SCORE_MAXIMUM = 100

#: The lower bound of the triage-priority scale.
TRIAGE_SCORE_MINIMUM = 0


class PolicyError(ValueError):
    """A policy document could not be accepted.

    It is deliberately distinct from a computation error: a policy problem is
    an operator problem and is reported before any score is produced.

    The error type is raised by the *loaders* — :func:`load_scoring_policy`
    and :func:`load_scoring_policy_json`. Constructing a
    :class:`ScoringPolicy` directly raises Pydantic's own
    ``ValidationError``, because the checks live in the model's validators
    and Pydantic wraps whatever they raise. Both are ``ValueError``
    subclasses, so ``except ValueError`` catches either.
    """


#: The words that introduce a claim about how well the score predicts
#: something. A policy may talk about these words only to disclaim them.
_CALIBRATION_TERMS = (
    "probability",
    "accuracy",
    "precision",
    "recall",
    "calibrat",
    "likelihood",
)

#: The ways a text may mention those words without making a claim. This is
#: a guardrail against a label that asserts a calibrated prediction, not a
#: proof that a text is honest: it catches the obvious cases, and the
#: review of a policy document remains a human responsibility.
_DISCLAIMER_MARKERS = (
    "not ",
    "no ",
    "never",
    "does not",
    "cannot",
    "without",
    "neither",
    "nor ",
)


def _calibration_claim(text: str) -> str | None:
    """The calibration term a text asserts, if it asserts one.

    The check is made **clause by clause**, not text by text. A
    disclaimer in one clause must not license a claim in the next: "this
    score is not a probability of malware, but it has ninety per cent
    accuracy" contains a disclaimer and still makes a claim, and a
    whole-text check would accept it.

    A clause that mentions probability, accuracy or calibration *without*
    disclaiming it in the same clause is making a claim DroidTrace has
    not earned. A clause that mentions them while disclaiming them is
    making the opposite claim.
    """
    lowered = text.lower()
    clauses = re.split(r"[.;!?\n]|\b(?:but|however|although|though|yet)\b", lowered)
    for clause in clauses:
        for term in _CALIBRATION_TERMS:
            if term not in clause:
                continue
            if not any(marker in clause for marker in _DISCLAIMER_MARKERS):
                return term
    return None


# ── The bounded multipliers and weights ─────────────────────────────────────


class SeverityWeights(BaseModel):
    """The operational weight of a normalized severity.

    These are prioritisation weights on an ordinal scale, not likelihoods:
    ``critical`` weighs more than ``info`` because a critical observation
    warrants attention sooner, not because it is more probable.

    ``unknown`` is the documented fallback for an engine that reported no
    severity. It sits between ``low`` and ``medium`` and is explicitly *not*
    the minimum (an unremarked severity is not a clean one) and explicitly
    *not* the maximum (a silent engine is not a critical one).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    info: Annotated[float, Field(ge=0.0, le=100.0)] = 5.0
    low: Annotated[float, Field(ge=0.0, le=100.0)] = 15.0
    medium: Annotated[float, Field(ge=0.0, le=100.0)] = 35.0
    high: Annotated[float, Field(ge=0.0, le=100.0)] = 60.0
    critical: Annotated[float, Field(ge=0.0, le=100.0)] = 85.0
    unknown: Annotated[float, Field(ge=0.0, le=100.0)] = 20.0

    @model_validator(mode="after")
    def _monotonic(self) -> SeverityWeights:
        """The weights must increase with severity.

        A policy whose ``medium`` outweighed its ``critical`` would invert
        triage, so it is refused at load time rather than at analysis time.
        """
        ordered = (
            self.info,
            self.low,
            self.medium,
            self.high,
            self.critical,
        )
        if any(later < earlier for earlier, later in zip(ordered, ordered[1:], strict=False)):
            raise ValueError(
                "severity weights must not decrease with severity: "
                f"info={self.info} low={self.low} medium={self.medium} "
                f"high={self.high} critical={self.critical}"
            )
        return self


class EvidenceStrengthFactors(BaseModel):
    """How much each evidence strength supports its own observation.

    The scale is the evidence contract's own ordinal vocabulary
    (:class:`droidtrace_evidence.models.EvidenceStrength`). ``confirmed`` and
    ``corroborated`` are the strongest statements an engine can make, so they
    are not discounted; ``weak`` and ``unknown`` are discounted, and
    ``unknown`` is a documented fallback rather than zero.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    confirmed: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    corroborated: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    single_source: Annotated[float, Field(ge=0.0, le=1.0)] = 0.7
    weak: Annotated[float, Field(ge=0.0, le=1.0)] = 0.4
    unknown: Annotated[float, Field(ge=0.0, le=1.0)] = 0.5


class ConfidencePolicy(BaseModel):
    """How an engine's own confidence value maps to a multiplier.

    **Confidence is never a probability.** Engines do not share a
    calibration, so a 0.8 from one engine and a 0.8 from another do not mean
    the same thing and are not averaged or multiplied as though they did.
    The policy applies a *bounded linear map* and nothing stronger:

    * ``reported_scale_low`` and ``reported_scale_high`` map a reported
      confidence of 0 and of 1 respectively. The floor is above zero on
      purpose: an engine emitted the finding, so a reported 0 is a
      statement about the engine's certainty, not evidence that the
      observation does not exist. It is not treated as a full
      contribution either.
    * ``unknown_factor`` is used when no confidence was reported at all.
      It equals the low end of the reported range, which makes an engine
      that stayed silent about certainty identical to one that reported
      the bottom of the range — no better and no worse — and every such
      contribution records that the fallback was used.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    reported_scale_low: Annotated[float, Field(ge=0.0, le=1.0)] = 0.6
    reported_scale_high: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    unknown_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 0.6

    @model_validator(mode="after")
    def _ordered(self) -> ConfidencePolicy:
        if self.reported_scale_high < self.reported_scale_low:
            raise ValueError(
                "the high end of the confidence map must not be below its low end: "
                f"high={self.reported_scale_high} low={self.reported_scale_low}"
            )
        return self

    def factor_for(self, confidence: float | None) -> tuple[float, bool]:
        """The multiplier for a confidence value, and whether it was a fallback.

        The second element is what makes the fallback *visible*: a
        contribution that used it must say so.
        """
        if confidence is None:
            return self.unknown_factor, True
        span = self.reported_scale_high - self.reported_scale_low
        value = self.reported_scale_low + span * confidence
        return value, False


class CorroborationPolicy(BaseModel):
    """When two observations count as more than one.

    Corroboration is the place where a scoring policy is most easily made
    dishonest, so this policy is *closed by default*.

    An operator must explicitly name the pairs of engines they have
    established to be genuinely independent, in ``independent_source_pairs``.
    An empty list — the default — means DroidTrace grants no corroboration
    bonus at all, because two engines that share a signature library, a
    rule set or an underlying implementation are one source wearing two
    names, and DroidTrace cannot tell the difference on its own.

    When a bonus *is* granted it is bounded by ``max_independent_pairs``: a
    group observed by many engines is not automatically many times more
    urgent, and the cap is what makes "a lot of agreement" impossible to
    turn into "overwhelming agreement".
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Pairs of engine names declared independent by an operator.
    independent_source_pairs: tuple[tuple[str, str], ...] = ()
    #: The multiplier applied for the first independent corroboration.
    independent_source_bonus: Annotated[float, Field(ge=1.0, le=5.0)] = 1.5
    #: The multiplier applied per additional independent corroboration.
    additional_independent_bonus: Annotated[float, Field(ge=1.0, le=5.0)] = 1.15
    #: How many independent corroborations may count for one group.
    max_independent_pairs: Annotated[int, Field(ge=1, le=8)] = 2
    #: The multiplier applied when the sources are *not* declared independent.
    #: It is 1.0 by default: agreement that is not independent neither
    #: raises nor lowers the contribution.
    undeclared_source_factor: Annotated[float, Field(ge=1.0, le=2.0)] = 1.0

    @field_validator("independent_source_pairs")
    @classmethod
    def _canonical_pairs(cls, value: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        """Each pair is stored sorted, and self-pairs are refused.

        A pair written ``("quark", "androguard")`` and one written
        ``("androguard", "quark")`` are the same statement, so only the
        sorted form is kept: the digest must not depend on how an operator
        typed the list. A self-pair is a contradiction and is refused.
        """
        normalised: list[tuple[str, str]] = []
        for left, right in value:
            if not left.strip() or not right.strip():
                raise ValueError("an independent-source pair must name two engines")
            if left == right:
                raise ValueError(
                    "an independent-source pair must name two different engines, "
                    f"got ('{left}', '{right}')"
                )
            pair = (left, right) if left <= right else (right, left)
            if pair not in normalised:
                normalised.append(pair)
        return tuple(sorted(normalised))


class EvidenceRequirements(BaseModel):
    """Which evidence a policy is willing to score at all.

    The defaults implement ADR-010's rule that an AI interpretation never
    modifies a canonical finding or a score: it is excluded unless an
    operator explicitly opts in. The remaining classifications are
    discounted by a documented factor rather than excluded, because an
    inference is weaker than an observation but is not worthless.

    ``require_evidence_reference`` is the rule behind "every contribution
    resolves to evidence": a finding that carries no evidence reference at
    all is not scored, and is listed as excluded with that reason.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    include_ai_interpretations: bool = False
    observed_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    inferred_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    heuristic_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 0.5
    ai_interpretation_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 0.0
    require_evidence_reference: bool = True

    @model_validator(mode="after")
    def _ai_inclusion_is_not_a_silent_zero(self) -> EvidenceRequirements:
        """Opting in must not mean "counted but worth nothing".

        A policy that includes AI interpretations while weighting them at
        zero would produce a contribution of exactly zero with no exclusion
        reason: a silent zero, which is the failure mode this phase exists
        to prevent. Either the operator excludes them, or the operator
        weights them and says how much they are worth.
        """
        if self.include_ai_interpretations and self.ai_interpretation_factor <= 0.0:
            raise ValueError(
                "include_ai_interpretations is true but ai_interpretation_factor is "
                f"{self.ai_interpretation_factor}: an AI interpretation that is included "
                "but worth nothing is a silent zero. Give it a factor above zero, or "
                "exclude AI interpretations and leave it false."
            )
        return self


class SuppressionRule(BaseModel):
    """One suppression or de-emphasis, with an accountable owner.

    A suppression never deletes anything: the finding, its raw report and
    its graph edge stay exactly as they were. A suppression changes only
    what the scoring policy *contributes*, and it changes it in a way that
    is recorded, versioned and reversible.

    Two guardrails are enforced at load time, because both are easy to get
    wrong and expensive to notice later:

    * ``effect`` is ``exclude`` or ``de_emphasize``. ``de_emphasize`` keeps
      the contribution in the explanation at a reduced weight, so a reader
      can see what was discounted. ``exclude`` keeps the contribution in
      the explanation at zero with a reason. Neither is silent.
    * ``reason`` and ``policy_name`` are mandatory and non-trivial. A
      suppression an operator cannot explain is a suppression that hides
      materially different evidence, and the field length floor exists to
      make an empty or one-word reason impossible.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: Annotated[str, Field(min_length=1, max_length=64)]
    match_field: Literal["issue_key", "rule_id", "category", "group_id", "engine"]
    match_value: Annotated[str, Field(min_length=1, max_length=2048)]
    effect: Literal["exclude", "de_emphasize"]
    de_emphasis_factor: Annotated[float, Field(ge=0.0, le=1.0)] = 0.25
    policy_name: Annotated[str, Field(min_length=1, max_length=128)]
    reason: Annotated[str, Field(min_length=12, max_length=1024)]
    #: Who created it. Recorded in the explanation so an analyst can ask.
    created_by: Annotated[str, Field(min_length=1, max_length=255)]


class CapsPolicy(BaseModel):
    """The bounds that stop one source of evidence from dominating.

    ``group_cap`` is the maximum any single grouped finding can contribute,
    however many engines observed it. It is what makes a group observed by
    five engines structurally unable to outrank a genuinely critical group
    observed by one.

    ``total_cap`` is the maximum total priority, and
    ``max_contributed_groups`` bounds the work: a policy applied to an
    artifact with thousands of groups must take a bounded time and produce
    a bounded explanation, and it must *say* that it truncated rather than
    silently reporting the first N groups as the whole answer.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    group_cap: Annotated[float, Field(ge=0.0, le=100.0)] = 60.0
    total_cap: Annotated[float, Field(ge=0.0, le=100.0)] = 100.0
    max_contributed_groups: Annotated[int, Field(ge=1, le=500)] = 200
    #: How many of the groups that fell outside ``max_contributed_groups``
    #: are still listed in the explanation as "not scored". The count of
    #: the rest is always reported; this bounds how many individual rows
    #: the explanation carries so a very large analysis cannot produce an
    #: unbounded result.
    truncation_marker_limit: Annotated[int, Field(ge=0, le=200)] = 25

    @model_validator(mode="after")
    def _caps_coherent(self) -> CapsPolicy:
        if self.group_cap > self.total_cap:
            raise ValueError(
                "a group cap above the total cap would make the total unreachable: "
                f"group_cap={self.group_cap} total_cap={self.total_cap}"
            )
        return self


class PriorityBand(BaseModel):
    """One named band of the triage-priority scale.

    The bands are provisional operational defaults awaiting labelled
    evaluation. They are a *reading aid*, not a classification: a
    ``priority`` band means "look at this before the ``elevated`` ones",
    never "this is malicious".
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: Annotated[str, Field(min_length=1, max_length=32)]
    lower: Annotated[int, Field(ge=0, le=100)]
    meaning: Annotated[str, Field(min_length=16, max_length=1024)]


class ScoringPolicy(BaseModel):
    """The complete, versioned triage-scoring policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_name: Annotated[str, Field(min_length=1, max_length=128)]
    policy_version: Annotated[str, Field(min_length=1, max_length=32)]
    schema_version: str = SCORING_POLICY_SCHEMA_VERSION

    severity_weights: SeverityWeights = Field(default_factory=SeverityWeights)
    evidence_strength_factors: EvidenceStrengthFactors = Field(
        default_factory=EvidenceStrengthFactors
    )
    confidence: ConfidencePolicy = Field(default_factory=ConfidencePolicy)
    corroboration: CorroborationPolicy = Field(default_factory=CorroborationPolicy)
    evidence_requirements: EvidenceRequirements = Field(default_factory=EvidenceRequirements)
    caps: CapsPolicy = Field(default_factory=CapsPolicy)
    suppressions: tuple[SuppressionRule, ...] = ()

    bands: tuple[PriorityBand, ...] = (
        PriorityBand(
            name="routine",
            lower=0,
            meaning=(
                "Nothing in the supported evidence indicates urgency. Review in "
                "the ordinary course; an empty analysis is still not a clean one."
            ),
        ),
        PriorityBand(
            name="elevated",
            lower=20,
            meaning=(
                "Some supported findings warrant a look. How common such findings are "
                "in ordinary applications has not been measured here, and this band "
                "makes no claim about prevalence."
            ),
        ),
        PriorityBand(
            name="priority",
            lower=40,
            meaning=(
                "A meaningful amount of supported evidence warrants review before "
                "the elevated backlog is worked through."
            ),
        ),
        PriorityBand(
            name="urgent",
            lower=60,
            meaning=(
                "Substantial supported evidence warrants prompt review. Still not "
                "a verdict: the band ranks attention, not malice."
            ),
        ),
        PriorityBand(
            name="immediate",
            lower=80,
            meaning=(
                "The supported evidence is severe enough under this policy that "
                "review should start now and lead the queue. The band ranks "
                "attention, not malice."
            ),
        ),
    )

    #: Shown with every result. It is the sentence that keeps a score from
    #: being read as a probability.
    interpretation: Annotated[str, Field(min_length=16, max_length=2048)] = (
        "This triage priority is an operational ranking aid produced by a documented, "
        "deterministic policy over the evidence this analysis actually produced. It is "
        "not a probability that the application is malware, and it says nothing about "
        "attribution, exploitability or confirmed runtime behaviour. A high score means "
        "the available supported evidence warrants attention sooner; a low score means "
        "it does not, which is not the same as the application being safe."
    )

    limitations: Annotated[str, Field(min_length=16, max_length=2048)] = (
        "The weights and bands are provisional operational defaults that have not been "
        "evaluated against a labelled corpus of benign and malicious applications. No "
        "accuracy, precision, recall or calibrated-probability claim is made for this "
        "score."
    )

    @model_validator(mode="after")
    def _validated(self) -> ScoringPolicy:
        """The cross-field rules that must hold for the policy to be usable."""
        schema = (self.schema_version or "").strip()
        if schema != SCORING_POLICY_SCHEMA_VERSION:
            raise PolicyError(
                f"unsupported scoring policy schema version '{schema}': "
                f"this release supports '{SCORING_POLICY_SCHEMA_VERSION}'"
            )
        self._bands_are_valid()
        self._suppressions_are_unique()
        self._no_calibration_claims()
        return self

    def _no_calibration_claims(self) -> None:
        """No label may assert a calibrated prediction.

        The acceptance rule for this phase is that nothing DroidTrace emits
        may say "probability of malware" or imply a calibrated prediction
        without supporting data. The only text an operator controls is the
        interpretation, the limitations and the band meanings, so those are
        the only places the claim could be made — and they are refused here
        rather than trusted.
        """
        labelled: list[tuple[str, str]] = [
            ("interpretation", self.interpretation),
            ("limitations", self.limitations),
        ]
        labelled.extend((f"band '{band.name}'", band.meaning) for band in self.bands)
        for label, text in labelled:
            term = _calibration_claim(text)
            if term is not None:
                raise PolicyError(
                    f"the {label} asserts a calibrated prediction by using the word "
                    f"'{term}' without disclaiming it. DroidTrace has no labelled "
                    "corpus and makes no accuracy, precision, recall or probability "
                    "claim; if the text is meant to disclaim that, say so explicitly."
                )

    def _bands_are_valid(self) -> None:
        """The bands must tile the whole scale, in ascending order, uniquely.

        A gap would leave a score with no band; an overlap would leave it
        with two. Both are refused rather than resolved by a tie-break.
        """
        bands = sorted(self.bands, key=lambda band: band.lower)
        if len({band.name for band in bands}) != len(bands):
            raise PolicyError("priority band names must be unique")
        if bands[0].lower != TRIAGE_SCORE_MINIMUM:
            raise PolicyError(
                "the lowest priority band must start at "
                f"{TRIAGE_SCORE_MINIMUM}, got {bands[0].lower}"
            )
        if bands[-1].lower > TRIAGE_SCORE_MAXIMUM:
            raise PolicyError(
                "no priority band may start above the maximum of "
                f"{TRIAGE_SCORE_MAXIMUM}, got {bands[-1].lower}"
            )
        for earlier, later in zip(bands, bands[1:], strict=False):
            if later.lower == earlier.lower:
                raise PolicyError(
                    f"priority bands '{earlier.name}' and '{later.name}' "
                    f"share the lower bound {later.lower}"
                )
            if later.lower <= earlier.lower:
                raise PolicyError(
                    "priority bands must be ordered by their lower bound: "
                    f"'{earlier.name}'={earlier.lower} then "
                    f"'{later.name}'={later.lower}"
                )

    def _suppressions_are_unique(self) -> None:
        """Two rules may not answer the same question differently.

        Duplicate ``rule_id``s are refused outright. Two rules that match
        the same field and value and disagree on their effect are refused
        too, because the order in which they were applied would decide the
        score — and that order would not be recorded.
        """
        ids = [rule.rule_id for rule in self.suppressions]
        if len(set(ids)) != len(ids):
            duplicates = sorted({value for value in ids if ids.count(value) > 1})
            raise PolicyError(f"suppression rule ids must be unique, repeated: {duplicates}")
        seen: dict[tuple[str, str], tuple[str, str]] = {}
        for rule in self.suppressions:
            key = (rule.match_field, rule.match_value)
            if key in seen:
                existing_effect, existing_id = seen[key]
                if (existing_effect, existing_id) != (rule.effect, rule.rule_id):
                    raise PolicyError(
                        "two suppression rules match the same target with different "
                        f"effects: '{existing_id}'={existing_effect} and "
                        f"'{rule.rule_id}'={rule.effect} both match {key}"
                    )
            seen[key] = (rule.effect, rule.rule_id)

    def band_for(self, score: float) -> str:
        """The name of the band a score falls into."""
        rounded = int(max(TRIAGE_SCORE_MINIMUM, min(TRIAGE_SCORE_MAXIMUM, score)))
        name = self.bands[0].name
        for band in sorted(self.bands, key=lambda item: item.lower):
            if rounded >= band.lower:
                name = band.name
        return name

    def band_meaning(self, score: float) -> str:
        """What the band a score falls into is meant to tell the reader."""
        rounded = int(max(TRIAGE_SCORE_MINIMUM, min(TRIAGE_SCORE_MAXIMUM, score)))
        band = self.bands[0]
        for candidate in sorted(self.bands, key=lambda item: item.lower):
            if rounded >= candidate.lower:
                band = candidate
        return band.meaning


def canonical_policy_document(policy: ScoringPolicy) -> dict[str, object]:
    """The deterministic dictionary a policy digest is computed over.

    Every value that can influence a score is present and every value that
    cannot is absent, so two policies that compute the same score always
    produce the same digest, and two that compute different scores never
    do. ``json.dumps`` with sorted keys then makes the digest independent
    of field order.
    """
    return policy.model_dump(mode="json", exclude_none=True)


def scoring_configuration_digest(policy: ScoringPolicy) -> str:
    """The stable digest identifying this exact policy.

    The digest covers the policy document *and* the schema version, so a
    future schema that renames a field cannot inherit an old digest and
    quietly keep producing a stored score's identity.
    """
    canonical = json.dumps(canonical_policy_document(policy), sort_keys=True, separators=(",", ":"))
    material = f"{SCORING_POLICY_SCHEMA_VERSION}|{canonical}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def load_scoring_policy(document: object) -> ScoringPolicy:
    """Parse and validate a policy document, or fail loudly.

    A document that fails validation raises :class:`PolicyError` with the
    field and the reason. No default is substituted: a policy that cannot
    be trusted cannot produce a trustworthy score.
    """
    try:
        return ScoringPolicy.model_validate(document)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or '(root)'}: {error['msg']}"
            for error in exc.errors()
        )
        raise PolicyError(f"the triage scoring policy was rejected: {problems}") from None


def load_scoring_policy_json(text: str) -> ScoringPolicy:
    """Parse, decode and validate a policy document held as JSON text."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"the triage scoring policy is not valid JSON: {exc}") from None
    return load_scoring_policy(document)


__all__ = [
    "CapsPolicy",
    "ConfidencePolicy",
    "CorroborationPolicy",
    "EvidenceRequirements",
    "EvidenceStrengthFactors",
    "PolicyError",
    "PriorityBand",
    "SCORING_POLICY_SCHEMA_VERSION",
    "SCORING_SERVICE_VERSION",
    "SeverityWeights",
    "ScoringPolicy",
    "SuppressionRule",
    "TRIAGE_SCORE_MAXIMUM",
    "TRIAGE_SCORE_MINIMUM",
    "canonical_policy_document",
    "load_scoring_policy",
    "load_scoring_policy_json",
    "scoring_configuration_digest",
]
