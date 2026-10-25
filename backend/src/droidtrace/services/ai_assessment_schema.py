"""The versioned AI assessment contract (Phase D; ADR-023).

An assessment is *advisory* case-level analysis of persisted finding
metadata. It is never evidence, never a finding and never an input to
scoring. The schema exists so that a model's output can be checked against
the report it was allowed to read before any of it is stored:

* every statement carries **claim-level provenance** — an analyst must be able
  to tell a restatement of evidence from an inference, a hypothesis and an
  explicit gap;
* ``observed``, ``inferred`` and ``hypothesis`` must cite at least one finding
  that is present in the report, and any citation must resolve;
* a statement that fails that check is **withheld**: it is kept as metadata
  (why it was refused, what it cited, what it claimed to be) and is not
  rendered as factual output;
* ``unknown`` and ``limitation`` are first-class outcomes, never a silent
  empty success — "the evidence does not say" is a valid and useful answer.

Provenance is a statement about *how* a statement relates to the evidence. It
is not a calibrated confidence and it does not turn a model's sentence into a
finding.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ASSESSMENT_SCHEMA_VERSION = "1.0"
#: Bumped when the assessment prompt changes. Stored assessments keep the
#: version they were generated with; new rows record the new one.
ASSESSMENT_PROMPT_TEMPLATE_VERSION = "1.1"

#: How a statement relates to the evidence it was derived from.
#:
#: ``observed``   — a restatement of a persisted finding.
#: ``inferred``   — a conclusion drawn from one or more findings.
#: ``hypothesis`` — a possibility the evidence does not establish.
#: ``unknown``    — an explicit gap: the evidence does not answer this.
#: ``limitation`` — a constraint on what this analysis can say at all.
Provenance = Literal["observed", "inferred", "hypothesis", "unknown", "limitation"]

#: What the model must understand each provenance value to mean. The same
#: text is used in the prompt and in the documentation, so the two cannot
#: drift apart.
PROVENANCE_DEFINITIONS: dict[Provenance, str] = {
    "observed": (
        "A restatement of something a cited finding already records. It adds "
        "no conclusion of its own."
    ),
    "inferred": (
        "A conclusion the analyst can draw from cited findings. It is not "
        "recorded verbatim by any single finding."
    ),
    "hypothesis": (
        "A possibility the cited findings are consistent with but do not "
        "establish. It must not be written as though it happened."
    ),
    "unknown": (
        "A question the provided evidence does not answer. State the gap " "instead of guessing."
    ),
    "limitation": (
        "A constraint on this analysis: missing coverage, an omitted surface, "
        "or a boundary of what the inputs can support."
    ),
}

#: Provenance values that must be grounded in at least one finding.
GROUNDED_PROVENANCE: frozenset[str] = frozenset({"observed", "inferred", "hypothesis"})

AssessmentStatus = Literal["generated", "insufficient_evidence", "rejected"]
SupportState = Literal["supported", "rejected"]


class AssessmentStatement(BaseModel):
    """One statement, the provenance it claims, and the findings behind it."""

    model_config = ConfigDict(frozen=True)

    statement_id: str
    text: str = Field(..., min_length=1, max_length=4000)
    provenance: Provenance
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    support_state: SupportState = "supported"


class WithheldStatement(BaseModel):
    """A statement the validation refused, kept as metadata only.

    It is deliberately *not* a statement: no sentence of it is rendered as
    analysis output. What is kept is the reason it was refused, what it
    claimed to be, and what it cited — the record a reviewer needs to audit
    the refusal. ``text`` is populated only when the caller explicitly asks
    for disclosure, and it is then shown as a refused item, never as a
    finding or a conclusion.
    """

    model_config = ConfigDict(frozen=True)

    kind: Literal["statement"] = "statement"
    statement_id: str = ""
    reason: str = Field(..., min_length=1, max_length=500)
    #: What the model claimed this statement was, before it was refused.
    claimed_provenance: str = Field(default="", max_length=64)
    evidence_refs: list[str] = Field(default_factory=list)
    #: Present only when disclosure was explicitly requested.
    text: str | None = Field(default=None, max_length=4000)


class Assessment(BaseModel):
    """One saved, evidence-grounded assessment."""

    model_config = ConfigDict(frozen=True)

    schema_version: str = ASSESSMENT_SCHEMA_VERSION
    assessment_id: str
    case_id: str
    report_id: str
    report_digest: str
    analysis_run_id: str
    status: AssessmentStatus
    provider: str
    model: str
    prompt_template_version: str = ASSESSMENT_PROMPT_TEMPLATE_VERSION
    prompt_sha256: str
    response_sha256: str | None = None
    input_digest: str
    external_transfer: bool = False
    consent_recorded: bool = False
    consent_reference: str | None = None
    statements: list[AssessmentStatement] = Field(default_factory=list)
    withheld: list[WithheldStatement] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    created_at: str
    created_by: str


__all__ = [
    "ASSESSMENT_SCHEMA_VERSION",
    "ASSESSMENT_PROMPT_TEMPLATE_VERSION",
    "PROVENANCE_DEFINITIONS",
    "GROUNDED_PROVENANCE",
    "Provenance",
    "AssessmentStatus",
    "SupportState",
    "AssessmentStatement",
    "WithheldStatement",
    "Assessment",
]
