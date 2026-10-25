"""The versioned AI brief contract (Phase 13, Slice E; ADR-010).

A brief is *advisory*. It is never evidence, never a finding and never an
input to scoring. The schema exists so that a model's output can be checked
against the report it was allowed to read before any of it is stored:

* every claim names the findings that support it;
* a claim that cites a finding outside the report is rejected, not repaired;
* a section is held to the same rule as a claim;
* a rejected item is recorded with its reason, so a refusal is auditable;
  its text is withheld from ordinary responses and disclosed only when
  explicitly requested;
* passing the support check is labelled as a *structural* result. Citation
  resolution is not proof that the cited finding supports the sentence.

``observed``, ``inferred`` and ``recommendation`` are kept apart because an
analyst must be able to tell a restatement of evidence from a model's
inference. ``insufficient_evidence`` is a first-class outcome, never an
empty success.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

BRIEF_SCHEMA_VERSION = "1.0"
PROMPT_TEMPLATE_VERSION = "1.0"

ClaimType = Literal["observed", "inferred", "recommendation", "insufficient_evidence"]
BriefStatus = Literal["generated", "insufficient_evidence", "rejected"]
#: ``supported`` was the value used before 2026-10-25. It overstated what the
#: check establishes; stored briefs using it are read as ``citation_resolved``.
SupportState = Literal["citation_resolved", "rejected"]

SUPPORT_CHECK_DESCRIPTION = (
    "A citation_resolved claim has finding citations that the server resolved "
    "against this report and a claim type compatible with their evidence "
    "classification. This is a structural check, not proof that the cited "
    "finding semantically supports the sentence."
)


class BriefClaim(BaseModel):
    """One statement and the evidence it is allowed to rely on."""

    model_config = ConfigDict(frozen=True)

    claim_id: str
    text: str = Field(..., min_length=1, max_length=4000)
    claim_type: ClaimType
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    #: The result of the deterministic citation/classification check. It is
    #: deliberately not called "supported": that word would imply semantic
    #: entailment, which this service does not test.
    support_state: SupportState = "citation_resolved"

    @field_validator("support_state", mode="before")
    @classmethod
    def _read_legacy_support_state(cls, value: Any) -> Any:
        """Read pre-2026-10-25 briefs without rewriting their stored payload."""
        if value == "supported":
            return "citation_resolved"
        return value


class BriefRejectedItem(BaseModel):
    """A claim or section that failed the evidence-reference check.

    The record keeps enough metadata for a reviewer to audit the refusal:
    its kind, what the model claimed it was, its citations and the reason.
    ``text`` stays in the stored payload but is withheld (``None``) in
    ordinary API responses; it is returned only for an explicit disclosure
    request.
    """

    model_config = ConfigDict(frozen=True)

    kind: Literal["claim", "section"]
    text: str | None = Field(default=None, max_length=4000)
    claimed_type: str = Field(default="", max_length=64)
    reason: str = Field(..., min_length=1, max_length=500)
    evidence_refs: list[str] = Field(default_factory=list)


class BriefSection(BaseModel):
    """A heading and its narrative, with the evidence it cites."""

    model_config = ConfigDict(frozen=True)

    section_id: str
    title: str = Field(..., min_length=1, max_length=200)
    content: str = Field(..., min_length=1, max_length=8000)
    evidence_refs: list[str] = Field(default_factory=list)


class Brief(BaseModel):
    """One saved, evidence-grounded brief."""

    model_config = ConfigDict(frozen=True)

    schema_version: str = BRIEF_SCHEMA_VERSION
    brief_id: str
    report_id: str
    report_digest: str
    case_id: str
    analysis_run_id: str
    status: BriefStatus
    provider: str
    model: str
    prompt_template_version: str = PROMPT_TEMPLATE_VERSION
    prompt_sha256: str
    response_sha256: str | None = None
    input_digest: str
    external_transfer: bool = False
    consent_recorded: bool = False
    consent_reference: str | None = None
    claims: list[BriefClaim] = Field(default_factory=list)
    rejected_claims: list[BriefRejectedItem] = Field(default_factory=list)
    sections: list[BriefSection] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    created_at: str
    created_by: str


__all__ = [
    "BRIEF_SCHEMA_VERSION",
    "PROMPT_TEMPLATE_VERSION",
    "SUPPORT_CHECK_DESCRIPTION",
    "ClaimType",
    "BriefStatus",
    "BriefClaim",
    "BriefRejectedItem",
    "BriefSection",
    "Brief",
]
