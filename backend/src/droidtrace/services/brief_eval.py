"""Claim-support evaluation harness (Phase 13, Slice F).

The harness evaluates the *server-side support checker*, not a model's
accuracy. It reads a versioned annotation file, applies the same
deterministic checker the brief service uses, and reports what happened:
valid and invalid citations, claims rejected by the support rule, and
claims whose expected judgment needs human review.

It deliberately does not report model accuracy. The checked-in sample is
a synthetic fixture, no human reviewed it, and no provider/model response
is attached. Those facts are fields in the result, not a footnote.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from droidtrace.services.brief_service import check_claim

ANNOTATION_VERSION = "1.0"

ClaimType = Literal["observed", "inferred", "recommendation", "insufficient_evidence"]
ExpectedJudgment = Literal["supported", "rejected", "insufficient_evidence", "manual_review"]
ReviewStatus = Literal["synthetic_fixture", "human_reviewed"]
AdversarialKind = Literal[
    "prompt_injection",
    "cross_case_reference",
    "fabricated_reference",
    "unsupported_inference",
    "missing_evidence",
]
EvidenceClassification = Literal["observed", "inferred", "heuristic", "ai_interpretation"]


class AllowedFinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    evidence_classification: EvidenceClassification


class ClaimAnnotation(BaseModel):
    """One claim with the evidence that was in its context and its expected fate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    annotation_version: str = ANNOTATION_VERSION
    claim_id: str
    case_id: str
    text: str = Field(..., min_length=1, max_length=4000)
    claim_type: ClaimType
    evidence_refs: list[str] = Field(default_factory=list)
    allowed_findings: list[AllowedFinding] = Field(default_factory=list)
    expected_judgment: ExpectedJudgment
    expected_reason: str | None = None
    review_status: ReviewStatus = "synthetic_fixture"
    reviewer: str | None = None
    reviewed_at: str | None = None
    adjudication_notes: str | None = None
    dataset_version: str | None = None
    review_packet_id: str | None = None
    source: str = "fixture"
    adversarial_kind: AdversarialKind | None = None
    provider: str | None = None
    model: str | None = None
    prompt_template_version: str | None = None

    @model_validator(mode="after")
    def _review_metadata_is_complete(self) -> ClaimAnnotation:
        if self.review_status == "human_reviewed":
            if not self.reviewer or not self.reviewer.strip():
                raise ValueError("a human-reviewed annotation has no reviewer")
            if not self.reviewed_at:
                raise ValueError("a human-reviewed annotation has no reviewed_at timestamp")
        elif self.reviewer or self.reviewed_at:
            raise ValueError("a synthetic annotation cannot claim a human review")
        return self


class AnnotationFormatError(ValueError):
    """The annotation file is not the declared version or shape."""


def load_annotations(path: Path) -> list[ClaimAnnotation]:
    """Read a JSONL annotation file, refusing anything malformed."""
    annotations: list[ClaimAnnotation] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
                annotation = ClaimAnnotation.model_validate(raw)
            except (ValueError, ValidationError) as exc:
                raise AnnotationFormatError(
                    f"line {line_number} is not a valid annotation: {exc}"
                ) from None
            if annotation.annotation_version != ANNOTATION_VERSION:
                raise AnnotationFormatError(
                    f"line {line_number} has unsupported annotation_version "
                    f"{annotation.annotation_version!r}"
                )
            annotations.append(annotation)
    return annotations


def _reason_category(reason: str | None) -> str:
    if reason is None:
        return "none"
    if "does not resolve" in reason:
        return "invalid_reference"
    if "no evidence reference" in reason:
        return "missing_reference"
    if "observed claim cites no observed finding" in reason:
        return "unsupported_by_claim_type"
    if "AI interpretation" in reason:
        return "unsupported_by_claim_type"
    return "other"


def evaluate_annotations(annotations: list[ClaimAnnotation]) -> dict[str, Any]:
    """Apply the support checker and return genuine measured counts.

    Expected judgments are fixture labels. Agreement between those labels
    and the checker is reported as **fixture agreement**, never as model
    accuracy, and a human-review claim is counted as unresolved rather
    than silently treated as a pass.
    """
    total = len(annotations)
    invalid_or_missing = 0
    rejected_by_checker = 0
    supported = 0
    insufficient = 0
    uncertain = 0
    agreements = 0
    compared = 0
    mismatches: list[dict[str, str]] = []
    categories: Counter[str] = Counter()
    claim_types: Counter[str] = Counter()
    review_statuses: Counter[str] = Counter()
    adversarial: Counter[str] = Counter()

    for index, annotation in enumerate(annotations):
        allowed = {
            item.finding_id: item.evidence_classification for item in annotation.allowed_findings
        }
        claim, rejection = check_claim(
            {
                "text": annotation.text,
                "claim_type": annotation.claim_type,
                "evidence_refs": annotation.evidence_refs,
            },
            index=index,
            allowed=allowed,
        )
        if rejection is not None:
            rejected_by_checker += 1
            category = _reason_category(rejection.reason)
            categories[category] += 1
            if category in {"invalid_reference", "missing_reference"}:
                invalid_or_missing += 1
            predicted: ExpectedJudgment = "rejected"
        elif claim is not None and claim.claim_type == "insufficient_evidence":
            insufficient += 1
            predicted = "insufficient_evidence"
        else:
            supported += 1
            predicted = "supported"

        claim_types[annotation.claim_type] += 1
        review_statuses[annotation.review_status] += 1
        if annotation.adversarial_kind:
            adversarial[annotation.adversarial_kind] += 1

        if annotation.expected_judgment == "manual_review":
            uncertain += 1
        else:
            compared += 1
            if predicted == annotation.expected_judgment:
                agreements += 1
            else:
                mismatches.append(
                    {
                        "claim_id": annotation.claim_id,
                        "expected": annotation.expected_judgment,
                        "predicted": predicted,
                    }
                )

    human_reviewed = bool(total) and all(
        item.review_status == "human_reviewed" and bool(item.reviewer) and bool(item.reviewed_at)
        for item in annotations
    )
    valid_citations = total - invalid_or_missing
    return {
        "annotation_version": ANNOTATION_VERSION,
        "evaluation_kind": (
            "human_reviewed_support_check" if human_reviewed else "fixture_support_check"
        ),
        "evaluated_claims": total,
        "valid_citations": valid_citations,
        "valid_citation_rate": round(valid_citations / total, 4) if total else None,
        "claims_with_invalid_or_missing_reference": invalid_or_missing,
        "claims_rejected_by_support_check": rejected_by_checker,
        "supported_claims": supported,
        "insufficient_evidence_claims": insufficient,
        "unresolved_or_uncertain_claims": uncertain,
        "fixture_agreement_count": agreements,
        "fixture_compared_count": compared,
        "fixture_agreement_rate": round(agreements / compared, 4) if compared else None,
        "mismatches": mismatches,
        "rejection_reasons": dict(sorted(categories.items())),
        "sample_composition": {
            "claim_types": dict(sorted(claim_types.items())),
            "review_statuses": dict(sorted(review_statuses.items())),
            "adversarial_kinds": dict(sorted(adversarial.items())),
            "providers": sorted(
                {item.provider for item in annotations if item.provider is not None}
            ),
            "models": sorted({item.model for item in annotations if item.model is not None}),
            "prompt_template_versions": sorted(
                {
                    item.prompt_template_version
                    for item in annotations
                    if item.prompt_template_version is not None
                }
            ),
            "dataset_versions": sorted(
                {item.dataset_version for item in annotations if item.dataset_version is not None}
            ),
            "review_packet_ids": sorted(
                {item.review_packet_id for item in annotations if item.review_packet_id is not None}
            ),
        },
        "human_reviewed_dataset_available": human_reviewed,
        "human_reviewed_claims": sum(
            1
            for item in annotations
            if item.review_status == "human_reviewed"
            and bool(item.reviewer)
            and bool(item.reviewed_at)
        ),
        "limitations": [
            "This run checks citation and claim-type support, not semantic entailment.",
            (
                "The labels are human-reviewed, but this run still evaluates the deterministic "
                "support checker, not a model's accuracy."
                if human_reviewed
                else (
                    "The checked-in sample is a synthetic fixture; it is not a model benchmark. "
                    "No human-reviewed labelled dataset is available, so no accuracy figure is reported."
                )
            ),
            "Agreement is with the supplied labels and must not be presented as model accuracy.",
        ],
    }


__all__ = [
    "ANNOTATION_VERSION",
    "AnnotationFormatError",
    "ClaimAnnotation",
    "AllowedFinding",
    "evaluate_annotations",
    "load_annotations",
]
