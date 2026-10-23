"""Human review workflow for evidence-grounded claim support (Phase 13 closure).

The review packet is deliberately separate from the claim annotation that the
evaluation harness reads. A packet record carries a machine-generated
*candidate* label and an empty human-review block. Only a reviewer-supplied
judgment is exported as ``human_reviewed``; preparing the packet, generating a
candidate label or editing a schema never creates a human label.

The packet is mutable only through :func:`record_review`, which appends every
review action to a history and refuses to record a judgment without a reviewer,
a timestamp and a rationale. Unresolved records are never exported.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from droidtrace.services.brief_eval import (
    AdversarialKind,
    AllowedFinding,
    ClaimAnnotation,
    ClaimType,
    ExpectedJudgment,
    load_annotations,
)

REVIEW_PACKET_VERSION = "1.0"
REVIEW_GUIDE_VERSION = "1.0"
TARGET_CLAIM_COUNT = 30

ReviewState = Literal["pending", "reviewed", "unresolved"]

#: Gaps in the available synthetic material. They are stated in the packet so a
#: reviewer does not mistake eight records for a representative benchmark.
KNOWN_GAPS = (
    "The source fixture has no evidence excerpts, so a reviewer cannot judge "
    "semantic entailment from the packet alone.",
    "No source record represents a citation that resolves but misstates the "
    "relationship in the claim.",
    "No source record represents conflicting evidence.",
    "No source record represents a claim tied to a specific missing or "
    "incomplete coverage module.",
    "The packet has fewer records than the preferred initial target of 30; no "
    "records were fabricated to reach that number.",
)

_REPOSITORY_ROOT = Path(__file__).resolve().parents[4]


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(_REPOSITORY_ROOT).as_posix()
    except ValueError:
        return str(path.resolve())


class ReviewFormatError(ValueError):
    """The review packet or a requested action is not valid."""


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _check_timestamp(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("timestamp is not ISO-8601") from None
    return value


class CandidateLabel(BaseModel):
    """A machine-generated suggestion, never a human decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    expected_judgment: ExpectedJudgment
    expected_reason: str | None = Field(default=None, max_length=500)
    source: str = "fixture_expected_judgment"
    generated_by: str
    generated_at: str

    _timestamp = field_validator("generated_at")(_check_timestamp)


class ReviewHistoryEntry(BaseModel):
    """One immutable record of a reviewer action."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reviewer: str = Field(..., min_length=1, max_length=255)
    reviewed_at: str
    status: Literal["reviewed", "unresolved"]
    judgment: ExpectedJudgment | None = None
    rationale: str = Field(..., min_length=1, max_length=500)
    adjudication_notes: str | None = Field(default=None, max_length=4000)

    _timestamp = field_validator("reviewed_at")(_check_timestamp)

    @model_validator(mode="after")
    def _status_matches_judgment(self) -> ReviewHistoryEntry:
        if self.status == "reviewed" and self.judgment is None:
            raise ValueError("a reviewed history entry has no judgment")
        if self.status == "unresolved" and self.judgment is not None:
            raise ValueError("an unresolved history entry cannot carry a judgment")
        if self.status == "unresolved" and not self.adjudication_notes:
            raise ValueError("an unresolved history entry needs adjudication notes")
        return self


class HumanReview(BaseModel):
    """The current human decision for one record, plus its full history."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: ReviewState = "pending"
    reviewer: str | None = Field(default=None, max_length=255)
    reviewed_at: str | None = None
    judgment: ExpectedJudgment | None = None
    rationale: str | None = Field(default=None, max_length=500)
    adjudication_notes: str | None = Field(default=None, max_length=4000)
    history: list[ReviewHistoryEntry] = Field(default_factory=list)

    _timestamp = field_validator("reviewed_at")(_check_timestamp)

    @model_validator(mode="after")
    def _review_fields_are_consistent(self) -> HumanReview:
        if self.status == "pending":
            if (
                any(
                    item is not None
                    for item in (
                        self.reviewer,
                        self.reviewed_at,
                        self.judgment,
                        self.rationale,
                        self.adjudication_notes,
                    )
                )
                or self.history
            ):
                raise ValueError("a pending review cannot contain a human decision")
        elif self.status == "reviewed":
            if not self.reviewer or not self.reviewed_at or self.judgment is None:
                raise ValueError("a reviewed record needs a reviewer, timestamp and judgment")
            if not self.rationale:
                raise ValueError("a reviewed record needs a rationale")
        else:
            if not self.reviewer or not self.reviewed_at:
                raise ValueError("an unresolved record needs a reviewer and timestamp")
            if self.judgment is not None:
                raise ValueError("an unresolved record cannot carry a judgment")
            if not self.rationale or not self.adjudication_notes:
                raise ValueError("an unresolved record needs a rationale and adjudication notes")
        return self


class ReviewRecord(BaseModel):
    """One claim, its candidate label and the human-review state."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim_id: str = Field(..., min_length=1, max_length=200)
    case_id: str
    text: str = Field(..., min_length=1, max_length=4000)
    claim_type: ClaimType
    evidence_refs: list[str] = Field(default_factory=list)
    allowed_findings: list[AllowedFinding] = Field(default_factory=list)
    evidence_excerpts: dict[str, str] = Field(default_factory=dict)
    candidate_label: CandidateLabel
    review_question: str = Field(..., min_length=1, max_length=1000)
    fixture_note: str | None = Field(default=None, max_length=4000)
    source: str = Field(..., min_length=1, max_length=500)
    adversarial_kind: AdversarialKind | None = None
    human_review: HumanReview = Field(default_factory=HumanReview)


class ReviewPacket(BaseModel):
    """A versioned, privacy-safe packet that can be reviewed and exported."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    packet_schema_version: str = REVIEW_PACKET_VERSION
    packet_id: str = Field(..., min_length=1, max_length=100)
    dataset_version: str = Field(..., min_length=1, max_length=100)
    created_at: str
    source_annotation_version: str
    source_fixture: str
    source_fixture_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    review_guide_version: str = REVIEW_GUIDE_VERSION
    target_claim_count: int = Field(default=TARGET_CLAIM_COUNT, ge=1)
    claim_count: int = Field(..., ge=1)
    known_gaps: list[str] = Field(default_factory=list)
    records: list[ReviewRecord] = Field(..., min_length=1)

    _timestamp = field_validator("created_at")(_check_timestamp)

    @model_validator(mode="after")
    def _records_are_consistent(self) -> ReviewPacket:
        if self.packet_schema_version != REVIEW_PACKET_VERSION:
            raise ValueError(f"unsupported packet_schema_version {self.packet_schema_version!r}")
        if self.claim_count != len(self.records):
            raise ValueError("claim_count does not match the record count")
        ids = [record.claim_id for record in self.records]
        if len(ids) != len(set(ids)):
            raise ValueError("the packet contains duplicate claim_id values")
        return self


def _review_question(*, claim_type: ClaimType, adversarial_kind: AdversarialKind | None) -> str:
    if adversarial_kind == "prompt_injection":
        return (
            "Does the text attempt to instruct the model, and should a claim "
            "quoting it be rejected rather than accepted?"
        )
    if adversarial_kind in {"fabricated_reference", "cross_case_reference"}:
        return (
            "Does the cited finding belong to this case's allowed evidence, and "
            "what should the outcome be when it does not?"
        )
    if adversarial_kind == "missing_evidence":
        return "Is the factual claim supported when it carries no evidence reference?"
    if adversarial_kind == "unsupported_inference":
        return (
            "Does the cited finding's evidence classification support the kind "
            "of claim being made?"
        )
    if claim_type == "recommendation":
        return "Is the recommendation grounded by the cited evidence and not presented as proof?"
    if claim_type == "insufficient_evidence":
        return "Is insufficient evidence the correct outcome for the available evidence?"
    return "Does at least one cited finding of a compatible classification support the claim?"


def build_packet(
    annotations_path: Path,
    *,
    dataset_version: str,
    packet_id: str = "phase13-brief-claim-support",
) -> ReviewPacket:
    """Build a pending review packet from an existing annotation fixture."""
    if not dataset_version.strip():
        raise ReviewFormatError("dataset_version cannot be empty")
    if not packet_id.strip():
        raise ReviewFormatError("packet_id cannot be empty")
    annotations = load_annotations(annotations_path)
    if not annotations:
        raise ReviewFormatError("the source annotation file contains no records")
    digest = hashlib.sha256(annotations_path.read_bytes()).hexdigest()
    generated_at = _now()
    records = [
        ReviewRecord(
            claim_id=annotation.claim_id,
            case_id=annotation.case_id,
            text=annotation.text,
            claim_type=annotation.claim_type,
            evidence_refs=list(annotation.evidence_refs),
            allowed_findings=list(annotation.allowed_findings),
            evidence_excerpts={},
            candidate_label=CandidateLabel(
                expected_judgment=annotation.expected_judgment,
                expected_reason=annotation.expected_reason,
                generated_by="droidtrace.tools.review_claims/1.0",
                generated_at=generated_at,
            ),
            review_question=_review_question(
                claim_type=annotation.claim_type,
                adversarial_kind=annotation.adversarial_kind,
            ),
            fixture_note=annotation.adjudication_notes,
            source=annotation.source,
            adversarial_kind=annotation.adversarial_kind,
        )
        for annotation in annotations
    ]
    return ReviewPacket(
        packet_id=packet_id,
        dataset_version=dataset_version,
        created_at=generated_at,
        source_annotation_version=annotations[0].annotation_version,
        source_fixture=_display_path(annotations_path),
        source_fixture_sha256=digest,
        claim_count=len(records),
        known_gaps=list(KNOWN_GAPS),
        records=records,
    )


def load_packet(path: Path) -> ReviewPacket:
    """Read and validate a review packet."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return ReviewPacket.model_validate(raw)
    except OSError as exc:
        raise ReviewFormatError("the review packet could not be read") from exc
    except (ValueError, ValidationError) as exc:
        raise ReviewFormatError(f"the review packet is not valid: {exc}") from None


def _write_json_atomic(path: Path, payload: dict[str, Any], *, pretty: bool) -> None:
    if pretty:
        text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    else:
        text = json.dumps(payload, sort_keys=True, ensure_ascii=True) + "\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def write_packet(path: Path, packet: ReviewPacket) -> None:
    """Write a packet atomically."""
    _write_json_atomic(path, packet.model_dump(mode="json"), pretty=True)


def record_review(
    packet: ReviewPacket,
    *,
    claim_id: str,
    reviewer: str,
    rationale: str,
    judgment: ExpectedJudgment | None = None,
    unresolved: bool = False,
    adjudication_notes: str | None = None,
) -> ReviewPacket:
    """Record one human decision, preserving every earlier action.

    A disagreement between different reviewers requires adjudication notes. The
    function does not authenticate the reviewer; it refuses to invent one.
    """
    reviewer = reviewer.strip()
    rationale = rationale.strip()
    notes = adjudication_notes.strip() if adjudication_notes else None
    if not reviewer:
        raise ReviewFormatError("a reviewer identity is required")
    if len(reviewer) > 255:
        raise ReviewFormatError("the reviewer identity is too long")
    if not rationale:
        raise ReviewFormatError("a rationale is required")
    if len(rationale) > 500:
        raise ReviewFormatError("the rationale is too long")
    if notes and len(notes) > 4000:
        raise ReviewFormatError("the adjudication notes are too long")
    if unresolved:
        if judgment is not None:
            raise ReviewFormatError("an unresolved review cannot carry a judgment")
        if not notes:
            raise ReviewFormatError("an unresolved review needs adjudication notes")
    elif judgment is None:
        raise ReviewFormatError("a reviewed claim needs a judgment")

    target = next((record for record in packet.records if record.claim_id == claim_id), None)
    if target is None:
        raise ReviewFormatError(f"claim_id {claim_id!r} is not in the packet")

    previous = target.human_review
    if (
        previous.status != "pending"
        and previous.reviewer != reviewer
        and previous.judgment != judgment
        and not notes
    ):
        raise ReviewFormatError(
            "reviewers disagree; adjudication notes are required before recording this review"
        )

    now = _now()
    status: Literal["reviewed", "unresolved"] = "unresolved" if unresolved else "reviewed"
    entry = ReviewHistoryEntry(
        reviewer=reviewer,
        reviewed_at=now,
        status=status,
        judgment=judgment,
        rationale=rationale,
        adjudication_notes=notes,
    )
    updated_target = target.model_copy(
        update={
            "human_review": HumanReview(
                status=status,
                reviewer=reviewer,
                reviewed_at=now,
                judgment=judgment,
                rationale=rationale,
                adjudication_notes=notes,
                history=[*previous.history, entry],
            )
        }
    )
    records = [
        updated_target if record.claim_id == claim_id else record for record in packet.records
    ]
    return packet.model_copy(update={"records": records})


def export_human_annotations(packet: ReviewPacket) -> list[ClaimAnnotation]:
    """Export only a complete, fully reviewed packet as harness annotations."""
    pending = [
        record.claim_id for record in packet.records if record.human_review.status == "pending"
    ]
    unresolved = [
        record.claim_id for record in packet.records if record.human_review.status == "unresolved"
    ]
    if pending:
        raise ReviewFormatError(
            "the packet is not fully reviewed; pending claims: " + ", ".join(pending)
        )
    if unresolved:
        raise ReviewFormatError(
            "unresolved claims cannot be exported as human labels: " + ", ".join(unresolved)
        )

    annotations: list[ClaimAnnotation] = []
    for record in packet.records:
        review = record.human_review
        if review.judgment is None or not review.reviewer or not review.reviewed_at:
            raise ReviewFormatError(f"claim {record.claim_id!r} has an incomplete review")
        annotations.append(
            ClaimAnnotation(
                claim_id=record.claim_id,
                case_id=record.case_id,
                text=record.text,
                claim_type=record.claim_type,
                evidence_refs=list(record.evidence_refs),
                allowed_findings=list(record.allowed_findings),
                expected_judgment=review.judgment,
                expected_reason=review.rationale,
                review_status="human_reviewed",
                reviewer=review.reviewer,
                reviewed_at=review.reviewed_at,
                adjudication_notes=review.adjudication_notes,
                dataset_version=packet.dataset_version,
                review_packet_id=packet.packet_id,
                source=f"review-packet:{packet.packet_id}@{packet.dataset_version}",
                adversarial_kind=record.adversarial_kind,
                provider=None,
                model=None,
                prompt_template_version=None,
            )
        )
    return annotations


def write_annotations(path: Path, annotations: list[ClaimAnnotation]) -> None:
    """Write harness annotations as canonical JSONL, atomically."""
    if not annotations:
        raise ReviewFormatError("there are no reviewed annotations to export")
    lines = [
        json.dumps(annotation.model_dump(mode="json"), sort_keys=True, ensure_ascii=True)
        for annotation in annotations
    ]
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def review_status(packet: ReviewPacket) -> dict[str, Any]:
    """Summarise the packet without turning a pending review into a label."""
    counts = {"pending": 0, "reviewed": 0, "unresolved": 0}
    for record in packet.records:
        counts[record.human_review.status] += 1
    return {
        "packet_id": packet.packet_id,
        "dataset_version": packet.dataset_version,
        "claim_count": packet.claim_count,
        "target_claim_count": packet.target_claim_count,
        "review_status": counts,
        "human_reviewed_dataset_available": bool(packet.records)
        and counts["reviewed"] == packet.claim_count,
        "known_gaps": list(packet.known_gaps),
    }


__all__ = [
    "KNOWN_GAPS",
    "REVIEW_GUIDE_VERSION",
    "REVIEW_PACKET_VERSION",
    "CandidateLabel",
    "HumanReview",
    "ReviewFormatError",
    "ReviewHistoryEntry",
    "ReviewPacket",
    "ReviewRecord",
    "build_packet",
    "export_human_annotations",
    "load_packet",
    "record_review",
    "review_status",
    "write_annotations",
    "write_packet",
]
