"""Tests for the Phase 13 human-review packet and annotation workflow."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from droidtrace.services.brief_eval import ClaimAnnotation, evaluate_annotations, load_annotations
from droidtrace.services.claim_review import (
    ReviewFormatError,
    build_packet,
    export_human_annotations,
    load_packet,
    record_review,
    review_status,
    write_annotations,
)
from droidtrace.tools.evaluate_claims import main as evaluate_main
from droidtrace.tools.review_claims import main as review_main
from pydantic import ValidationError

BACKEND = Path(__file__).resolve().parents[1]
REPOSITORY = BACKEND.parent
FIXTURE = BACKEND / "tests" / "fixtures" / "brief_claim_annotations.jsonl"
PACKET_SCHEMA = (
    REPOSITORY / "shared" / "evidence-contracts" / "brief-claim-review-packet-v1.schema.json"
)
ANNOTATION_SCHEMA = (
    REPOSITORY / "shared" / "evidence-contracts" / "brief-claim-annotation-v1.schema.json"
)


def _packet():
    return build_packet(FIXTURE, dataset_version="2026-10-22.1")


def _review_all(packet, reviewer: str = "test-fixture-reviewer"):
    for record in packet.records:
        packet = record_review(
            packet,
            claim_id=record.claim_id,
            reviewer=reviewer,
            rationale="Test-only decision used to exercise the workflow.",
            judgment=record.candidate_label.expected_judgment,
        )
    return packet


def test_prepare_keeps_candidate_labels_separate_from_human_review():
    packet = _packet()
    schema = json.loads(PACKET_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(
        packet.model_dump(mode="json"), schema, format_checker=jsonschema.FormatChecker()
    )

    assert packet.claim_count == 8
    assert packet.source_fixture == "backend/tests/fixtures/brief_claim_annotations.jsonl"
    assert all(record.human_review.status == "pending" for record in packet.records)
    assert all(record.human_review.reviewer is None for record in packet.records)
    assert all(record.human_review.history == [] for record in packet.records)
    assert all(record.candidate_label.generated_by for record in packet.records)
    assert review_status(packet)["human_reviewed_dataset_available"] is False


def test_review_requires_a_real_identity_rationale_and_notes_when_unresolved():
    packet = _packet()
    claim_id = packet.records[0].claim_id

    with pytest.raises(ReviewFormatError, match="reviewer identity"):
        record_review(packet, claim_id=claim_id, reviewer=" ", rationale="x", judgment="supported")
    with pytest.raises(ReviewFormatError, match="rationale"):
        record_review(
            packet, claim_id=claim_id, reviewer="reviewer-a", rationale=" ", judgment="supported"
        )
    with pytest.raises(ReviewFormatError, match="needs a judgment"):
        record_review(packet, claim_id=claim_id, reviewer="reviewer-a", rationale="x")
    with pytest.raises(ReviewFormatError, match="unresolved review needs adjudication"):
        record_review(
            packet,
            claim_id=claim_id,
            reviewer="reviewer-a",
            rationale="x",
            unresolved=True,
        )


def test_disagreement_requires_adjudication_and_preserves_history():
    packet = _packet()
    claim_id = packet.records[0].claim_id
    packet = record_review(
        packet,
        claim_id=claim_id,
        reviewer="reviewer-a",
        rationale="The cited finding records the permission.",
        judgment="supported",
    )
    with pytest.raises(ReviewFormatError, match="reviewers disagree"):
        record_review(
            packet,
            claim_id=claim_id,
            reviewer="reviewer-b",
            rationale="The citation is valid but does not support the sentence.",
            judgment="rejected",
        )

    packet = record_review(
        packet,
        claim_id=claim_id,
        reviewer="reviewer-b",
        rationale="The citation is valid but does not support the sentence.",
        judgment="rejected",
        adjudication_notes="reviewer-a and reviewer-b disagreed; reviewer-b rationale accepted.",
    )
    review = packet.records[0].human_review
    assert review.status == "reviewed"
    assert review.reviewer == "reviewer-b"
    assert review.judgment == "rejected"
    assert len(review.history) == 2
    assert [entry.reviewer for entry in review.history] == ["reviewer-a", "reviewer-b"]


def test_export_refuses_pending_and_unresolved_reviews():
    packet = _packet()
    with pytest.raises(ReviewFormatError, match="not fully reviewed"):
        export_human_annotations(packet)

    for record in packet.records[1:]:
        packet = record_review(
            packet,
            claim_id=record.claim_id,
            reviewer="reviewer-a",
            rationale="Reviewed.",
            judgment=record.candidate_label.expected_judgment,
        )
    packet = record_review(
        packet,
        claim_id=packet.records[0].claim_id,
        reviewer="reviewer-a",
        rationale="Cannot decide from the supplied context.",
        unresolved=True,
        adjudication_notes="Needs evidence excerpt before adjudication.",
    )
    with pytest.raises(ReviewFormatError, match="unresolved claims cannot be exported"):
        export_human_annotations(packet)


def test_complete_review_exports_human_annotations_the_harness_accepts():
    packet = _review_all(_packet())
    annotations = export_human_annotations(packet)
    schema = json.loads(ANNOTATION_SCHEMA.read_text(encoding="utf-8"))
    for annotation in annotations:
        jsonschema.validate(
            annotation.model_dump(mode="json"), schema, format_checker=jsonschema.FormatChecker()
        )
        assert annotation.review_status == "human_reviewed"
        assert annotation.reviewer == "test-fixture-reviewer"
        assert annotation.reviewed_at
        assert annotation.dataset_version == "2026-10-22.1"
        assert annotation.review_packet_id == "phase13-brief-claim-support"

    result = evaluate_annotations(annotations)
    assert result["evaluation_kind"] == "human_reviewed_support_check"
    assert result["human_reviewed_dataset_available"] is True
    assert result["human_reviewed_claims"] == 8
    assert result["fixture_agreement_count"] == 7
    assert result["unresolved_or_uncertain_claims"] == 1
    assert any("human-reviewed" in item for item in result["limitations"])


def test_human_annotation_without_reviewed_at_is_refused():
    line = json.loads(FIXTURE.read_text(encoding="utf-8").splitlines()[0])
    line["review_status"] = "human_reviewed"
    line["reviewer"] = "test-fixture-reviewer"
    line["reviewed_at"] = None
    with pytest.raises(ValidationError, match="reviewed_at"):
        ClaimAnnotation.model_validate(line)


def test_cli_prepare_record_export_and_evaluate(tmp_path, capsys):
    packet_path = tmp_path / "packet.json"
    annotations_path = tmp_path / "reviewed.jsonl"

    assert (
        review_main(
            [
                "prepare",
                "--annotations",
                str(FIXTURE),
                "--output",
                str(packet_path),
                "--dataset-version",
                "2026-10-22.cli",
            ]
        )
        == 0
    )
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["claim_count"] == 8
    assert prepared["review_status"]["pending"] == 8

    assert review_main(["status", "--packet", str(packet_path)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["review_status"]["pending"] == 8

    assert (
        review_main(
            [
                "record",
                "--packet",
                str(packet_path),
                "--claim-id",
                "supported-observed",
                "--reviewer",
                "test-fixture-reviewer",
                "--judgment",
                "supported",
                "--rationale",
                "The finding records the permission.",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        review_main(
            [
                "export",
                "--packet",
                str(packet_path),
                "--output",
                str(annotations_path),
            ]
        )
        == 2
    )
    capsys.readouterr()

    packet = load_packet(packet_path)
    for record in packet.records:
        if record.human_review.status == "pending":
            assert (
                review_main(
                    [
                        "record",
                        "--packet",
                        str(packet_path),
                        "--claim-id",
                        record.claim_id,
                        "--reviewer",
                        "test-fixture-reviewer",
                        "--judgment",
                        record.candidate_label.expected_judgment,
                        "--rationale",
                        "Test-only decision.",
                    ]
                )
                == 0
            )
            capsys.readouterr()

    assert (
        review_main(
            [
                "export",
                "--packet",
                str(packet_path),
                "--output",
                str(annotations_path),
            ]
        )
        == 0
    )
    exported = json.loads(capsys.readouterr().out)
    assert exported["claim_count"] == 8

    lines = load_annotations(annotations_path)
    assert len(lines) == 8
    assert all(item.review_status == "human_reviewed" for item in lines)

    assert evaluate_main([str(annotations_path)]) == 0
    measured = json.loads(capsys.readouterr().out)
    assert measured["human_reviewed_dataset_available"] is True
    assert measured["human_reviewed_claims"] == 8


def test_write_annotations_is_atomic_and_refuses_empty(tmp_path):
    packet = _review_all(_packet())
    annotations = export_human_annotations(packet)
    output = tmp_path / "annotations.jsonl"
    write_annotations(output, annotations)
    assert output.read_text(encoding="utf-8").count("\n") == 8
    assert not output.with_name(output.name + ".tmp").exists()

    with pytest.raises(ReviewFormatError, match="no reviewed annotations"):
        write_annotations(tmp_path / "empty.jsonl", [])
