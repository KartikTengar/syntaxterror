"""Tests for the claim-support evaluation harness (Phase 13, Slice F).

The harness is judged by whether its reported numbers are the numbers that
actually follow from the fixture. It must not turn synthetic labels into a
model benchmark, and it must count an unresolved human judgment as
unresolved rather than as a pass.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from droidtrace.services.brief_eval import (
    AnnotationFormatError,
    evaluate_annotations,
    load_annotations,
)
from droidtrace.tools.evaluate_claims import main

BACKEND = Path(__file__).resolve().parents[1]
REPOSITORY = BACKEND.parent
FIXTURE = BACKEND / "tests" / "fixtures" / "brief_claim_annotations.jsonl"
SCHEMA = REPOSITORY / "shared" / "evidence-contracts" / "brief-claim-annotation-v1.schema.json"


def test_annotations_validate_against_the_published_schema():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for annotation in load_annotations(FIXTURE):
        jsonschema.validate(annotation.model_dump(mode="json"), schema)


def test_the_fixture_metrics_are_the_measured_counts():
    result = evaluate_annotations(load_annotations(FIXTURE))
    assert result["evaluated_claims"] == 8
    assert result["valid_citations"] == 5
    assert result["valid_citation_rate"] == 0.625
    assert result["claims_with_invalid_or_missing_reference"] == 3
    assert result["claims_rejected_by_support_check"] == 4
    assert result["supported_claims"] == 3
    assert result["insufficient_evidence_claims"] == 1
    assert result["unresolved_or_uncertain_claims"] == 1
    assert result["fixture_compared_count"] == 7
    assert result["fixture_agreement_count"] == 7
    assert result["fixture_agreement_rate"] == 1.0
    assert result["mismatches"] == []
    assert result["rejection_reasons"] == {
        "invalid_reference": 2,
        "missing_reference": 1,
        "unsupported_by_claim_type": 1,
    }


def test_the_fixture_is_not_reported_as_a_human_benchmark():
    result = evaluate_annotations(load_annotations(FIXTURE))
    assert result["human_reviewed_dataset_available"] is False
    assert result["human_reviewed_claims"] == 0
    assert result["evaluation_kind"] == "fixture_support_check"
    assert any("not a model benchmark" in item for item in result["limitations"])
    assert "accuracy" not in result


def test_the_cli_reports_the_same_result_and_exits_zero(capsys):
    assert main([str(FIXTURE)]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["evaluated_claims"] == 8
    assert body["fixture_agreement_rate"] == 1.0


def test_a_disagreeing_label_is_a_mismatch_and_a_nonzero_exit(tmp_path, capsys):
    line = json.loads(FIXTURE.read_text(encoding="utf-8").splitlines()[0])
    line["claim_id"] = "deliberate-mismatch"
    line["text"] = "An unsupported conclusion."
    line["expected_judgment"] = "rejected"
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")

    assert main([str(path)]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["mismatches"] == [
        {
            "claim_id": "deliberate-mismatch",
            "expected": "rejected",
            "predicted": "supported",
        }
    ]


def test_a_malformed_annotation_file_is_refused(tmp_path, capsys):
    path = tmp_path / "malformed.jsonl"
    path.write_text('{"annotation_version": "1.0"}\n', encoding="utf-8")
    assert main([str(path)]) == 2
    body = json.loads(capsys.readouterr().out)
    assert "error" in body


def test_an_unsupported_annotation_version_is_refused(tmp_path):
    line = json.loads(FIXTURE.read_text(encoding="utf-8").splitlines()[0])
    line["annotation_version"] = "2.0"
    path = tmp_path / "future.jsonl"
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    with pytest.raises(AnnotationFormatError):
        load_annotations(path)
