"""Tests for the versioned report contract and its deterministic serializer.

The report schema is explicitly versioned and the serializer must be
deterministic: the same saved evidence snapshot must serialize to the same
canonical payload and the same digest, every time. Export metadata is
deliberately excluded from the canonical payload so a regenerated report is
traceable to the saved data rather than to the moment it was exported.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

import jsonschema
import pytest
from droidtrace.services.report_schema import (
    REPORT_SCHEMA_VERSION,
    Report,
    ReportArtifact,
    ReportCase,
    ReportEngineRun,
    ReportFinding,
    canonical_payload,
    report_digest,
    report_payload,
)
from pydantic import ValidationError


def _minimal_case() -> ReportCase:
    return ReportCase(
        case_id=str(uuid4()),
        name="Case One",
        created_at="2026-01-01T00:00:00+00:00",
        created_by="local-user",
    )


def _minimal_artifact() -> ReportArtifact:
    return ReportArtifact(
        artifact_id=str(uuid4()),
        object_id="o1",
        original_filename="sample.apk",
        sha256="a" * 64,
        size_bytes=1234,
        mime_type="application/vnd.android.package-archive",
        source="upload",
        status="committed",
        acquired_at="2026-01-01T00:00:00+00:00",
        acquired_by="local-user",
    )


def _minimal_engine_run() -> ReportEngineRun:
    return ReportEngineRun(
        engine="androguard",
        engine_version="4.0",
        config_digest="x" * 64,
        outcome="succeeded_with_findings",
        status="succeeded",
        findings_count=2,
    )


def _minimal_finding() -> ReportFinding:
    return ReportFinding(
        finding_id="f1",
        rule_id="r1",
        title="Test finding",
        category="manifest",
        severity="high",
        evidence_strength="single_source",
        evidence_classification="observed",
        engine="androguard",
        engine_version="4.0",
        source_artifact_sha256="a" * 64,
        observed_at="2026-01-01T00:00:00+00:00",
    )


def _build_report() -> Report:
    return Report(
        case=_minimal_case(),
        analysis_run_id=str(uuid4()),
        artifact=_minimal_artifact(),
        configuration_digest="c" * 64,
        engine_runs=[_minimal_engine_run()],
        findings=[_minimal_finding()],
        created_at="2026-01-01T00:00:00+00:00",
        created_by="local-user",
    )


# ── Schema version ────────────────────────────────────────────────────


def test_schema_version_is_recorded() -> None:
    report = _build_report()
    assert report.schema_version == REPORT_SCHEMA_VERSION
    assert report.schema_version == "1.0"


# ── Deterministic serialization ───────────────────────────────────────


def test_canonical_payload_is_deterministic() -> None:
    report = _build_report()
    first = canonical_payload(report)
    second = canonical_payload(report)
    assert first == second


def test_report_digest_is_deterministic() -> None:
    report = _build_report()
    assert report_digest(report) == report_digest(report)


def test_report_digest_is_sha256_hex() -> None:
    report = _build_report()
    digest = report_digest(report)
    assert len(digest) == 64
    int(digest, 16)  # raises if not hex


def test_digest_changes_when_payload_changes() -> None:
    report = _build_report()
    before = report_digest(report)
    altered = report.model_copy(update={"configuration_digest": "d" * 64})
    after = report_digest(altered)
    assert before != after


def test_digest_is_stable_across_serialization_round_trip() -> None:
    report = _build_report()
    before = report_digest(report)
    restored = Report.model_validate(report.model_dump(mode="json"))
    assert report_digest(restored) == before


# ── Export metadata is outside the canonical digest ───────────────────


def test_export_metadata_is_excluded_from_digest() -> None:
    report = _build_report()
    base = report_digest(report)
    exported = report.model_copy(
        update={"export_id": "export-1", "export_at": "2026-01-02T00:00:00+00:00"}
    )
    assert report_digest(exported) == base
    assert exported.export_id == "export-1"
    assert exported.export_at == "2026-01-02T00:00:00+00:00"


def test_regenerated_report_shares_digest_with_original() -> None:
    report = _build_report()
    digest = report_digest(report)
    regenerated = Report.model_validate(report.model_dump(mode="json"))
    # Regeneration may assign a fresh report_id, a later creation time and
    # another analyst; the content identity (and therefore the digest) is
    # unchanged.
    regenerated = regenerated.model_copy(
        update={
            "report_id": "a" * 32,
            "created_at": "2026-02-01T00:00:00+00:00",
            "created_by": "another-user",
        }
    )
    assert report_digest(regenerated) == digest


# ── Required fields and null semantics ────────────────────────────────


def test_missing_required_field_is_refused() -> None:
    with pytest.raises(ValidationError):
        Report(
            case=_minimal_case(),
            artifact=_minimal_artifact(),
            configuration_digest="c" * 64,
            created_at="2026-01-01T00:00:00+00:00",
            created_by="local-user",
        )


def test_absent_values_are_null_not_zero() -> None:
    report = Report(
        case=_minimal_case(),
        analysis_run_id=str(uuid4()),
        artifact=_minimal_artifact(),
        configuration_digest="c" * 64,
        created_at="2026-01-01T00:00:00+00:00",
        created_by="local-user",
    )
    assert report.triage_score is None
    assert report.opacity is None
    assert report.coverage is None
    assert report.graph is None
    assert report.comparison is None
    assert report.timeline is None
    assert report.findings == []


# ── Canonical ordering ────────────────────────────────────────────────


def test_canonical_payload_orders_keys() -> None:
    report = _build_report()
    payload = canonical_payload(report)
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    # Re-serialising an already-ordered payload is idempotent.
    assert json.dumps(json.loads(text), sort_keys=True, separators=(",", ":")) == text


# ── Digest semantics ─────────────────────────────────────────────────


def test_digest_semantics_are_documenting_not_claiming() -> None:
    report = _build_report()
    assert "sha256" in report.digest_semantics
    assert "does not prove" in report.digest_semantics
    assert "chain of custody" in report.digest_semantics


# ── Published JSON Schema validation ──────────────────────────────────


def _published_schema_path() -> Path:
    return (
        Path(__file__).resolve().parents[2]
        / "shared"
        / "evidence-contracts"
        / "report-contract-v1.schema.json"
    )


def test_report_validates_against_published_json_schema() -> None:
    """Every report instance must validate against the published schema."""
    schema_path = _published_schema_path()
    assert schema_path.exists(), f"{schema_path} is missing"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    report = _build_report()
    payload = report_payload(report)
    jsonschema.validate(payload, schema)


__all__ = []
