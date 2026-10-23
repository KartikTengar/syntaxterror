"""Tests for the safe PDF renderer (Phase 13, Slice C).

A PDF is rendered exclusively from a validated ``Report``. Analyst-controlled
strings (APK strings, manifest text, resource names) are escaped, never
become markup, and never fetch an external resource. A render failure is
reported as a failure, never as a success for an incomplete file.

Because reportlab compresses platypus text streams, text extraction is
unreliable; these tests assert validity, size (a content-presence proxy),
digest stability, and that hostile input renders without crashing.
"""

from __future__ import annotations

import io
import uuid

import pytest
from droidtrace.services.pdf_service import (
    PdfRenderError,
    pdf_digest,
    render_pdf,
)
from droidtrace.services.report_schema import (
    Report,
    ReportArtifact,
    ReportCase,
    ReportEngineRun,
    ReportFinding,
    ReportFindingEvidence,
)
from pypdf import PdfReader


def _minimal_report(**overrides) -> Report:
    case = ReportCase(
        case_id=str(uuid.uuid4()),
        name="Case One",
        created_at="2026-01-01T00:00:00+00:00",
        created_by="test-user",
    )
    artifact = ReportArtifact(
        artifact_id=str(uuid.uuid4()),
        object_id="o1",
        original_filename="sample.apk",
        sha256="a" * 64,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        source="upload",
        status="committed",
        acquired_at="2026-01-01T00:00:00+00:00",
        acquired_by="test-user",
    )
    engine_run = ReportEngineRun(
        engine="androguard",
        engine_version="3.3.5",
        config_digest="c" * 64,
        outcome="succeeded_with_findings",
        status="succeeded",
        findings_count=1,
    )
    finding = ReportFinding(
        finding_id="1" * 64,
        rule_id="androguard.rule.sms",
        title="a finding",
        category="permission",
        severity="high",
        evidence_strength="single_source",
        evidence_classification="observed",
        engine="androguard",
        engine_version="3.3.5",
        source_artifact_sha256="a" * 64,
        observed_at="2026-01-01T00:00:00+00:00",
        evidence=[
            ReportFindingEvidence(
                type="manifest",
                identifier="manifest.xml",
                description="declares SMS",
                raw_output_object_id="raw-1",
            )
        ],
    )
    report_kwargs: dict[str, object] = {
        "case": case,
        "analysis_run_id": str(uuid.uuid4()),
        "artifact": artifact,
        "configuration_digest": "cfg" * 64,
        "engine_runs": [engine_run],
        "findings": [finding],
        "created_at": "2026-01-01T00:00:00+00:00",
        "created_by": "test-user",
    }
    report_kwargs.update(overrides)
    return Report(**report_kwargs)


def test_renders_a_valid_pdf_from_a_valid_report() -> None:
    report = _minimal_report()
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000
    digest = pdf_digest(pdf)
    assert len(digest) == 64
    int(digest, 16)
    # Re-computing the digest of the same bytes yields the same digest.
    assert pdf_digest(pdf) == digest


def test_report_with_content_renders_a_larger_document() -> None:
    empty = _minimal_report(findings=[], engine_runs=[])
    full = _minimal_report()
    assert len(render_pdf(full)) > len(render_pdf(empty))


def test_analyst_controlled_strings_render_without_markup_injection() -> None:
    report = _minimal_report(
        findings=[
            ReportFinding(
                finding_id="2" * 64,
                rule_id="r",
                title='<script>alert("xss")</script>',
                category="permission",
                severity="high",
                evidence_strength="single_source",
                evidence_classification="observed",
                engine="androguard",
                engine_version="3.3.5",
                source_artifact_sha256="a" * 64,
                observed_at="2026-01-01T00:00:00+00:00",
                evidence=[
                    ReportFindingEvidence(
                        type="string",
                        identifier='"><img src=x onerror=alert(1)>',
                        description="javascript:alert(1)",
                        raw_output_object_id=None,
                    )
                ],
            )
        ]
    )
    # The renderer must not crash or treat the string as active markup.
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000


def test_long_and_hostile_values_render_without_crashing() -> None:
    report = _minimal_report(
        findings=[
            ReportFinding(
                finding_id="3" * 64,
                rule_id="r",
                title="A" * 10000,
                category="permission",
                severity="high",
                evidence_strength="single_source",
                evidence_classification="observed",
                engine="androguard",
                engine_version="3.3.5",
                source_artifact_sha256="a" * 64,
                observed_at="2026-01-01T00:00:00+00:00",
                evidence=[
                    ReportFindingEvidence(
                        type="string",
                        identifier="/etc/passwd",
                        description="../../../etc/shadow",
                        raw_output_object_id=None,
                    )
                ],
            )
        ]
    )
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF")


def test_missing_optional_values_render_without_crashing() -> None:
    report = _minimal_report(
        findings=[],
        triage_score=None,
        opacity=None,
        coverage=None,
        graph=None,
        comparison=None,
        timeline=None,
    )
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF")


def test_render_failure_is_a_safe_error(monkeypatch) -> None:
    """A render failure is reported as a failure, never as a partial success."""
    report = _minimal_report()

    def boom(_report: Report) -> bytes:
        raise RuntimeError("the renderer exploded")

    import droidtrace.services.pdf_service as pdf_service

    monkeypatch.setattr(pdf_service, "_render_pdf", boom)
    with pytest.raises(PdfRenderError):
        render_pdf(report)


def test_pdf_can_be_parsed_round_trip() -> None:
    report = _minimal_report()
    pdf = render_pdf(report)
    reader = PdfReader(io.BytesIO(pdf))
    assert len(reader.pages) >= 1


__all__ = []
