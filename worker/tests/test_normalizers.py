"""The normalizers (Phase 04).

The normalizers are tested against the **captured reports of the real
engines** (see ``worker/tests/fixtures/engine_outputs``) and against the
synthetic edge cases. The edge cases are the ones that decide whether the
pipeline is honest:

* a report that cannot be read is an error, never "no findings",
* a report of an unknown version is an error,
* a report with missing optional fields still produces findings,
* a valid but empty report produces no findings *and says so*,
* the observations of one engine and another are grouped, not merged.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import fixture
from droidtrace_evidence.grouping import group_findings
from droidtrace_evidence.models import (
    EvidenceClassification,
    EvidenceStrength,
    Finding,
    NormalizedSeverity,
    SourceLocationType,
)
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    RawReportError,
)
from droidtrace_evidence.version import NORMALIZER_VERSION

pytestmark = pytest.mark.integration

SUBJECT_SHA256 = "a" * 64


def _context(engine: str, raw_output_format: str, version: str = NORMALIZER_VERSION):
    return NormalizationContext(
        engine=engine,
        engine_version="1.0.0",
        subject_sha256=SUBJECT_SHA256,
        observed_at=datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC),
        artifact_id="22222222-2222-2222-2222-222222222222",
        raw_output_format=raw_output_format,
        raw_output_sha256="b" * 64,
        raw_output_object_id="raw-object",
        engine_run_id="11111111-1111-1111-1111-111111111111",
        normalizer_version=version,
    )


# --- Androguard -------------------------------------------------------------


def test_the_androguard_report_produces_observations() -> None:
    """The real report of the real runner becomes normalized observations."""
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    assert result.findings
    rules = {finding.rule_id for finding in result.findings}
    assert "androguard.observation.permission" in rules
    assert "androguard.observation.exported_component" in rules
    assert "androguard.observation.application_flag" in rules
    assert "androguard.observation.native_library" in rules
    assert "androguard.observation.url" in rules

    for finding in result.findings:
        assert finding.schema_version == "1.0"
        assert finding.normalizer_version == NORMALIZER_VERSION
        assert finding.source_artifact.sha256 == SUBJECT_SHA256
        assert finding.provenance.raw_output_object_id == "raw-object"
        assert finding.provenance.raw_output_sha256 == "b" * 64
        assert finding.evidence_classification is EvidenceClassification.OBSERVED
        assert finding.evidence_strength is EvidenceStrength.CONFIRMED
        assert len(finding.finding_id) == 64


def test_the_androguard_observations_point_at_the_manifest() -> None:
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    permission = next(
        finding
        for finding in result.findings
        if finding.rule_id == "androguard.observation.permission"
    )
    assert permission.source_location is not None
    assert permission.source_location.type is SourceLocationType.MANIFEST_ELEMENT
    assert permission.source_location.element == "uses-permission"
    assert permission.evidence
    assert permission.evidence[0].location is not None
    assert permission.evidence[0].location.element == "uses-permission"


def test_a_report_with_missing_optional_fields_is_still_read() -> None:
    """Missing information stays unknown; it is never invented."""
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-missing-fields.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    assert result.coverage["manifest"] == 1.0

    # The package the manifest does declare is an observation; the
    # attributes it does not declare stay unknown rather than guessed.
    metadata = [
        finding
        for finding in result.findings
        if finding.rule_id == "androguard.observation.manifest_metadata"
    ]
    assert len(metadata) == 1
    data = metadata[0].evidence[0].data
    assert data["package"] == "org.example.minimal"
    assert data["version_code"] is None
    assert data["min_sdk"] is None
    assert data["target_sdk"] is None

    # Nothing else was invented from the missing fields.
    rules = {finding.rule_id for finding in result.findings}
    assert rules == {"androguard.observation.manifest_metadata"}


def test_a_report_of_an_unknown_version_is_refused() -> None:
    with pytest.raises(RawReportError):
        normalize_by_format(
            "droidtrace.androguard.report/1.0",
            fixture("androguard-unknown-version.json"),
            _context("androguard", "droidtrace.androguard.report/1.0"),
        )


def test_a_partial_analysis_is_reported_as_a_gap() -> None:
    """A component that could not be parsed is a gap, not a clean result."""
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-partial.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    assert result.coverage["manifest"] == 0.0
    assert "manifest_not_parsed" in result.skipped_reasons
    assert result.diagnostics
    rules = {finding.rule_id for finding in result.findings}
    assert "androguard.observation.parse_failure" in rules


# --- APKiD ------------------------------------------------------------------


def test_the_apkid_report_produces_indicators() -> None:
    """The native report of the real program becomes normalized indicators."""
    result = normalize_by_format(
        "apkid.json/1.0",
        fixture("apkid-insecure.json"),
        _context("apkid", "apkid.json/1.0"),
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "apkid.indicator.compiler"
    # An indicator is a heuristic, never a malware verdict.
    assert finding.evidence_classification is EvidenceClassification.HEURISTIC
    assert finding.severity is NormalizedSeverity.INFO
    assert finding.native_severity is None
    assert finding.native_score is None
    assert finding.source_location is not None
    assert finding.source_location.archive_member == "classes.dex"


def test_the_apkid_report_never_leaks_the_scratch_path() -> None:
    """The path of the worker must not reach a finding."""
    result = normalize_by_format(
        "apkid.json/1.0",
        fixture("apkid-insecure.json"),
        _context("apkid", "apkid.json/1.0"),
    )
    location = result.findings[0].source_location
    assert location is not None
    assert location.archive_member == "classes.dex"
    assert "/tmp/" not in str(location.path)


def test_several_indicators_produce_several_findings() -> None:
    result = normalize_by_format(
        "apkid.json/1.0",
        fixture("apkid-indicators.json"),
        _context("apkid", "apkid.json/1.0"),
    )
    assert len(result.findings) == 3
    rules = {finding.rule_id for finding in result.findings}
    assert rules == {
        "apkid.indicator.compiler",
        "apkid.indicator.packer",
        "apkid.indicator.obfuscator",
    }
    # The indicators of one member are distinct findings.
    fingerprints = {finding.finding_id for finding in result.findings}
    assert len(fingerprints) == 3


def test_an_empty_apkid_report_produces_no_findings() -> None:
    """A valid but empty report says that nothing was found."""
    result = normalize_by_format(
        "apkid.json/1.0",
        fixture("apkid-empty-report.json"),
        _context("apkid", "apkid.json/1.0"),
    )
    assert result.findings == []
    assert result.coverage["archive_members"] == 1.0


def test_a_malformed_apkid_report_is_refused() -> None:
    with pytest.raises(RawReportError):
        normalize_by_format(
            "apkid.json/1.0",
            fixture("apkid-malformed.json"),
            _context("apkid", "apkid.json/1.0"),
        )


# --- Quark ------------------------------------------------------------------


def test_the_quark_report_produces_behavioural_findings() -> None:
    """The native report of the real program becomes normalized findings."""
    result = normalize_by_format(
        "quark.json/1.0",
        fixture("quark-insecure.json"),
        _context("quark", "quark.json/1.0"),
    )
    assert result.findings
    assert result.engine_metadata["rules_evaluated"] == 280
    assert result.engine_metadata["rules_triggered"] == len(result.findings)
    for finding in result.findings:
        assert finding.rule_id.startswith("quark.rule.")
        assert finding.evidence_classification is EvidenceClassification.INFERRED
        # Quark's own score is kept apart from the normalized severity.
        assert finding.native_score is not None
        assert finding.severity is NormalizedSeverity.INFO
        assert finding.confidence is not None
        assert 0.0 <= finding.confidence <= 1.0


def test_the_quark_threat_level_is_not_a_normalized_severity() -> None:
    """The engine's own verdict stays in the metadata of the run."""
    result = normalize_by_format(
        "quark.json/1.0",
        fixture("quark-insecure.json"),
        _context("quark", "quark.json/1.0"),
    )
    assert result.engine_metadata["quark_threat_level"] == "High Risk"
    for finding in result.findings:
        assert finding.severity is NormalizedSeverity.INFO
        assert finding.native_severity is None


def test_a_quark_report_with_no_crime_is_an_empty_result() -> None:
    result = normalize_by_format(
        "quark.json/1.0",
        fixture("quark-empty-report.json"),
        _context("quark", "quark.json/1.0"),
    )
    assert result.findings == []
    assert result.engine_metadata["rules_evaluated"] == 0
    assert "no_rules_evaluated" in result.skipped_reasons


def test_a_malformed_quark_report_is_refused() -> None:
    with pytest.raises(RawReportError):
        normalize_by_format(
            "quark.json/1.0",
            fixture("quark-malformed.json"),
            _context("quark", "quark.json/1.0"),
        )


def test_a_quark_report_without_crimes_is_refused() -> None:
    with pytest.raises(RawReportError):
        normalize_by_format(
            "quark.json/1.0",
            fixture("quark-missing-crimes.json"),
            _context("quark", "quark.json/1.0"),
        )


# --- the versions ------------------------------------------------------------


def test_the_two_normalizer_versions_produce_different_representations() -> None:
    """A new normalizer version is a new representation of the same report."""
    raw = fixture("quark-insecure.json")
    first = normalize_by_format("quark.json/1.0", raw, _context("quark", "quark.json/1.0", "1.0.0"))
    second = normalize_by_format(
        "quark.json/1.0", raw, _context("quark", "quark.json/1.0", "1.1.0")
    )
    assert len(first.findings) == len(second.findings)
    # The identity of an observation does not depend on the version.
    assert {finding.finding_id for finding in first.findings} == {
        finding.finding_id for finding in second.findings
    }
    # The refinement of version 1.1.0 is visible.
    assert all(finding.native_severity is None for finding in first.findings)
    assert all(finding.native_severity == "High Risk" for finding in second.findings)
    assert all(finding.normalizer_version == "1.1.0" for finding in second.findings)


def test_an_unknown_normalizer_version_is_refused() -> None:
    with pytest.raises(RawReportError):
        normalize_by_format(
            "quark.json/1.0",
            fixture("quark-empty-report.json"),
            _context("quark", "quark.json/1.0", "9.9.9"),
        )


def test_a_report_of_another_engine_is_refused() -> None:
    """The format of the report decides which normalizer may read it."""
    with pytest.raises(RawReportError):
        normalize_by_format(
            "apkid.json/1.0",
            fixture("quark-empty-report.json"),
            _context("apkid", "apkid.json/1.0"),
        )


# --- the identity and the grouping -------------------------------------------


def test_the_fingerprint_is_stable_across_runs() -> None:
    """The same report produces the same identities."""
    raw = fixture("androguard-insecure.json")
    first = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        raw,
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    second = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        raw,
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    assert [finding.finding_id for finding in first.findings] == [
        finding.finding_id for finding in second.findings
    ]


def test_different_issues_do_not_share_a_fingerprint() -> None:
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    fingerprints = {finding.finding_id for finding in result.findings}
    assert len(fingerprints) == len(result.findings)


def test_two_engines_that_report_the_same_issue_are_grouped() -> None:
    """Cross-engine agreement is corroboration, not a confirmation."""
    androguard = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    quark = normalize_by_format(
        "quark.json/1.0",
        fixture("quark-insecure.json"),
        _context("quark", "quark.json/1.0"),
    )
    assert androguard.findings and quark.findings

    # Give the Quark finding the same issue identity as an Androguard one,
    # which is what happens when two engines observe the same thing.
    quark_findings = [
        finding.model_copy(update={"issue_key": "permission:android.permission.internet"})
        for finding in quark.findings
    ]
    groups = group_findings([*androguard.findings, *quark_findings])
    cross_engine = [group for group in groups if len(group.distinct_engines) > 1]
    assert cross_engine
    everything = [*androguard.findings, *quark_findings]
    for group in cross_engine:
        assert group.constitutes_confirmation is False
        # Every member is still there.
        assert len(group.members) == len(
            [finding for finding in everything if finding.issue_key == group.issue_key]
        )


def test_a_single_observation_is_not_a_group() -> None:
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    assert group_findings(result.findings) == []


def test_the_findings_of_two_engines_are_never_merged() -> None:
    """The grouping is a view; the findings keep their own identity."""
    first = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    second = normalize_by_format(
        "apkid.json/1.0",
        fixture("apkid-insecure.json"),
        _context("apkid", "apkid.json/1.0"),
    )
    findings = [*first.findings, *second.findings]
    groups = group_findings(findings)
    # Every finding is still a finding of its own.
    assert len(findings) == len(first.findings) + len(second.findings)
    for group in groups:
        for member in group.members:
            assert any(finding.finding_id == member.finding_id for finding in findings)


def test_a_finding_validates_against_the_contract() -> None:
    """Every finding the normalizers produce satisfies the contract."""
    result = normalize_by_format(
        "droidtrace.androguard.report/1.0",
        fixture("androguard-insecure.json"),
        _context("androguard", "droidtrace.androguard.report/1.0"),
    )
    for finding in result.findings:
        assert isinstance(finding, Finding)
        # The model round-trips through JSON without losing anything.
        again = Finding.model_validate(finding.to_dict())
        assert again.finding_id == finding.finding_id
        assert again.evidence == finding.evidence


def test_the_fixture_corpus_is_complete() -> None:
    """Every fixture the tests rely on exists."""
    for name in (
        "androguard-benign.json",
        "androguard-insecure.json",
        "androguard-empty.json",
        "androguard-missing-fields.json",
        "androguard-unknown-version.json",
        "androguard-partial.json",
        "apkid-benign.json",
        "apkid-insecure.json",
        "apkid-empty.json",
        "apkid-empty-report.json",
        "apkid-indicators.json",
        "apkid-malformed.json",
        "quark-benign.json",
        "quark-insecure.json",
        "quark-empty.json",
        "quark-empty-report.json",
        "quark-malformed.json",
        "quark-missing-crimes.json",
    ):
        assert fixture(name)


def test_the_fixture_directory_is_not_empty() -> None:
    directory = Path(__file__).resolve().parent / "fixtures" / "engine_outputs"
    assert directory.is_dir()
    assert list(directory.glob("*.json"))
