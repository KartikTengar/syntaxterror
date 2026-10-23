"""Tests for the APK comparison service (Phase 09 Slice E).

The fixtures are two synthetic analysis snapshots with controlled differences,
built directly as the shape the API persists. The suite covers every category
the phase requires and, in the second half, the honesty rules: a missing source
is not a negative result, and a repeated comparison is reproducible.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from droidtrace.services.comparison_service import (
    ComparisonOutcome,
    DifferenceState,
    _finding_identity,
    _findings_indicators,
    compare_sides,
    comparison_configuration_digest,
)


def _finding(
    *,
    artifact: Artifact,
    engine_run: EngineRun,
    analysis: AnalysisRun,
    rule_id: str,
    engine: str = "androguard",
    title: str = "an observation",
    evidence: list[dict],
    finding_id: str,
    ruleset_version: str = "androguard-rules-1.0",
    severity: str = "info",
    classification: str = "observed",
) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=engine_run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=finding_id,
        engine=engine,
        engine_version="3.3.5",
        ruleset_version=ruleset_version,
        rule_id=rule_id,
        title=title,
        category="network",
        severity=severity,
        evidence_strength="confirmed",
        evidence_classification=classification,
        source_artifact_sha256=artifact.sha256,
        evidence=evidence,
        issue_key=f"{rule_id}:{evidence[0]['identifier'] if evidence else ''}",
        observed_at=datetime.now(UTC),
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )


def _build_side(*, artifact, analysis, engine_runs, findings):
    """Populate a side exactly as :func:`load_side` would from persisted rows."""
    from droidtrace.services.comparison_service import _Side

    side = _Side(
        artifact=artifact, analysis_run=analysis, engine_runs=engine_runs, findings=findings
    )
    for finding in findings:
        for indicator, location in _findings_indicators(finding):
            side.indicators.setdefault(indicator.digest, indicator)
            side.indicator_locations.setdefault(indicator.digest, location)
        side.finding_digests[finding.finding_id] = _finding_identity(finding)
    return side


def _side(
    *,
    case_id,
    sha256: str,
    permissions: list[str],
    urls: list[str],
    certificate: str | None = None,
    libraries: list[dict] | None = None,
    advisories: list[dict] | None = None,
    components: list[dict] | None = None,
    manifest: dict | None = None,
    flags: list[str] | None = None,
    dynamic: bool = False,
) -> tuple:
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case_id,
        object_id=uuid.uuid4().hex,
        sha256=sha256,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    analysis = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        requested_by="test",
    )
    engine_run = EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        engine="androguard",
        engine_version="3.3.5",
        ruleset_version="androguard-rules-1.0",
        config_digest="c" * 64,
        idempotency_key=uuid.uuid4().hex,
        status=EngineRunStatus.SUCCEEDED,
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        error_category=ErrorCategory.NONE,
    )
    findings: list[Finding] = []
    index = 0
    for permission in permissions:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="androguard.observation.permission",
                title="a permission was observed",
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": permission,
                        "data": {"permission": permission},
                    }
                ],
                finding_id=uuid.uuid4().hex,
            )
        )
        index += 1
    for url in urls:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="androguard.observation.url",
                title="a URL was observed",
                evidence=[{"type": "url", "identifier": url, "data": {"url": url}}],
                finding_id=uuid.uuid4().hex,
            )
        )
        index += 1
    if certificate:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="certificates.signing",
                title="a signing certificate was observed",
                evidence=[
                    {
                        "type": "certificate",
                        "identifier": certificate.upper(),
                        "data": {"algorithm": "sha256", "subject_kind": "certificate"},
                    }
                ],
                finding_id=uuid.uuid4().hex,
                ruleset_version="certificates-1.0",
            )
        )
        index += 1
    for library in libraries or []:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="sca.tier_a_build_provenance",
                title="a library was identified",
                evidence=[
                    {
                        "type": "other",
                        "identifier": f"{library['group']}:{library['name']}:{library.get('version')}",
                        "data": {
                            "group": library["group"],
                            "name": library["name"],
                            "version": library.get("version"),
                            "version_state": library.get("version_state", "exact"),
                        },
                    }
                ],
                finding_id=uuid.uuid4().hex,
                ruleset_version="sca-1.0",
            )
        )
        index += 1
    for advisory in advisories or []:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="sca.vulnerability_match",
                title="a vulnerability advisory matched",
                evidence=[
                    {
                        "type": "other",
                        "identifier": advisory["id"],
                        "data": {
                            "advisory_id": advisory["id"],
                            "snapshot_id": advisory["snapshot"],
                        },
                    }
                ],
                finding_id=uuid.uuid4().hex,
                ruleset_version="sca-1.0",
            )
        )

    for component in components or []:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="androguard.observation.exported_component",
                title="a component is exported",
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": component["name"],
                        "data": {
                            "component": component["name"],
                            "kind": component.get("kind", "activity"),
                        },
                    }
                ],
                finding_id=uuid.uuid4().hex,
            )
        )
    if manifest is not None:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="androguard.observation.manifest_metadata",
                title="the manifest declares the application identity",
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": manifest.get("package") or "",
                        "data": dict(manifest),
                    }
                ],
                finding_id=uuid.uuid4().hex,
            )
        )
    for flag in flags or []:
        findings.append(
            _finding(
                artifact=artifact,
                engine_run=engine_run,
                analysis=analysis,
                rule_id="androguard.observation.application_flag",
                title="an application attribute is set",
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": flag,
                        "data": {"flag": flag, "value": True},
                    }
                ],
                finding_id=uuid.uuid4().hex,
            )
        )

    runs = [engine_run]
    if certificate:
        # The certificates engine is what produces certificate records. A
        # record that exists without its engine run is a fiction, and the
        # comparison must not treat a side that never ran the engine as
        # having been examined for certificates.
        runs.append(
            EngineRun(
                id=uuid.uuid4(),
                analysis_run_id=analysis.id,
                artifact_id=artifact.id,
                engine="certificates",
                engine_version="1.0",
                ruleset_version="certificates-1.0",
                config_digest="f" * 64,
                idempotency_key=uuid.uuid4().hex,
                status=EngineRunStatus.SUCCEEDED,
                outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
                error_category=ErrorCategory.NONE,
            )
        )
    if libraries or advisories:
        runs.append(
            EngineRun(
                id=uuid.uuid4(),
                analysis_run_id=analysis.id,
                artifact_id=artifact.id,
                engine="sca",
                engine_version="1.0",
                ruleset_version="sca-1.0",
                config_digest="9" * 64,
                idempotency_key=uuid.uuid4().hex,
                status=EngineRunStatus.SUCCEEDED,
                outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
                error_category=ErrorCategory.NONE,
            )
        )
    if dynamic:
        runs.append(
            EngineRun(
                id=uuid.uuid4(),
                analysis_run_id=analysis.id,
                artifact_id=artifact.id,
                engine="dynamic-trace",
                engine_version="1.0",
                ruleset_version="dynamic-trace-rules-1.0",
                config_digest="d" * 64,
                idempotency_key=uuid.uuid4().hex,
                status=EngineRunStatus.SUCCEEDED,
                outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
                error_category=ErrorCategory.NONE,
                raw_output_object_id="report-object-id",
                raw_output_sha256="e" * 64,
            )
        )

    side = _build_side(
        artifact=artifact,
        analysis=analysis,
        engine_runs=runs,
        findings=findings,
    )
    return side, artifact


# ──────────────────────────────────────────────────────────────────────
# Artifact identity
# ──────────────────────────────────────────────────────────────────────


def test_identical_artifacts_compare_as_identical_content() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    identity = result.categories["artifact_identity"]
    sha = next(item for item in identity.items if item["item"] == "sha256")
    assert sha["state"] == DifferenceState.UNCHANGED.value
    assert "collision resistance" in sha["meaning"]


def test_different_artifacts_compare_as_changed_content() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    sha = next(
        item for item in result.categories["artifact_identity"].items if item["item"] == "sha256"
    )
    assert sha["state"] == DifferenceState.CHANGED.value


# ──────────────────────────────────────────────────────────────────────
# Permissions and certificates
# ──────────────────────────────────────────────────────────────────────


def test_a_permission_added_on_one_side_is_added() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(
        case_id=case_id, sha256="b" * 64, permissions=["android.permission.CAMERA"], urls=[]
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    camera = next(
        item
        for item in result.categories["manifest_and_permissions"].items
        if item["item"] == "android.permission.CAMERA"
    )
    assert camera["state"] == DifferenceState.ADDED.value


def test_a_permission_removed_on_one_side_is_removed() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=["android.permission.CAMERA"],
        urls=[],
    )
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    camera = next(
        item
        for item in result.categories["manifest_and_permissions"].items
        if item["item"] == "android.permission.CAMERA"
    )
    assert camera["state"] == DifferenceState.REMOVED.value


def test_a_changed_signing_certificate_is_a_result_not_a_verdict() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[], certificate="a" * 64)
    right, _ = _side(
        case_id=case_id, sha256="b" * 64, permissions=[], urls=[], certificate="b" * 64
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    certificates = result.categories["certificates_and_signers"].items
    assert len(certificates) == 2
    states = {item["state"] for item in certificates}
    assert states == {DifferenceState.REMOVED.value, DifferenceState.ADDED.value}
    for item in certificates:
        assert "legitimate rotation is possible" in item["meaning"]


# ──────────────────────────────────────────────────────────────────────
# Libraries, vulnerabilities, indicators
# ──────────────────────────────────────────────────────────────────────


def test_an_added_library_is_added_with_its_version_state() -> None:
    case_id = uuid.uuid4()
    # Both sides ran the supply-chain engine, so the difference between them
    # is a difference in the software and not a gap in the analysis.
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        libraries=[{"group": "com.example", "name": "lib", "version": "1.0.0"}],
    )
    right, _ = _side(
        case_id=case_id,
        sha256="b" * 64,
        permissions=[],
        urls=[],
        libraries=[
            {"group": "com.example", "name": "lib", "version": "1.0.0"},
            {"group": "com.example", "name": "other", "version": "2.0.0"},
        ],
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    libraries = {item["item"]: item for item in result.categories["libraries"].items}
    assert libraries["com.example:other:2.0.0"]["state"] == (DifferenceState.ADDED.value)
    assert libraries["com.example:lib:1.0.0"]["state"] == (DifferenceState.UNCHANGED.value)
    assert libraries["com.example:other:2.0.0"]["version_state"] == "exact"


def test_a_library_only_on_one_side_is_not_analyzed_when_that_side_never_ran_the_engine() -> None:
    """The right side was never examined for libraries, so nothing is removed."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        libraries=[{"group": "com.example", "name": "lib", "version": "1.0.0"}],
    )
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    libraries = result.categories["libraries"].items
    assert len(libraries) == 1
    assert libraries[0]["state"] == DifferenceState.NOT_ANALYZED.value
    assert result.categories["libraries"].coverage == "partial"
    assert "sca:not_analyzed:right" in result.categories["libraries"].missing_sources


def test_a_library_with_an_unknown_version_stays_unknown() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        libraries=[
            {"group": "com.example", "name": "lib", "version": None, "version_state": "unknown"}
        ],
    )
    right, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        libraries=[
            {"group": "com.example", "name": "lib", "version": None, "version_state": "unknown"}
        ],
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    item = result.categories["libraries"].items[0]
    assert item["state"] == DifferenceState.UNCHANGED.value
    assert item["item"] == "com.example:lib"
    assert item["version_state"] == "unknown"


def test_a_shared_popular_sdk_is_annotated_but_not_a_verdict() -> None:
    case_id = uuid.uuid4()
    library = {"group": "com.google.android.gms", "name": "play-services", "version": "1.0"}
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[], libraries=[library])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[], libraries=[library])
    result = compare_sides(case_id=case_id, left=left, right=right)
    item = result.categories["libraries"].items[0]
    assert item["policy_id"] == "popular-sdk-google-play-services"
    assert "common development choice" in item["policy_note"]


def test_a_vulnerability_records_the_snapshot_it_was_matched_under() -> None:
    case_id = uuid.uuid4()
    advisory = {"id": "CVE-2023-12345", "snapshot": "snapshot-a"}
    left, _ = _side(
        case_id=case_id, sha256="a" * 64, permissions=[], urls=[], advisories=[advisory]
    )
    # The right side ran the supply-chain engine and matched nothing, so the
    # advisory really is absent from the right side.
    right, _ = _side(
        case_id=case_id,
        sha256="b" * 64,
        permissions=[],
        urls=[],
        advisories=[{"id": "CVE-2024-99999", "snapshot": "snapshot-b"}],
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    items = {item["item"]: item for item in result.categories["vulnerabilities"].items}
    item = items["CVE-2023-12345"]
    assert item["state"] == DifferenceState.REMOVED.value
    assert item["snapshot_id"] == "snapshot-a"
    assert "snapshot" in item["meaning"]
    assert items["CVE-2024-99999"]["state"] == DifferenceState.ADDED.value


def test_indicators_keep_their_original_value_and_method() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id, sha256="a" * 64, permissions=[], urls=["https://Example.COM/a"]
    )
    right, _ = _side(
        case_id=case_id, sha256="b" * 64, permissions=[], urls=["https://example.com/a"]
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    domains = [
        item for item in result.categories["indicators"].items if item["indicator_type"] == "domain"
    ]
    assert domains
    unchanged = [item for item in domains if item["state"] == DifferenceState.UNCHANGED.value]
    assert unchanged
    # The canonical value is identical; the original is preserved from the
    # source that produced it, which for a host is the URL it was found in.
    assert unchanged[0]["item"] == "example.com"
    assert unchanged[0]["left"]["original"].lower() == "example.com"

    # And the URL itself, whose comparison form drops only the implied port.
    urls = [
        item for item in result.categories["indicators"].items if item["indicator_type"] == "url"
    ]
    assert urls
    assert urls[0]["item"] == "https://example.com/a"


# ──────────────────────────────────────────────────────────────────────
# Honest states
# ──────────────────────────────────────────────────────────────────────


def test_a_skipped_engine_is_not_an_engine_that_found_nothing() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    coverage = {item["item"]: item for item in result.categories["analysis_coverage"].items}
    # An engine that ran and succeeded is distinguishable from one that is absent.
    androguard = coverage["androguard"]
    assert androguard["left"]["outcome"] == "succeeded_with_findings"
    # The SCA engine never ran: the missing source is reported, and the
    # libraries category is marked partial rather than empty.
    assert result.categories["libraries"].missing_sources == ["sca"]
    assert result.categories["libraries"].coverage == "partial"
    assert result.outcome is ComparisonOutcome.PARTIAL


def test_a_missing_source_is_reported_as_partial_not_as_no_difference() -> None:
    """A skipped engine is never rendered as a clean result."""
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    assert result.missing_sources
    assert result.outcome is ComparisonOutcome.PARTIAL
    assert "sca" in result.missing_sources


# ──────────────────────────────────────────────────────────────────────
# Dynamic evidence
# ──────────────────────────────────────────────────────────────────────


def test_a_trace_on_one_side_only_is_not_a_behaviour_difference() -> None:
    """No trace is not proof that behaviour was added or removed."""
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[], dynamic=True)
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    dynamic = result.categories["dynamic_evidence"]
    states = {item["state"] for item in dynamic.items}
    assert DifferenceState.NOT_ANALYZED.value in states
    for item in dynamic.items:
        if item["item"] == "right_dynamic_trace":
            assert "not evidence that no behaviour occurred" in item["meaning"]
            assert item["state"] == DifferenceState.NOT_ANALYZED.value


def test_a_trace_is_labelled_as_recorded_never_as_live_observation() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[], dynamic=True)
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    recorded = [
        item
        for item in result.categories["dynamic_evidence"].items
        if item["item"] == "left_dynamic_trace"
    ]
    assert recorded
    assert recorded[0]["state"] == DifferenceState.UNCHANGED.value
    assert "not an observation of the application on a real device" in recorded[0]["meaning"]
    # The trace is recorded by its object id and digest, never invented.
    assert recorded[0]["report_object_id"] == "report-object-id"
    assert recorded[0]["report_sha256"] == "e" * 64


# ──────────────────────────────────────────────────────────────────────
# Reproducibility
# ──────────────────────────────────────────────────────────────────────


def test_a_comparison_content_is_reproducible() -> None:
    case_id = uuid.uuid4()

    def build() -> tuple:
        return (
            _side(
                case_id=case_id,
                sha256="a" * 64,
                permissions=["android.permission.INTERNET"],
                urls=["https://example.com/a", "https://other.example/b"],
                certificate="a" * 64,
                libraries=[{"group": "com.example", "name": "lib", "version": "1.0.0"}],
                advisories=[{"id": "CVE-2023-12345", "snapshot": "snapshot-a"}],
            )[0],
            _side(
                case_id=case_id,
                sha256="b" * 64,
                permissions=["android.permission.INTERNET", "android.permission.CAMERA"],
                urls=["https://example.com/a", "https://third.example/c"],
                certificate="b" * 64,
                libraries=[{"group": "com.example", "name": "lib", "version": "2.0.0"}],
                advisories=[],
            )[0],
        )

    left_a, right_a = build()
    result_a = compare_sides(case_id=case_id, left=left_a, right=right_a)

    # The same *records* rebuilt produce the same semantic content. The
    # findings carry different UUIDs between the two builds, so the comparison
    # is compared at the category level, which is identity-driven.
    left_b, right_b = build()
    result_b = compare_sides(case_id=case_id, left=left_b, right=right_b)

    import json

    def _content(result):
        """The deterministic content, without per-record creation identifiers.

        A finding id is a *record* identifier, not comparison content: the
        comparison is reproducible at the level of what it concluded.
        """

        def strip(value):
            if isinstance(value, dict):
                return {key: strip(item) for key, item in value.items() if not key.endswith("_id")}
            if isinstance(value, list):
                return [strip(item) for item in value]
            return value

        return json.dumps(
            {name: strip(category.items) for name, category in sorted(result.categories.items())},
            sort_keys=True,
            default=str,
        )

    assert _content(result_a) == _content(result_b)
    assert result_a.manifest["configuration_digest"] == result_b.manifest["configuration_digest"]


def test_the_configuration_digest_changes_with_the_configuration() -> None:
    first = comparison_configuration_digest({"categories": ["all"]})
    second = comparison_configuration_digest({"categories": ["identity"]})
    assert first != second


def test_the_configuration_digest_is_stable_for_the_same_configuration() -> None:
    first = comparison_configuration_digest({"a": 1, "b": [2, 3]})
    second = comparison_configuration_digest({"b": [2, 3], "a": 1})
    assert first == second


# ──────────────────────────────────────────────────────────────────────
# Components, manifest settings and the score that does not exist
# ──────────────────────────────────────────────────────────────────────


def test_an_added_component_is_added() -> None:
    """A component that only one side declares is an addition."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        components=[{"name": "com.example.MainActivity", "kind": "activity"}],
    )
    right, _ = _side(
        case_id=case_id,
        sha256="b" * 64,
        permissions=[],
        urls=[],
        components=[
            {"name": "com.example.MainActivity", "kind": "activity"},
            {"name": "com.example.ExportedService", "kind": "service"},
        ],
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    components = result.categories["components"]
    states = {item["item"]: item["state"] for item in components.items}
    assert states["com.example.ExportedService"] == DifferenceState.ADDED.value
    assert states["com.example.MainActivity"] == DifferenceState.UNCHANGED.value


def test_a_manifest_attribute_that_changed_is_changed() -> None:
    """The SDK level and the version are comparable manifest attributes."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        manifest={
            "package": "com.example.app",
            "version_code": "1",
            "version_name": "1.0",
            "min_sdk": "21",
            "target_sdk": "33",
        },
    )
    right, _ = _side(
        case_id=case_id,
        sha256="b" * 64,
        permissions=[],
        urls=[],
        manifest={
            "package": "com.example.app",
            "version_code": "7",
            "version_name": "1.7",
            "min_sdk": "21",
            "target_sdk": "34",
        },
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    settings = result.categories["manifest_settings"]
    states = {item["item"]: item["state"] for item in settings.items}
    assert states["target_sdk"] == DifferenceState.CHANGED.value
    assert states["version_code"] == DifferenceState.CHANGED.value
    assert states["package"] == DifferenceState.UNCHANGED.value
    assert states["min_sdk"] == DifferenceState.UNCHANGED.value


def test_a_manifest_attribute_that_was_never_observed_stays_unknown() -> None:
    """An attribute nobody observed is unknown, not absent."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=[],
        urls=[],
        manifest={"package": "com.example.app"},
    )
    right, _ = _side(
        case_id=case_id,
        sha256="b" * 64,
        permissions=[],
        urls=[],
        manifest={"package": "com.example.app"},
    )
    result = compare_sides(case_id=case_id, left=left, right=right)
    settings = result.categories["manifest_settings"]
    states = {item["item"]: item["state"] for item in settings.items}
    assert states["min_sdk"] == DifferenceState.UNKNOWN.value
    assert states["package"] == DifferenceState.UNCHANGED.value


def test_an_application_flag_is_compared_as_a_manifest_setting() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[], flags=["debuggable"])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[], flags=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    settings = result.categories["manifest_settings"]
    states = {item["item"]: item["state"] for item in settings.items}
    assert states["flag:debuggable"] == DifferenceState.UNKNOWN.value


def _triage_score(
    side,
    *,
    score: float,
    band: str,
    policy_digest: str = "d" * 64,
    policy_version: str = "1.0.0",
):
    """A stored triage score for one side of a comparison."""
    from droidtrace.db.models import TriageScore

    return TriageScore(
        id=uuid.uuid4(),
        case_id=side.artifact.case_id,
        analysis_run_id=side.analysis_run.id if side.analysis_run else uuid.uuid4(),
        artifact_id=side.artifact.id,
        policy_name="droidtrace-default",
        policy_version=policy_version,
        policy_digest=policy_digest,
        policy_schema_version="1.0",
        service_version="1.0.0",
        evidence_schema_version="1.0",
        normalizer_version="1.0.0",
        input_digest="a" * 64,
        score=score,
        band=band,
        band_meaning="a meaning",
        interpretation="not a probability",
        limitations="provisional",
        created_by="test",
    )


def test_the_triage_score_reports_a_missing_score_as_not_analysed() -> None:
    """A score that was never computed is not a score of zero."""
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(case_id=case_id, left=left, right=right)
    scores = result.categories["scores"]
    assert scores.items
    assert scores.items[0]["state"] == DifferenceState.NOT_ANALYZED.value
    assert scores.items[0]["left"] is None
    assert scores.items[0]["right"] is None
    # The score is not a missing *source*: nothing was expected to arrive.
    assert "triage_score:not_implemented" not in result.missing_sources


def test_two_scores_under_one_policy_are_compared() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    left.triage_score = _triage_score(left, score=42.0, band="priority")
    right.triage_score = _triage_score(right, score=42.0, band="priority")
    result = compare_sides(case_id=case_id, left=left, right=right)
    scores = result.categories["scores"]
    states = {item["item"]: item["state"] for item in scores.items}
    assert states["triage_score"] == DifferenceState.UNCHANGED.value
    assert scores.items[0]["left"]["score"] == 42.0


def test_two_different_scores_are_reported_as_changed() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    left.triage_score = _triage_score(left, score=42.0, band="priority")
    right.triage_score = _triage_score(right, score=11.0, band="routine")
    result = compare_sides(case_id=case_id, left=left, right=right)
    scores = result.categories["scores"]
    states = {item["item"]: item["state"] for item in scores.items}
    assert states["triage_score"] == DifferenceState.CHANGED.value
    assert states["triage_band"] == DifferenceState.CHANGED.value


def test_two_scores_under_different_policies_are_not_compared() -> None:
    """The difference would be a difference between policies, not artifacts."""
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    left.triage_score = _triage_score(left, score=42.0, band="priority", policy_digest="d" * 64)
    right.triage_score = _triage_score(right, score=11.0, band="routine", policy_digest="e" * 64)
    result = compare_sides(case_id=case_id, left=left, right=right)
    scores = result.categories["scores"]
    assert scores.items[0]["state"] == DifferenceState.UNSUPPORTED.value
    assert "different policies" in scores.items[0]["meaning"]


def test_one_scored_side_is_incomplete_rather_than_a_difference() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    left.triage_score = _triage_score(left, score=42.0, band="priority")
    result = compare_sides(case_id=case_id, left=left, right=right)
    scores = result.categories["scores"]
    assert scores.items[0]["state"] == DifferenceState.INCOMPLETE.value
    assert scores.items[0]["right"] is None
    assert "not a score of zero" in scores.items[0]["meaning"]


def test_a_side_that_was_never_analysed_is_never_reported_as_a_removal() -> None:
    """The plan's "partial analysis on one APK" case.

    The right artifact was never analysed. Every difference that would
    involve it is a gap in the evidence, not a statement that the software
    lost a permission, a component or a finding.
    """
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=["android.permission.CAMERA"],
        urls=["https://left.example/"],
    )
    # A right side with an artifact and an analysis run, but no engine run:
    # nothing was examined.
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    right.engine_runs = []
    right.findings = []
    right.indicators = {}
    right.indicator_locations = {}
    right.finding_digests = {}

    result = compare_sides(case_id=case_id, left=left, right=right)

    permissions = result.categories["manifest_and_permissions"].items
    assert permissions
    for item in permissions:
        assert (
            item["state"] == DifferenceState.NOT_ANALYZED.value
        ), "a permission the other side was never examined for is not removed"

    indicators = result.categories["indicators"].items
    assert indicators
    for item in indicators:
        assert item["state"] == DifferenceState.NOT_ANALYZED.value

    findings = result.categories["findings"].items
    assert findings
    for item in findings:
        assert item["state"] == DifferenceState.NOT_ANALYZED.value

    # The gap is visible: the category is partial and the side is named.
    category = result.categories["manifest_and_permissions"]
    assert category.coverage == "partial"
    assert "androguard:not_analyzed:right" in category.missing_sources
    assert result.outcome is ComparisonOutcome.PARTIAL


def test_a_side_whose_engine_failed_is_not_reported_as_a_removal() -> None:
    """A failed engine is a gap in the evidence, not a clean result."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=["android.permission.CAMERA"],
        urls=[],
    )
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    for run in right.engine_runs:
        run.outcome = EngineOutcome.TOOL_FAILURE
        run.status = EngineRunStatus.FAILED

    result = compare_sides(case_id=case_id, left=left, right=right)
    permissions = result.categories["manifest_and_permissions"].items
    assert permissions
    for item in permissions:
        assert item["state"] == DifferenceState.NOT_ANALYZED.value
    assert "androguard:not_analyzed:right" in (
        result.categories["manifest_and_permissions"].missing_sources
    )


def test_a_configuration_can_narrow_the_comparison_to_some_categories() -> None:
    """The configuration is not inert: it says what was compared."""
    case_id = uuid.uuid4()
    left, _ = _side(
        case_id=case_id,
        sha256="a" * 64,
        permissions=["android.permission.INTERNET"],
        urls=["https://example.com/a"],
    )
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    result = compare_sides(
        case_id=case_id,
        left=left,
        right=right,
        configuration={"categories": ["manifest_and_permissions"]},
    )
    assert set(result.categories) == {"manifest_and_permissions"}
    # The configuration is part of the identity, so a narrowed comparison is
    # a different comparison.
    assert result.manifest["configuration_digest"] != (comparison_configuration_digest({}))


def test_an_unknown_category_is_refused() -> None:
    case_id = uuid.uuid4()
    left, _ = _side(case_id=case_id, sha256="a" * 64, permissions=[], urls=[])
    right, _ = _side(case_id=case_id, sha256="b" * 64, permissions=[], urls=[])
    with pytest.raises(ValueError, match="unknown comparison categories"):
        compare_sides(
            case_id=case_id,
            left=left,
            right=right,
            configuration={"categories": ["not_a_category"]},
        )
