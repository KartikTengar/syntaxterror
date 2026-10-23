"""Phase 17 STIX export, round-trip and YARA-semantics tests.

The export profile is deliberately smaller than OASIS STIX. These tests
check the properties that make the profile honest:

* the same source rows produce the same bytes;
* retained source fields survive and absent source fields stay absent;
* the published profile schema validates both snapshot and case bundles;
* a YARA rule match is a heuristic custom observation, never an indicator;
* snapshot export is an administrator action and both exports are audited;
* a source bundle that was only partially importable does not lose that
  warning when it is exported again.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
    GraphNode,
    GraphSnapshot,
    YaraPack,
)
from droidtrace.services import intel_service
from droidtrace.services.authorization import Principal
from droidtrace.services.errors import (
    OperationNotPermittedError,
    ResourceNotFoundError,
    ServiceError,
)
from droidtrace.services.intel_stix import indicator_digest
from sqlalchemy import select

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPOSITORY_ROOT / "shared" / "evidence-contracts" / "stix-export-v1.schema.json"
ADMIN = Principal(
    user_id="phase17-admin",
    roles=frozenset({"admin"}),
    auth_method="api-key",
    authenticated=True,
)
ANALYST = Principal(
    user_id="phase17-analyst",
    roles=frozenset({"analyst"}),
    auth_method="api-key",
    authenticated=True,
)
ADMIN_HEADERS = {"X-API-Key": "phase17-admin-key"}
ANALYST_HEADERS = {"X-API-Key": "phase17-analyst-key"}
ARTIFACT_SHA256 = "a" * 64
RULES_SHA256 = "b" * 64
URL = "https://evil.example/malware"
DOMAIN = "evil.example"
FILE_SHA256 = "c" * 64


@pytest.fixture(autouse=True)
def phase17_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "API_KEYS", "phase17-admin:phase17-admin-key,phase17-analyst:phase17-analyst-key"
    )
    monkeypatch.setenv("API_KEY_ROLES", "phase17-admin=admin,phase17-analyst=analyst")
    monkeypatch.setenv("WORKER_API_TOKEN", "phase17-worker-token")


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="phase 17 case", created_by=ADMIN.user_id)
    db.add(row)
    await db.commit()
    return row


def _indicator(
    suffix: str,
    pattern: str,
    *,
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    value: dict[str, object] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--00000000-0000-4000-8000-{suffix}",
        "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-02T00:00:00Z",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": "2026-01-02T03:04:05Z",
    }
    value.update(extra or {})
    return value


SOURCE_BUNDLE = json.dumps(
    {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000001",
        "objects": [
            _indicator(
                "000000000101",
                f"[url:value = '{URL}']",
                extra={
                    "name": "known payload host",
                    "description": "A fixture URL retained without embellishment.",
                    "confidence": 77,
                    "labels": ["c2", "fixture"],
                    "valid_until": "2027-01-02T03:04:05Z",
                    "revoked": False,
                    "external_references": [
                        {
                            "source_name": "fixture-advisory",
                            "description": "Synthetic Phase 17 source",
                            "url": "https://example.test/advisory",
                            "external_id": "P17-1",
                            "ignored_by_importer": "not retained",
                        }
                    ],
                },
            ),
            _indicator(
                "000000000102",
                f"[domain-name:value = '{DOMAIN}']",
            ),
            _indicator(
                "000000000103",
                f"[file:hashes.'SHA-256' = '{FILE_SHA256}']",
                extra={"revoked": True},
            ),
            {"type": "malware", "id": "malware--not-imported"},
        ],
    }
).encode()


async def _import_snapshot(db, *, raw: bytes = SOURCE_BUNDLE, activate: bool = True):
    return await intel_service.import_snapshot(
        db,
        ADMIN,
        name="phase 17 fixture",
        source="fixture",
        source_version="1.0",
        license="test-only",
        redistribution_notes="synthetic fixture; not redistributed",
        raw=raw,
        activate=activate,
    )


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _assert_schema(document: dict) -> None:
    jsonschema.validate(
        instance=document,
        schema=_schema(),
        format_checker=jsonschema.FormatChecker(),
    )


async def _case_fixtures(db, case: Case) -> dict[str, object]:
    """A real graph node and a YARA finding, with only the fields tests need."""
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case.id,
        object_id=f"obj_{uuid.uuid4().hex}",
        sha256=ARTIFACT_SHA256,
        size_bytes=123,
        mime_type="application/vnd.android.package-archive",
        original_filename="fixture.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by=ADMIN.user_id,
    )
    graph = GraphSnapshot(
        case_id=case.id,
        graph_schema_version="1.0",
        indicator_normalizer_version="1.0.0",
        input_digest="d" * 64,
        policy_digest="e" * 64,
        node_count=1,
        edge_count=0,
        warnings=[],
        created_by=ADMIN.user_id,
    )
    db.add_all([artifact, graph])
    await db.flush()
    node = GraphNode(
        snapshot_id=graph.id,
        case_id=case.id,
        node_type="indicator",
        artifact_id=artifact.id,
        finding_id="finding-url-1",
        indicator_type="url",
        indicator_digest=indicator_digest("url", URL),
        label=URL,
        attributes={"value": URL},
        evidence=[],
        node_key="f" * 64,
    )
    run = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case.id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        requested_by=ADMIN.user_id,
    )
    db.add(run)
    await db.flush()
    engine_run = EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=run.id,
        artifact_id=artifact.id,
        engine="yara",
        engine_version="4.5.0",
        ruleset_version="fixture-pack-1.0",
        config_digest="1" * 64,
        status=EngineRunStatus.SUCCEEDED,
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        error_category=ErrorCategory.NONE,
        idempotency_key="phase17-yara-" + run.id.hex,
    )
    db.add_all([node, engine_run])
    await db.flush()
    finding = Finding(
        id=uuid.uuid4(),
        analysis_run_id=run.id,
        engine_run_id=engine_run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id="finding-yara-1",
        engine="yara",
        engine_version="4.5.0",
        ruleset_version="fixture-pack-1.0",
        rule_id="Fixture_Rule",
        rule_version="1.0",
        rule_title="Fixture rule title",
        title="A fixture YARA rule matched",
        category="malware-signature",
        severity="medium",
        native_severity="medium",
        confidence=0.9,
        evidence_strength="weak",
        evidence_classification="heuristic",
        source_artifact_sha256=ARTIFACT_SHA256,
        source_location={"start": 10, "end": 20},
        evidence=[{"kind": "match", "offset": 10, "preview": "not-a-verdict"}],
        issue_key="yara:fixture_rule",
        observed_at=datetime(2026, 10, 20, 12, 0, tzinfo=UTC),
        provenance={"ruleset_digest": RULES_SHA256},
        tags=["fixture", "heuristic"],
        triage_status="open",
        raw_output_object_id="obj_yara_raw",
        raw_output_sha256="2" * 64,
    )
    pack = YaraPack(
        pack_id="yara_phase17",
        name="Phase 17 fixture pack",
        version="1.0",
        source="fixture",
        license="test-only",
        rules_sha256=RULES_SHA256,
        rules_text="rule Fixture_Rule { condition: true }\n",
        status="active",
        created_by=ADMIN.user_id,
    )
    db.add_all([finding, pack])
    await db.commit()
    return {
        "artifact": artifact,
        "graph": graph,
        "node": node,
        "run": run,
        "engine_run": engine_run,
        "finding": finding,
        "pack": pack,
    }


async def test_snapshot_export_is_deterministic_and_preserves_only_source_fields(db) -> None:
    imported = await _import_snapshot(db)
    snapshot = imported.snapshot

    first = await intel_service.export_snapshot_stix(db, ADMIN, snapshot.snapshot_id)
    second = await intel_service.export_snapshot_stix(db, ADMIN, snapshot.snapshot_id)

    assert first.content == second.content
    assert first.bundle_id == second.bundle_id
    assert first.digest == hashlib.sha256(first.content).hexdigest()
    assert first.content.endswith(b"\n")
    assert first.warnings == second.warnings
    assert any("malware" in warning for warning in first.warnings)
    assert any("not an indicator" in warning for warning in first.warnings)

    document = json.loads(first.content)
    _assert_schema(document)
    assert document["id"] == first.bundle_id
    export_object = document["objects"][0]
    assert export_object["type"] == "x-droidtrace-export"
    assert export_object["x_droidtrace_export_kind"] == "snapshot"
    assert export_object["x_droidtrace_indicator_count"] == 3
    assert export_object["x_droidtrace_match_count"] == 0
    assert export_object["x_droidtrace_yara_observation_count"] == 0
    assert export_object["x_droidtrace_case_id"] is None
    assert export_object["x_droidtrace_snapshot"]["snapshot_id"] == snapshot.snapshot_id
    assert export_object["x_droidtrace_snapshot"]["license"] == "test-only"
    assert export_object["x_droidtrace_warnings"] == list(first.warnings)

    indicators = {
        item["pattern"]: item for item in document["objects"] if item["type"] == "indicator"
    }
    assert set(indicators) == {
        f"[url:value = '{URL}']",
        f"[domain-name:value = '{DOMAIN}']",
        f"[file:hashes.'SHA-256' = '{FILE_SHA256}']",
    }

    url_indicator = indicators[f"[url:value = '{URL}']"]
    assert url_indicator["id"] == "indicator--00000000-0000-4000-8000-000000000101"
    assert url_indicator["name"] == "known payload host"
    assert url_indicator["description"] == "A fixture URL retained without embellishment."
    assert url_indicator["confidence"] == 77
    assert url_indicator["labels"] == ["c2", "fixture"]
    assert url_indicator["valid_from"] == "2026-01-02T03:04:05Z"
    assert url_indicator["valid_until"] == "2027-01-02T03:04:05Z"
    assert url_indicator["revoked"] is False
    assert url_indicator["external_references"] == [
        {
            "source_name": "fixture-advisory",
            "description": "Synthetic Phase 17 source",
            "url": "https://example.test/advisory",
            "external_id": "P17-1",
        }
    ]
    assert url_indicator["x_droidtrace_confidence_state"] == "present"
    assert url_indicator["x_droidtrace_labels_state"] == "present"
    assert url_indicator["x_droidtrace_valid_from_basis"] == "source_valid_from"
    assert url_indicator["x_droidtrace_timestamp_basis"] == (
        "snapshot_import_time_source_dates_not_retained"
    )
    assert url_indicator["created"] == url_indicator["modified"]
    assert url_indicator["created"] == (
        snapshot.imported_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
    )

    domain_indicator = indicators[f"[domain-name:value = '{DOMAIN}']"]
    assert "confidence" not in domain_indicator
    assert "labels" not in domain_indicator
    assert "valid_until" not in domain_indicator
    assert "external_references" not in domain_indicator
    assert domain_indicator["x_droidtrace_confidence_state"] == "not_available"
    assert domain_indicator["x_droidtrace_labels_state"] == "not_available"
    assert domain_indicator["x_droidtrace_valid_from_basis"] == "source_valid_from"

    hash_indicator = indicators[f"[file:hashes.'SHA-256' = '{FILE_SHA256}']"]
    assert hash_indicator["revoked"] is True

    with pytest.raises(OperationNotPermittedError):
        await intel_service.export_snapshot_stix(db, ANALYST, snapshot.snapshot_id)
    with pytest.raises(ResourceNotFoundError):
        await intel_service.export_snapshot_stix(db, ADMIN, "snap_missing")

    audits = list(
        (
            await db.execute(
                select(AuditEvent).where(
                    AuditEvent.action == AuditAction.INTEL_EXPORT,
                    AuditEvent.case_id.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audits) == 2
    assert all(audit.details["format"] == "stix" for audit in audits)
    assert all(audit.details["export_sha256"] == first.digest for audit in audits)
    assert URL not in json.dumps([audit.details for audit in audits])
    assert DOMAIN not in json.dumps([audit.details for audit in audits])


async def test_export_labels_replacement_and_validity_basis_instead_of_guessing(db) -> None:
    raw = json.dumps(
        {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000009",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--source-custom-id",
                    "pattern": f"[domain-name:value = '{DOMAIN}']",
                    "pattern_type": "stix",
                    "labels": [],
                }
            ],
        }
    ).encode()
    imported = await _import_snapshot(db, raw=raw)
    result = await intel_service.export_snapshot_stix(db, ADMIN, imported.snapshot.snapshot_id)
    _assert_schema(result.document)

    indicator = next(item for item in result.document["objects"] if item["type"] == "indicator")
    assert indicator["id"].startswith("indicator--")
    assert indicator["id"] != "indicator--source-custom-id"
    assert indicator["x_droidtrace_source_id"] == "indicator--source-custom-id"
    assert indicator["x_droidtrace_confidence_state"] == "not_available"
    assert indicator["x_droidtrace_labels_state"] == "not_available"
    assert "confidence" not in indicator
    assert "labels" not in indicator
    assert indicator["x_droidtrace_valid_from_basis"] == (
        "snapshot_import_time_source_valid_from_not_retained"
    )
    assert indicator["valid_from"] == indicator["created"]
    assert any("deterministic replacement id" in warning for warning in result.warnings)
    assert any("had no valid_from" in warning for warning in result.warnings)


async def test_snapshot_stix_api_is_admin_only_and_audited(client, db) -> None:
    imported = await _import_snapshot(db)
    snapshot_id = imported.snapshot.snapshot_id

    denied = await client.get(
        f"/api/v1/intel/snapshots/{snapshot_id}/export.stix",
        headers=ANALYST_HEADERS,
    )
    assert denied.status_code == 403

    unauthenticated = await client.get(f"/api/v1/intel/snapshots/{snapshot_id}/export.stix")
    assert unauthenticated.status_code == 403

    missing = await client.get(
        "/api/v1/intel/snapshots/snap_missing/export.stix",
        headers=ADMIN_HEADERS,
    )
    assert missing.status_code == 404

    response = await client.get(
        f"/api/v1/intel/snapshots/{snapshot_id}/export.stix",
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/stix+json")
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["cache-control"] == "no-store"
    digest = hashlib.sha256(response.content).hexdigest()
    assert response.headers["etag"] == f'"{digest}"'
    document = response.json()
    _assert_schema(document)
    assert document["objects"][0]["x_droidtrace_export_kind"] == "snapshot"

    audited = (
        (await db.execute(select(AuditEvent).where(AuditEvent.action == AuditAction.INTEL_EXPORT)))
        .scalars()
        .all()
    )
    assert len(audited) == 1
    assert audited[0].details["snapshot_id"] == snapshot_id
    assert audited[0].details["export_sha256"] == digest
    assert audited[0].details["indicator_count"] == 3


async def test_case_export_keeps_matches_and_yara_observations_advisory(db, case: Case) -> None:
    imported = await _import_snapshot(db, activate=True)
    fixtures = await _case_fixtures(db, case)

    first = await intel_service.export_case_stix(db, ADMIN, case.id)
    second = await intel_service.export_case_stix(db, ADMIN, case.id)
    assert first.content == second.content
    assert first.digest == second.digest

    document = json.loads(first.content)
    _assert_schema(document)
    objects = document["objects"]
    export_object = objects[0]
    assert export_object["x_droidtrace_export_kind"] == "case"
    assert export_object["x_droidtrace_case_id"] == str(case.id)
    assert export_object["x_droidtrace_snapshot"]["snapshot_id"] == (imported.snapshot.snapshot_id)
    assert export_object["x_droidtrace_indicator_count"] == 1
    assert export_object["x_droidtrace_match_count"] == 1
    assert export_object["x_droidtrace_yara_observation_count"] == 1
    assert any("malware" in warning for warning in export_object["x_droidtrace_warnings"])

    indicators = [item for item in objects if item["type"] == "indicator"]
    matches = [item for item in objects if item["type"] == "x-droidtrace-indicator-match"]
    yara = [item for item in objects if item["type"] == "x-droidtrace-yara-observation"]
    assert len(indicators) == 1
    assert len(matches) == 1
    assert len(yara) == 1

    indicator = indicators[0]
    match = matches[0]
    assert indicator["pattern"] == f"[url:value = '{URL}']"
    assert indicator["confidence"] == 77
    assert match["x_droidtrace_indicator_ref"] == indicator["id"]
    assert match["x_droidtrace_indicator_source_id"] == indicator["id"]
    assert match["x_droidtrace_indicator_value"] == URL
    assert match["x_droidtrace_observed_label"] == URL
    assert match["x_droidtrace_node_id"] == str(fixtures["node"].id)
    assert match["x_droidtrace_finding_id"] == "finding-url-1"
    assert match["x_droidtrace_match_status"] == "hit"
    assert match["x_droidtrace_confidence"] == 77
    assert match["x_droidtrace_confidence_is_source_indicator_confidence"] is True

    observation = yara[0]
    assert observation["x_droidtrace_finding_id"] == "finding-yara-1"
    assert observation["x_droidtrace_artifact_sha256"] == ARTIFACT_SHA256
    assert observation["x_droidtrace_rule_id"] == "Fixture_Rule"
    assert observation["x_droidtrace_rule_title"] == "Fixture rule title"
    assert observation["x_droidtrace_pack_id"] == "yara_phase17"
    assert observation["x_droidtrace_pack_name"] == "Phase 17 fixture pack"
    assert observation["x_droidtrace_pack_license"] == "test-only"
    assert observation["x_droidtrace_rules_sha256"] == RULES_SHA256
    assert observation["x_droidtrace_evidence_classification"] == "heuristic"
    assert observation["x_droidtrace_confidence"] == 0.9
    assert observation["x_droidtrace_observed_at"] == "2026-10-20T12:00:00Z"
    assert observation["x_droidtrace_not_an_indicator"] is True
    assert (
        observation["x_droidtrace_rule_match_semantics"]
        == "heuristic_rule_match_not_malware_verdict"
    )
    assert all(item["type"] != "indicator" for item in yara)
    assert all("x_droidtrace_rule_id" not in item for item in indicators)

    audits = (
        (
            await db.execute(
                select(AuditEvent).where(
                    AuditEvent.action == AuditAction.INTEL_EXPORT,
                    AuditEvent.case_id == case.id,
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audits) == 2
    details = audits[0].details
    assert details["format"] == "stix"
    assert details["export_kind"] == "case"
    assert details["yara_observation_count"] == 1
    assert URL not in json.dumps(details)
    assert "not-a-verdict" not in json.dumps(details)


async def test_case_export_without_an_active_snapshot_keeps_yara_heuristic(db, case: Case) -> None:
    await _case_fixtures(db, case)

    result = await intel_service.export_case_stix(db, ADMIN, case.id)
    _assert_schema(result.document)
    export_object = result.document["objects"][0]
    assert export_object["x_droidtrace_export_kind"] == "case"
    assert export_object["x_droidtrace_snapshot"]["snapshot_id"] is None
    assert export_object["x_droidtrace_indicator_count"] == 0
    assert export_object["x_droidtrace_match_count"] == 0
    assert export_object["x_droidtrace_yara_observation_count"] == 1
    assert result.indicator_count == 0
    assert result.match_count == 0
    assert result.yara_observation_count == 1
    assert [item["type"] for item in result.document["objects"]] == [
        "x-droidtrace-export",
        "x-droidtrace-yara-observation",
    ]


async def test_case_stix_api_exports_the_same_profile(client, db, case: Case) -> None:
    await _import_snapshot(db, activate=True)
    await _case_fixtures(db, case)

    denied = await client.get(
        f"/api/v1/cases/{case.id}/intel/export.stix",
        headers=ANALYST_HEADERS,
    )
    assert denied.status_code == 404

    response = await client.get(
        f"/api/v1/cases/{case.id}/intel/export.stix",
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/stix+json")
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["cache-control"] == "no-store"
    document = response.json()
    _assert_schema(document)
    assert document["objects"][0]["x_droidtrace_case_id"] == str(case.id)
    assert not any(
        item["type"] == "indicator" and item.get("x_droidtrace_rule_id")
        for item in document["objects"]
    )

    missing = await client.get(
        f"/api/v1/cases/{uuid.uuid4()}/intel/export.stix",
        headers=ADMIN_HEADERS,
    )
    assert missing.status_code == 404


async def test_export_refuses_rather_than_truncating_a_large_case(
    db, case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _case_fixtures(db, case)
    monkeypatch.setenv("INTEL_STIX_EXPORT_MAX_YARA_OBSERVATIONS", "0")
    with pytest.raises(ServiceError, match="refused rather than truncated"):
        await intel_service.export_case_stix(db, ADMIN, case.id)

    monkeypatch.setenv("INTEL_STIX_EXPORT_MAX_YARA_OBSERVATIONS", "5000")
    monkeypatch.setenv("INTEL_STIX_EXPORT_MAX_BYTES", "1")
    with pytest.raises(ServiceError, match="response size limit"):
        await intel_service.export_case_stix(db, ADMIN, case.id)
