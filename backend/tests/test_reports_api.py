"""API tests for reports, evidence packages and AI briefs (Phase 13).

These tests exercise the real routes against the real database and the
local artifact store. A generated report is read back, a PDF is opened, a
package is downloaded and verified, and a brief is generated with a fake
provider: the assertions are about what the API actually persisted, not
about a mock's return value.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime

import pytest
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id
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
)
from droidtrace.services.brief_service import AIProviderError, OllamaBriefProvider
from sqlalchemy import select

FINDING_ID = "1" * 64


def _store_bytes(data: bytes) -> tuple[str, str]:
    store = get_artifact_store()
    metadata = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        acquired_at=datetime.now(UTC),
        acquired_by="test",
        source="upload",
        parent_object_id=None,
        transform=None,
    )
    staged = store.stage(metadata)
    staged.stream.write(data)
    staged.stream.close()
    committed = store.commit(staged.staging_id, metadata.sha256)
    return committed.object_id, committed.sha256


async def _seed(db, *, case_id: uuid.UUID, with_bytes: bool = True):
    object_id = uuid.uuid4().hex
    sha256 = uuid.uuid4().hex * 2
    if with_bytes:
        object_id, sha256 = _store_bytes(b"PK\x03\x04 a synthetic apk " + uuid.uuid4().hex.encode())
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case_id,
        object_id=object_id,
        sha256=sha256,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    db.add(artifact)
    await db.flush()
    analysis = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions={"androguard": "3.3.5"},
        requested_by="local-user",
    )
    db.add(analysis)
    await db.flush()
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
        coverage={"dex_classes": 1.0},
        errors=[],
        skipped_reasons=[],
    )
    db.add(engine_run)
    await db.flush()
    db.add(
        Finding(
            id=uuid.uuid4(),
            analysis_run_id=analysis.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact.id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id=FINDING_ID,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            rule_id="androguard.rule.sms",
            title="SMS permission observed",
            description="The manifest requests the SMS permission.",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            confidence=0.8,
            source_artifact_sha256=artifact.sha256,
            evidence=[
                {
                    "type": "manifest",
                    "identifier": "manifest.xml",
                    "location": {
                        "type": "manifest_element",
                        "path": "AndroidManifest.xml",
                        "element": "uses-permission",
                        "attribute": "name",
                        "unavailable_reason": None,
                    },
                }
            ],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime.now(UTC),
            provenance={"engine": "androguard"},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
            raw_output_object_id="raw-object",
        )
    )
    await db.commit()
    return analysis.id


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="a report case", created_by="local-user")
    db.add(row)
    await db.commit()
    return row


def _brief_response() -> str:
    return json.dumps(
        {
            "sections": [
                {
                    "title": "Summary",
                    "content": f"The artifact requests SMS access [{FINDING_ID}].",
                    "evidence_refs": [FINDING_ID],
                }
            ],
            "claims": [
                {
                    "text": f"The artifact requests SMS access [{FINDING_ID}].",
                    "claim_type": "observed",
                    "evidence_refs": [FINDING_ID],
                    "confidence": 0.9,
                }
            ],
        }
    )


async def _generate_report(client, case_id, analysis_run_id):
    response = await client.post(
        f"/api/v1/reports/cases/{case_id}/generate",
        json={"analysis_run_id": str(analysis_run_id)},
    )
    assert response.status_code == 200, response.text
    return response.json()


# ── Report routes ─────────────────────────────────────────────────────


async def test_ai_is_reported_disabled_by_default(client):
    response = await client.get("/api/v1/reports/ai/status")
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is False
    assert body["reason"]


async def test_a_report_is_generated_read_and_listed(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    assert report["report_id"]
    assert len(report["digest"]) == 64
    assert report["findings"][0]["finding_id"] == FINDING_ID
    assert (
        report["findings"][0]["evidence"][0]["location"]
        == "manifest_element: AndroidManifest.xml <uses-permission> @name"
    )
    assert report["triage_score"] is None

    read = await client.get(f"/api/v1/reports/cases/{case.id}/{report['report_id']}")
    assert read.status_code == 200
    assert read.json()["digest"] == report["digest"]

    listing = await client.get(f"/api/v1/reports/cases/{case.id}")
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert body["items"][0]["report_id"] == report["report_id"]
    assert body["items"][0]["analysis_run_id"] == str(run_id)
    assert body["items"][0]["has_pdf"] is False


async def test_regenerating_an_unchanged_run_returns_the_same_report(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    first = await _generate_report(client, case.id, run_id)
    second = await _generate_report(client, case.id, run_id)
    assert first["report_id"] == second["report_id"]
    assert first["digest"] == second["digest"]
    listing = await client.get(f"/api/v1/reports/cases/{case.id}")
    assert listing.json()["total"] == 1


async def test_another_case_cannot_address_the_report(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    other = Case(id=uuid.uuid4(), name="another case", created_by="local-user")
    db.add(other)
    await db.commit()

    response = await client.get(f"/api/v1/reports/cases/{other.id}/{report['report_id']}")
    assert response.status_code == 404

    wrong_case = await client.post(
        f"/api/v1/reports/cases/{case.id}/generate",
        json={"analysis_run_id": str(uuid.uuid4())},
    )
    assert wrong_case.status_code == 404


# ── PDF and package routes ────────────────────────────────────────────


async def test_a_report_pdf_is_downloadable_and_audited(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)

    response = await client.get(f"/api/v1/reports/cases/{case.id}/{report['report_id']}/pdf")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert "attachment" in response.headers["content-disposition"]

    listing = await client.get(f"/api/v1/reports/cases/{case.id}")
    assert listing.json()["items"][0]["has_pdf"] is True

    # A cached PDF is still an export: asking for it again records a read.
    second = await client.get(f"/api/v1/reports/cases/{case.id}/{report['report_id']}/pdf")
    assert second.status_code == 200
    events = (
        (
            await db.execute(
                select(AuditEvent).where(
                    AuditEvent.case_id == case.id,
                    AuditEvent.action == AuditAction.REPORT_EXPORT,
                )
            )
        )
        .scalars()
        .all()
    )
    downloads = [event for event in events if event.details.get("format") == "pdf_download"]
    assert len(downloads) == 2
    assert all(event.details["digest"] for event in downloads)


async def test_a_package_is_built_downloaded_and_verified(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    base = f"/api/v1/reports/cases/{case.id}/{report['report_id']}"

    created = await client.post(f"{base}/package")
    assert created.status_code == 201, created.text
    package = created.json()
    assert len(package["package_digest"]) == 64
    assert len(package["manifest_digest"]) == 64
    assert package["artifact_count"] == 1
    assert package["file_count"] >= 4

    download = await client.get(package["download_url"])
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/zip"
    assert download.content[:2] == b"PK"

    verified = await client.post(f"{base}/package/verify")
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["verified"] is True
    assert body["signed"] is False
    assert body["signature_verified"] is False
    assert "SHA-256 content integrity only" in body["integrity_scope"]
    assert body["failures"] == []
    assert body["package_digest"] == package["package_digest"]
    assert body["report_digest"] == report["digest"]

    listing = await client.get(f"/api/v1/reports/cases/{case.id}")
    assert listing.json()["items"][0]["has_package"] is True


async def test_a_changed_recorded_package_digest_is_reported_as_a_failure(client, db, case):
    from droidtrace.db.models import ReportRecord

    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    base = f"/api/v1/reports/cases/{case.id}/{report['report_id']}"
    assert (await client.post(f"{base}/package")).status_code == 201

    row = (
        (
            await db.execute(
                select(ReportRecord).where(ReportRecord.report_id == report["report_id"])
            )
        )
        .scalars()
        .one()
    )
    row.package_digest = "0" * 64
    await db.commit()

    verified = await client.post(f"{base}/package/verify")
    assert verified.status_code == 200
    body = verified.json()
    assert body["verified"] is False
    assert any("recorded digest" in failure for failure in body["failures"])


async def test_a_package_cannot_be_downloaded_before_it_is_built(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    response = await client.get(
        f"/api/v1/reports/cases/{case.id}/{report['report_id']}/package/download"
    )
    assert response.status_code == 404


async def test_a_stored_package_whose_digest_changed_is_not_downloaded(client, db, case):
    from droidtrace.db.models import ReportRecord

    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    base = f"/api/v1/reports/cases/{case.id}/{report['report_id']}"
    assert (await client.post(f"{base}/package")).status_code == 201

    row = (
        (
            await db.execute(
                select(ReportRecord).where(ReportRecord.report_id == report["report_id"])
            )
        )
        .scalars()
        .one()
    )
    row.package_digest = "0" * 64
    await db.commit()

    response = await client.get(f"{base}/package/download")
    assert response.status_code == 422
    assert "recorded digest" in response.text
    assert response.content[:2] != b"PK"


# ── AI brief routes ───────────────────────────────────────────────────


async def test_a_brief_is_generated_with_verified_citations(client, db, case, monkeypatch):
    async def fake_generate(self, system_prompt, user_prompt, timeout):
        return _brief_response()

    monkeypatch.setenv("AI_BRIEF_ENABLED", "true")
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_PROVIDER_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(OllamaBriefProvider, "generate", fake_generate)

    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    base = f"/api/v1/reports/cases/{case.id}/{report['report_id']}"

    response = await client.post(f"{base}/briefs", json={"consent": False})
    assert response.status_code == 201, response.text
    brief = response.json()
    assert brief["status"] == "generated"
    assert brief["claims"][0]["evidence_refs"] == [FINDING_ID]
    assert brief["claims"][0]["support_state"] == "citation_resolved"
    assert brief["report_digest"] == report["digest"]
    assert brief["external_transfer"] is False

    listing = await client.get(f"{base}/briefs")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    read = await client.get(f"{base}/briefs/{brief['brief_id']}")
    assert read.status_code == 200
    assert read.json()["brief_id"] == brief["brief_id"]

    # A brief from another report cannot be read through this report's path.
    other = await _seed(db, case_id=case.id)
    other_report = await _generate_report(client, case.id, other)
    wrong = await client.get(
        f"/api/v1/reports/cases/{case.id}/{other_report['report_id']}/briefs/"
        f"{brief['brief_id']}"
    )
    assert wrong.status_code == 404


async def test_rejected_brief_text_is_withheld_until_explicitly_disclosed(
    client, db, case, monkeypatch
):
    sentinel = "Rejected model sentence that must not appear in a normal view."

    async def fake_generate(self, system_prompt, user_prompt, timeout):
        return json.dumps(
            {
                "sections": [],
                "claims": [
                    {
                        "text": sentinel,
                        "claim_type": "observed",
                        "evidence_refs": ["9" * 64],
                    }
                ],
            }
        )

    monkeypatch.setenv("AI_BRIEF_ENABLED", "true")
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_PROVIDER_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(OllamaBriefProvider, "generate", fake_generate)

    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    base = f"/api/v1/reports/cases/{case.id}/{report['report_id']}"

    created = await client.post(f"{base}/briefs", json={"consent": False})
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "insufficient_evidence"
    assert body["rejected_claims"][0]["text"] is None
    assert "does not resolve" in body["rejected_claims"][0]["reason"]

    listing = await client.get(f"{base}/briefs")
    assert listing.json()["items"][0]["rejected_claims"][0]["text"] is None

    read = await client.get(f"{base}/briefs/{body['brief_id']}")
    assert read.json()["rejected_claims"][0]["text"] is None

    disclosed = await client.get(
        f"{base}/briefs/{body['brief_id']}",
        params={"disclose_withheld": "true"},
    )
    assert disclosed.status_code == 200
    assert disclosed.json()["rejected_claims"][0]["text"] == sentinel


async def test_a_brief_is_refused_when_ai_is_disabled(client, db, case):
    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    response = await client.post(
        f"/api/v1/reports/cases/{case.id}/{report['report_id']}/briefs", json={}
    )
    assert response.status_code == 409
    assert "disabled" in response.json()["message"].lower()


async def test_a_provider_failure_is_reported_truthfully(client, db, case, monkeypatch):
    async def fail(self, system_prompt, user_prompt, timeout):
        raise AIProviderError("provider is unavailable")

    monkeypatch.setenv("AI_BRIEF_ENABLED", "true")
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_PROVIDER_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(OllamaBriefProvider, "generate", fail)

    run_id = await _seed(db, case_id=case.id)
    report = await _generate_report(client, case.id, run_id)
    response = await client.post(
        f"/api/v1/reports/cases/{case.id}/{report['report_id']}/briefs", json={}
    )
    assert response.status_code == 502
    body = response.json()
    assert body["code"] == "service_unavailable"
    assert body["retryable"] is True
