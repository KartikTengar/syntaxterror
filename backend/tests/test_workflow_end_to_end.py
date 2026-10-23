"""The end-to-end workflow, against persisted data (Phase 11, Slice I).

This is the test the phase's acceptance gate asks for: a real workflow,
through the real API, over real rows — not mocked responses and not
isolated service calls.

The workflow:

1. authenticate,
2. create a case and read it back,
3. upload an artifact and verify its digest,
4. start an analysis through the ordinary job machinery,
5. read the status and the per-engine outcome,
6. read the findings and their evidence,
7. compute and read the analysis surface (score, opacity, coverage),
8. read the case's audit history,
9. read the manifest of the case,
10. confirm that another principal cannot reach the case or its export.

Every step asserts on what came back, and the last step asserts on what
another principal *cannot* have.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import AsyncIterator

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.session import close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient

OWNER_KEY = "owner-test-key"
OTHER_KEY = "other-test-key"
OWNER = {"X-API-Key": OWNER_KEY}
OTHER = {"X-API-Key": OTHER_KEY}


@pytest.fixture(autouse=True)
def configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY},other:{OTHER_KEY}")
    monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,other=analyst")


@pytest.fixture(autouse=True)
async def cleanup() -> AsyncIterator[None]:
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _apk() -> bytes:
    """A minimal archive that passes the upload validation."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(
            manifest,
            "<?xml version='1.0' encoding='utf-8'?>"
            "<manifest package='com.example.app'>"
            "<uses-permission android:name='android.permission.READ_SMS'/>"
            "</manifest>",
        )
        classes = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(classes, b"dex\n035\x00")
    return buffer.getvalue()


async def test_the_workflow_against_persisted_data(client: AsyncClient) -> None:
    # 1. The credential is accepted.
    me = await client.get("/api/v1/cases", headers=OWNER)
    assert me.status_code == 200
    assert me.json()["total"] == 0

    # 2. The case is created and read back.
    created = await client.post("/api/v1/cases", json={"name": "an investigation"}, headers=OWNER)
    assert created.status_code == 201
    case = created.json()
    case_id = case["id"]
    assert case["created_by"] == "owner"

    read_back = await client.get(f"/api/v1/cases/{case_id}", headers=OWNER)
    assert read_back.status_code == 200
    assert read_back.json()["name"] == "an investigation"

    # 3. The artifact is uploaded and its digest verified.
    uploaded = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": ("app.apk", io.BytesIO(_apk()), "application/zip")},
        headers=OWNER,
    )
    assert uploaded.status_code == 201, uploaded.text
    artifact = uploaded.json()
    assert len(artifact["sha256"]) == 64

    verified = await client.get(f"/api/v1/artifacts/{artifact['id']}/verify", headers=OWNER)
    assert verified.status_code == 200
    assert verified.json()["integrity_verified"] is True

    downloaded = await client.get(f"/api/v1/artifacts/{artifact['id']}/download", headers=OWNER)
    assert downloaded.status_code == 200
    assert len(downloaded.content) == len(_apk())

    # 4. The analysis is started through the ordinary job machinery.
    job = await client.post(
        "/api/v1/analysis/jobs",
        json={
            "case_id": case_id,
            "artifact_id": artifact["id"],
            "engines": [{"engine": "androguard", "engine_version": "3.3.5"}],
        },
        headers=OWNER,
    )
    assert job.status_code == 201, job.text
    job_id = job.json()["id"]
    assert job.json()["status"] in ("pending", "queued", "running", "succeeded")

    # 5. The status and the per-engine outcome are read back.
    status = await client.get(f"/api/v1/analysis/jobs/{job_id}", headers=OWNER)
    assert status.status_code == 200
    body = status.json()
    assert body["id"] == job_id
    assert body["tasks"]
    engine_run = body["tasks"][0]
    assert engine_run["engine"] == "androguard"
    assert engine_run["outcome"] in (
        "not_started",
        "succeeded_with_findings",
        "succeeded_no_findings",
        "partial",
        "tool_unavailable",
        "unsupported_capability",
    )

    # 6. The findings and their evidence are read back.
    findings = await client.get(f"/api/v1/analysis/jobs/{job_id}/findings", headers=OWNER)
    assert findings.status_code == 200
    assert "items" in findings.json()

    # 7. The analysis surface is computed and read back.
    surface = await client.post(
        f"/api/v1/scoring/cases/{case_id}/compute",
        json={"analysis_run_id": job_id},
        headers=OWNER,
    )
    assert surface.status_code == 200, surface.text
    computed = surface.json()
    assert computed["triage_score"] is not None
    assert computed["opacity"] is not None
    assert computed["coverage"] is not None
    assert computed["triage_score"]["policy_name"]
    assert computed["coverage"]["modules"]

    # 8. The case's audit history is read back.
    activity = await client.get(f"/api/v1/cases/{case_id}/activity", headers=OWNER)
    assert activity.status_code == 200
    actions = {event["action"] for event in activity.json()}
    assert "case_create" in actions
    assert "artifact_download" in actions

    # 9. The manifest of the case is read back.
    manifest = await client.get(f"/api/v1/artifacts/case/{case_id}/manifest", headers=OWNER)
    assert manifest.status_code == 200
    assert manifest.json()["total"] == 1

    # 10. Another principal cannot reach the case or its export.
    assert (await client.get(f"/api/v1/cases/{case_id}", headers=OTHER)).status_code == 404
    assert (
        await client.get(f"/api/v1/artifacts/{artifact['id']}/download", headers=OTHER)
    ).status_code == 404
    assert (await client.get(f"/api/v1/analysis/jobs/{job_id}", headers=OTHER)).status_code == 404
    assert (await client.get(f"/api/v1/scoring/cases/{case_id}", headers=OTHER)).status_code == 404
    assert (
        await client.get(f"/api/v1/artifacts/case/{case_id}/manifest", headers=OTHER)
    ).status_code == 404
    assert (await client.get(f"/api/v1/cases/{case_id}/activity", headers=OTHER)).status_code == 404

    # The evidence is still there for its owner.
    assert (
        await client.get(f"/api/v1/artifacts/{artifact['id']}/verify", headers=OWNER)
    ).status_code == 200


async def test_a_repeated_submission_does_not_create_a_second_job(
    client: AsyncClient,
) -> None:
    """The idempotency of the analysis submission, end to end."""
    created = await client.post("/api/v1/cases", json={"name": "an investigation"}, headers=OWNER)
    case_id = created.json()["id"]
    uploaded = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": ("app.apk", io.BytesIO(_apk()), "application/zip")},
        headers=OWNER,
    )
    artifact_id = uploaded.json()["id"]

    payload = {
        "case_id": case_id,
        "artifact_id": artifact_id,
        "engines": [{"engine": "androguard", "engine_version": "3.3.5"}],
    }
    first = await client.post("/api/v1/analysis/jobs", json=payload, headers=OWNER)
    second = await client.post("/api/v1/analysis/jobs", json=payload, headers=OWNER)
    assert first.status_code == 201
    assert second.status_code in (200, 201)
    assert first.json()["id"] == second.json()["id"]

    listed = await client.get("/api/v1/analysis/jobs", params={"case_id": case_id}, headers=OWNER)
    assert listed.json()["total"] == 1
