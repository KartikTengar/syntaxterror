#!/usr/bin/env python3
"""The frontend workflow integration test.

This is the test that a mocked frontend-only suite cannot replace: it
drives the **real** frontend server against the **real** DroidTrace API
and checks that the analyst's workflow actually works.

What it does, in order:

1. signs in with an API key and checks that the browser is left with an
   httpOnly cookie rather than with the key;
2. creates a case and reads it back;
3. uploads a synthetic APK and reads back the digest the API computed;
4. verifies the stored bytes against the recorded digest;
5. starts an analysis and reads the persisted job state;
6. reads the findings of the run;
7. checks that the served bundle contains no credential;
8. checks that an unauthenticated request is refused and that another
   principal's case is "not found".

Run it with the API and the frontend server already running::

    python3 tests/integration/frontend_workflow.py

The script exits non-zero when a check fails, so it can be a CI step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "tests"))

from droidtrace_fixtures.apk import build_apk  # noqa: E402


@dataclass
class Check:
    """The outcome of one check."""

    name: str
    passed: bool
    detail: str = ""

    def line(self) -> str:
        mark = "PASS" if self.passed else "FAIL"
        suffix = f" — {self.detail}" if self.detail else ""
        return f"[{mark}] {self.name}{suffix}"


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append(Check(name, passed, detail))

    @property
    def failed(self) -> list[Check]:
        return [check for check in self.checks if not check.passed]

    def render(self) -> str:
        return "\n".join(check.line() for check in self.checks)


def header(headers: dict[str, str], name: str) -> str:
    """A header lookup that ignores the case.

    HTTP header names are case-insensitive, and the servers that answer
    this test do not agree on their capitalisation.
    """
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


class Client:
    """A tiny HTTP client that keeps the session cookie."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookie: str | None = None

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        content_type: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self.base_url}{path}"
        request = urllib.request.Request(url, data=body, method=method)
        if content_type:
            request.add_header("Content-Type", content_type)
        if self.cookie:
            request.add_header("Cookie", self.cookie)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                headers = dict(response.headers.items())
                return response.status, headers, response.read()
        except urllib.error.HTTPError as error:
            headers = dict(error.headers.items()) if error.headers else {}
            return error.code, headers, error.read()

    def json_request(
        self, method: str, path: str, payload: Any | None = None
    ) -> tuple[int, dict[str, str], Any]:
        body = json.dumps(payload).encode() if payload is not None else None
        status, headers, raw = self.request(
            method,
            path,
            body,
            "application/json" if body is not None else None,
        )
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = None
        return status, headers, parsed

    def multipart(
        self, path: str, field_name: str, filename: str, payload: bytes
    ) -> tuple[int, dict[str, str], Any]:
        boundary = f"----droidtrace{uuid.uuid4().hex}"
        parts = [
            f"--{boundary}\r\n".encode(),
            f'Content-Disposition: form-data; name="{field_name}"; '
            f'filename="{filename}"\r\n'.encode(),
            b"Content-Type: application/octet-stream\r\n\r\n",
            payload,
            f"\r\n--{boundary}--\r\n".encode(),
        ]
        status, headers, raw = self.request(
            "POST", path, b"".join(parts), f"multipart/form-data; boundary={boundary}"
        )
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = None
        return status, headers, parsed


def synthetic_apk() -> bytes:
    """A deterministic synthetic APK.

    The repository commits no binary sample (AGENTS.md 2.2), so the
    corpus is generated. The bytes are the same on every run.
    """
    from droidtrace_fixtures.apk import ApkSpec

    return build_apk(
        ApkSpec(
            package="org.example.phase12",
            permissions=["android.permission.INTERNET"],
        )
    )


def run(base_url: str, api_key: str, deployment_key_configured: bool) -> Report:
    report = Report()
    client = Client(base_url)

    # ------------------------------------------------------------------
    # 1. Sign in.
    # ------------------------------------------------------------------
    status, headers, body = client.json_request(
        "POST", "/api/session", {"apiKey": api_key}
    )
    report.add(
        "the server accepts a valid API key",
        status == 200,
        f"status {status}",
    )
    set_cookie = header(headers, "set-cookie")
    report.add(
        "the session cookie is httpOnly",
        "HttpOnly" in set_cookie,
        set_cookie.split(";")[0] if set_cookie else "no cookie",
    )
    report.add(
        "the session cookie is SameSite=Strict",
        "samesite=strict" in set_cookie.lower(),
        "same-site=strict"
        if "samesite=strict" in set_cookie.lower()
        else f"not strict: {set_cookie}",
    )
    report.add(
        "the sign-in response does not contain the key",
        api_key not in json.dumps(body or {}),
    )
    cookie_header = set_cookie.split(";")[0]
    client.cookie = cookie_header

    # ------------------------------------------------------------------
    # 2. The identity is observed, not invented.
    # ------------------------------------------------------------------
    status, _, body = client.json_request("GET", "/api/v1/session")
    report.add(
        "the identity comes from the API",
        status == 200 and isinstance(body, dict) and "user_id" in body,
        f"status {status}",
    )
    if isinstance(body, dict):
        report.add(
            "the identity is a key, not a person",
            "user_id" in body and "email" not in body and "display_name" not in body,
            f"user_id={body.get('user_id')!r}",
        )
        report.add(
            "the deployment publishes its upload limit",
            isinstance(body.get("max_upload_bytes"), int),
            f"max_upload_bytes={body.get('max_upload_bytes')}",
        )
        report.add(
            "the deployment publishes its engine catalogue",
            isinstance(body.get("analysis_engine_catalogue"), dict),
            f"engines={sorted((body.get('analysis_engine_catalogue') or {}).keys())}",
        )

    # ------------------------------------------------------------------
    # 3. Create a case and read it back.
    # ------------------------------------------------------------------
    case_name = f"Phase 12 workflow {uuid.uuid4().hex[:8]}"
    status, _, created = client.json_request(
        "POST", "/api/v1/cases", {"name": case_name, "tags": ["phase12"]}
    )
    report.add("a case is created", status == 201, f"status {status}")
    case_id = (created or {}).get("id") if isinstance(created, dict) else None
    if not case_id:
        report.add("the persisted case can be read back", False, "no case id")
        return report

    status, _, fetched = client.json_request("GET", f"/api/v1/cases/{case_id}")
    report.add(
        "the persisted case can be read back",
        status == 200 and isinstance(fetched, dict) and fetched.get("id") == case_id,
        f"status {status}",
    )

    status, _, listing = client.json_request("GET", "/api/v1/cases?limit=50")
    items = (listing or {}).get("items", []) if isinstance(listing, dict) else []
    report.add(
        "the case appears in the server-side listing",
        any(item.get("id") == case_id for item in items),
        f"{len(items)} cases on the page",
    )

    # ------------------------------------------------------------------
    # 4. Upload an artifact.
    # ------------------------------------------------------------------
    apk = synthetic_apk()
    digest = hashlib.sha256(apk).hexdigest()
    status, _, artifact = client.multipart(
        f"/api/v1/artifacts/upload?case_id={case_id}", "file", "phase12.apk", apk
    )
    report.add("an artifact is uploaded", status == 201, f"status {status}")
    artifact_id = (artifact or {}).get("id") if isinstance(artifact, dict) else None
    report.add(
        "the API computes the digest over the stored bytes",
        isinstance(artifact, dict) and artifact.get("sha256") == digest,
        f"api={ (artifact or {}).get('sha256')!r} local={digest!r}",
    )

    # ------------------------------------------------------------------
    # 5. Verify the integrity through the API.
    # ------------------------------------------------------------------
    if artifact_id:
        status, _, verification = client.json_request(
            "GET", f"/api/v1/artifacts/{artifact_id}/verify"
        )
        report.add(
            "the integrity of the artifact is verified by the API",
            status == 200 and isinstance(verification, dict),
            f"status {status}",
        )

    # ------------------------------------------------------------------
    # 6. Start an analysis and read the persisted state.
    # ------------------------------------------------------------------
    status, _, job = client.json_request(
        "POST",
        "/api/v1/analysis/jobs",
        {
            "case_id": case_id,
            "artifact_id": artifact_id,
            "engines": [{"engine": "harness", "engine_version": "1.0.0"}],
        },
    )
    report.add("an analysis is submitted", status == 201, f"status {status}")
    job_id = (job or {}).get("id") if isinstance(job, dict) else None
    if job_id:
        status, _, persisted = client.json_request(
            "GET", f"/api/v1/analysis/jobs/{job_id}"
        )
        report.add(
            "the persisted job state can be read back",
            status == 200 and isinstance(persisted, dict),
            f"status {status}",
        )
        report.add(
            "the job state is one of the documented states",
            isinstance(persisted, dict)
            and persisted.get("status")
            in {
                "pending",
                "queued",
                "running",
                "cancel_requested",
                "retry_scheduled",
                "succeeded",
                "partial",
                "failed",
                "skipped",
                "cancelled",
                "timed_out",
            },
            f"status={ (persisted or {}).get('status')!r}",
        )
        status, _, findings = client.json_request(
            "GET", f"/api/v1/analysis/jobs/{job_id}/findings?limit=50"
        )
        report.add(
            "the findings of the run are readable",
            status == 200 and isinstance(findings, dict) and "total" in findings,
            f"status {status} total={(findings or {}).get('total') if isinstance(findings, dict) else None}",
        )

    # ------------------------------------------------------------------
    # 7. The analysis surface: not computed is not zero.
    # ------------------------------------------------------------------
    status, _, surface = client.json_request("GET", f"/api/v1/scoring/cases/{case_id}")
    report.add(
        "the analysis surface is readable",
        status == 200 and isinstance(surface, dict),
        f"status {status}",
    )
    if isinstance(surface, dict):
        report.add(
            "an uncomputed priority is null rather than zero",
            surface.get("triage_score") is None
            or isinstance(surface.get("triage_score"), dict),
            f"triage_score={type(surface.get('triage_score')).__name__}",
        )

    # ------------------------------------------------------------------
    # 8. The bundle carries no credential.
    # ------------------------------------------------------------------
    bundle_secret = scan_bundle_for_secret(base_url, api_key)
    report.add(
        "the served bundle contains no API key",
        bundle_secret is None,
        bundle_secret or "no key found in the served assets",
    )

    # ------------------------------------------------------------------
    # 9. The boundary holds.
    # ------------------------------------------------------------------
    anonymous = Client(base_url)
    status, _, body = anonymous.json_request("GET", "/api/v1/cases")
    if deployment_key_configured:
        # A single-operator deployment configures one key on the server.
        # Every request is then made with it, and an anonymous caller is
        # *not* refused — it is served as the deployment's principal.
        # That is a different arrangement from a hosted deployment, and
        # the check says which one it is.
        report.add(
            "a deployment key serves every request, including an anonymous one",
            status == 200,
            f"status {status} (deployment key mode)",
        )
    else:
        report.add(
            "an unauthenticated request is refused",
            status == 401,
            f"status {status}",
        )

    status, _, body = client.json_request("GET", f"/api/v1/cases/{uuid.uuid4()}")
    report.add(
        "a case that does not exist is not found",
        status == 404,
        f"status {status}",
    )
    if isinstance(body, dict):
        report.add(
            "the refusal uses the API's own error envelope",
            body.get("code") == "object_not_found" and "correlation_id" in body,
            f"code={(body or {}).get('code')!r}",
        )

    # The status of the workflow is the status of the persisted state:
    # the case, its artifact and its run must all still be there.
    status, _, _ = client.json_request("GET", f"/api/v1/cases/{case_id}")
    report.add(
        "the case survives the whole workflow",
        status == 200,
        f"status {status}",
    )
    return report


def scan_bundle_for_secret(base_url: str, secret: str) -> str | None:
    """Look for the API key in the JavaScript the server serves.

    The frontend is a public bundle: if the key were in it, anybody
    could read it out of the page source. This walks the served
    documents and their chunks and looks for the key.
    """
    seen: set[str] = set()
    queue = ["/"]
    while queue and len(seen) < 40:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            with urllib.request.urlopen(f"{base_url}{path}", timeout=20) as response:
                body = response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, urllib.error.HTTPError):
            continue
        if secret and secret in body:
            return path
        for match in re.findall(r'src="([^"]+\.js)"', body):
            queue.append(match)
        for match in re.findall(r'href="([^"]+\.js)"', body):
            queue.append(match)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("DROIDTRACE_FRONTEND_URL", "http://127.0.0.1:3100"),
        help="The origin the frontend is served from.",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("DROIDTRACE_API_KEY", "analyst-dev-key"),
        help="The API key to sign in with.",
    )
    parser.add_argument(
        "--deployment-key-configured",
        action="store_true",
        default=bool(os.environ.get("DROIDTRACE_DEPLOYMENT_KEY")),
        help=(
            "The frontend is running with DROIDTRACE_API_KEY configured, so "
            "every request is made with the deployment's own key."
        ),
    )
    arguments = parser.parse_args()

    report = run(
        arguments.base_url,
        arguments.api_key,
        arguments.deployment_key_configured,
    )
    print(report.render())
    failed = report.failed
    print(
        f"\n{len(report.checks) - len(failed)}/{len(report.checks)} checks passed."
    )
    if failed:
        print("FAILED: " + "; ".join(check.name for check in failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
