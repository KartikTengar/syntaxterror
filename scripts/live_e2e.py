#!/usr/bin/env python3
"""Live end-to-end exercise of a deployed DroidTrace stack.

Exercises the analyst path through the frontend proxy: API-key sign-in, case
creation, artifact upload with digest verification, analysis dispatch, worker
execution, findings, graph, report, evidence package and package verification.

Usage:
    python scripts/live_e2e.py --base-url https://... --api-key dt-...
"""

# ruff: noqa: T201 - this is a command-line harness; printing is its output.
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import httpx

ENGINE = "droidtrace-static"
ENGINE_VERSION = "1.0.0"
TERMINAL = {"completed", "partial", "failed", "cancelled"}


def show(label: str, response: httpx.Response, limit: int = 300) -> dict:
    print(f"{label}: HTTP {response.status_code} {response.text[:limit]}")
    response.raise_for_status()
    return response.json() if response.text else {}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="https://droidtrace.vercel.app")
    parser.add_argument("--api-key", required=True)
    parser.add_argument(
        "--apk",
        default="tests/fixtures/phase15/minimal-benign.apk",
    )
    parser.add_argument("--timeout", type=int, default=420)
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    apk = Path(args.apk)
    client = httpx.Client(timeout=120.0, follow_redirects=True)

    login = show("sign-in", client.post(f"{base}/api/session", json={"apiKey": args.api_key}))
    print("  identity:", login.get("user_id"), login.get("roles"))

    unauthenticated = httpx.get(f"{base}/api/v1/cases", timeout=60.0)
    print(f"unauthenticated cases: HTTP {unauthenticated.status_code}")
    if unauthenticated.status_code != 401:
        print("ERROR: the API served an unauthenticated request")
        return 1

    name = f"Live E2E {time.strftime('%Y-%m-%d %H:%M:%S')}"
    case = show(
        "create-case",
        client.post(
            f"{base}/api/v1/cases",
            json={
                "name": name,
                "description": "Deployed-stack end-to-end verification",
                "tags": ["e2e", "deployment"],
            },
        ),
    )
    case_id = case["id"]
    print("  case_id:", case_id)

    payload = apk.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    uploaded = show(
        "upload-artifact",
        client.post(
            f"{base}/api/v1/artifacts/upload",
            params={"case_id": case_id},
            files={"file": (apk.name, payload, "application/vnd.android.package-archive")},
        ),
    )
    artifact_id = uploaded["id"]
    print("  artifact_id:", artifact_id, "sha256:", uploaded.get("sha256"))

    verified = show("verify-artifact", client.get(f"{base}/api/v1/artifacts/{artifact_id}/verify"))
    artifact_ok = verified.get("sha256") == digest and verified.get("integrity_verified") is True
    print("  artifact digest matches:", artifact_ok)

    job = show(
        "submit-analysis",
        client.post(
            f"{base}/api/v1/analysis/jobs",
            json={
                "case_id": case_id,
                "artifact_id": artifact_id,
                "engines": [{"engine": ENGINE, "engine_version": ENGINE_VERSION}],
            },
        ),
    )
    job_id = job["id"]
    print("  job_id:", job_id, "status:", job.get("status"))

    deadline = time.time() + args.timeout
    last = None
    final: dict = {}
    while time.time() < deadline:
        final = client.get(f"{base}/api/v1/analysis/jobs/{job_id}").json()
        status = final.get("status")
        if status != last:
            print(
                "  status:",
                status,
                "tasks:",
                [
                    (t["engine"], t["status"], t["outcome"], t["findings_count"])
                    for t in final.get("tasks", [])
                ],
            )
            last = status
        if status in TERMINAL:
            break
        time.sleep(10)
    else:
        print("ERROR: analysis did not reach a terminal state")
        return 1

    if final.get("status") not in {"completed", "partial"}:
        print("ERROR: analysis finished as", final.get("status"))
        print(json.dumps(final, indent=2)[:3000])
        return 1

    findings = show(
        "findings", client.get(f"{base}/api/v1/analysis/jobs/{job_id}/findings"), limit=200
    )
    print("  findings total:", findings.get("total"))

    graph = show("graph", client.get(f"{base}/api/v1/graph/cases/{case_id}"), limit=200)
    print("  graph nodes:", len(graph.get("nodes", [])), "edges:", len(graph.get("edges", [])))

    report = show(
        "generate-report",
        client.post(
            f"{base}/api/v1/reports/cases/{case_id}/generate",
            json={"analysis_run_id": job_id},
        ),
    )
    report_id = report["report_id"]
    print("  report_id:", report_id, "digest:", report.get("digest"))

    package = show(
        "build-package", client.post(f"{base}/api/v1/reports/cases/{case_id}/{report_id}/package")
    )
    print("  package:", package.get("package_id"), "digest:", package.get("package_digest"))

    verification = show(
        "verify-package",
        client.post(f"{base}/api/v1/reports/cases/{case_id}/{report_id}/package/verify"),
    )
    print("  verified:", verification.get("verified"), "failures:", verification.get("failures"))

    download = client.get(f"{base}/api/v1/reports/cases/{case_id}/{report_id}/package/download")
    download.raise_for_status()
    downloaded_digest = hashlib.sha256(download.content).hexdigest()
    download_ok = downloaded_digest == package.get("package_digest")
    print("  downloaded bytes:", len(download.content), "digest matches:", download_ok)

    reloaded = show("reload-case", client.get(f"{base}/api/v1/cases/{case_id}"), limit=200)
    persisted = reloaded.get("name") == name
    print("  case name after reload:", persisted)

    summary = {
        "case_id": case_id,
        "artifact_id": artifact_id,
        "job_id": job_id,
        "job_status": final.get("status"),
        "task_outcomes": [(t["engine"], t["outcome"]) for t in final.get("tasks", [])],
        "report_id": report_id,
        "findings": findings.get("total"),
        "graph_nodes": len(graph.get("nodes", [])),
        "graph_edges": len(graph.get("edges", [])),
        "package_verified": verification.get("verified"),
        "package_digest": package.get("package_digest"),
        "download_digest_matches": download_ok,
        "artifact_digest_matches": artifact_ok,
        "case_persisted": persisted,
    }
    print(json.dumps(summary, indent=2))
    ok = all(
        [
            artifact_ok,
            verification.get("verified") is True,
            download_ok,
            persisted,
            (findings.get("total") or 0) > 0,
        ]
    )
    print("E2E RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
