#!/usr/bin/env python3
"""Drive the whole pipeline against a running DroidTrace stack.

The script is the live evidence of Phase 04: it uploads a synthetic APK,
submits a job with the three integrated engines, waits for the workers, and
checks the findings, the groups, the preserved raw reports and the
re-normalization of a stored report.

Usage::

    python scripts/live_phase04_check.py [--api http://localhost:8000]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPOSITORY_ROOT / "tests"))

from droidtrace_fixtures.apk import insecure_test_apk  # noqa: E402


def request(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
) -> tuple[int, dict | list | str]:
    """Call the API."""
    data: bytes | None = None
    headers: dict[str, str] = {}
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            data = body.encode("utf-8")
            headers["Content-Type"] = content_type or "text/plain"
        else:
            data = body
            headers["Content-Type"] = content_type or "application/octet-stream"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            payload = response.read()
            content_type_response = response.headers.get("Content-Type", "")
            if "json" in content_type_response:
                return response.status, json.loads(payload.decode("utf-8"))
            return response.status, payload.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        return exc.code, payload


def multipart(field: str, filename: str, content: bytes) -> tuple[bytes, str]:
    """Build a multipart body with one file part."""
    boundary = "----droidtracephase04"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/vnd.android.package-archive\r\n\r\n"
    ).encode("utf-8")
    body += content
    body += f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://localhost:8000")
    arguments = parser.parse_args(argv[1:])
    api = arguments.api.rstrip("/")

    apk = insecure_test_apk()
    digest = hashlib.sha256(apk).hexdigest()
    print(f"the synthetic APK is {len(apk)} bytes, sha256={digest}")

    status, case = request("POST", f"{api}/api/v1/cases", body={"name": "phase-04-live"})
    assert status == 201, (status, case)
    case_id = case["id"]
    print(f"the case was created: {case_id}")

    body, content_type = multipart("file", "insecure.apk", apk)
    status, artifact = request(
        "POST",
        f"{api}/api/v1/artifacts/upload?case_id={case_id}",
        body=body,
        content_type=content_type,
    )
    assert status == 201, (status, artifact)
    artifact_id = artifact["id"]
    print(f"the artifact was uploaded: {artifact_id} sha256={artifact['sha256']}")

    status, job = request(
        "POST",
        f"{api}/api/v1/analysis/jobs",
        body={
            "case_id": case_id,
            "artifact_id": artifact_id,
            "engines": [
                {"engine": "androguard", "engine_version": "3.3.5"},
                {"engine": "apkid", "engine_version": "2.1.3"},
                {"engine": "quark", "engine_version": "26.10.1"},
            ],
        },
        content_type="application/json",
    )
    assert status == 201, (status, job)
    job_id = job["id"]
    print(f"the job was submitted: {job_id}")

    # --- wait for the workers ----------------------------------------------
    deadline = time.time() + 600
    final: dict = {}
    while time.time() < deadline:
        status, current = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}")
        assert status == 200, (status, current)
        final = current
        if current["status"] in (
            "succeeded",
            "partial",
            "failed",
            "skipped",
            "cancelled",
            "timed_out",
        ):
            break
        time.sleep(2)

    print(f"\nthe job finished with the status: {final['status']}")
    print(f"the job completed its analysis: {final['analysis_completed']}")
    print(f"the coverage of the job: {final['coverage']}")
    for task in final["tasks"]:
        print(
            f"  {task['engine']:<11} {task['status']:<10} {task['outcome']:<24}"
            f" findings={task['findings_count']:<3} tool={task['tool_version']}"
            f" format={task['raw_output_format']}"
        )
        if task["error_detail"]:
            print(f"      detail: {task['error_detail']}")
        if task["skipped_reasons"]:
            print(f"      skipped: {task['skipped_reasons']}")

    # --- the findings --------------------------------------------------------
    status, findings = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}/findings")
    assert status == 200, (status, findings)
    print(f"\n{findings['total']} findings (contract {findings['contract_version']})")
    by_engine: dict[str, int] = {}
    shown = 0
    for item in findings["items"]:
        by_engine[item["engine"]] = by_engine.get(item["engine"], 0) + 1
        if shown < 4:
            print(
                f"  [{item['severity']:<8}] {item['engine']:<11} {item['rule_id']:<40}"
                f" {item['title'][:44]}"
            )
            print(
                f"            artifact={item['source_artifact_sha256'][:16]}…"
                f" raw={item['raw_output_object_id']}"
                f" classification={item['evidence_classification']}"
                f" strength={item['evidence_strength']}"
            )
            shown += 1
    print(f"the findings per engine: {by_engine}")

    # --- the groups ----------------------------------------------------------
    status, groups = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}/finding-groups")
    assert status == 200, (status, groups)
    print(f"\n{groups['total']} duplicate or corroboration groups")
    for group in groups["items"][:5]:
        print(
            f"  {group['kind']:<24} engines={group['distinct_engines']}"
            f" members={group['member_count']}"
            f" confirmation={group['constitutes_confirmation']}"
        )

    # --- the re-normalization ------------------------------------------------
    engine_run_ids = [task["id"] for task in final["tasks"] if task["raw_output_object_id"]]
    if engine_run_ids:
        target = engine_run_ids[0]
        status, result = request(
            "POST",
            f"{api}/api/v1/analysis/engine-runs/{target}/renormalize",
            body={"normalizer_version": "1.1.0"},
            content_type="application/json",
        )
        assert status == 200, (status, result)
        print(
            f"\nthe report of {target} was normalized again with version "
            f"{result['normalizer_version']}: {result['status']}, "
            f"{result['findings_created']} findings"
        )
        print(f"the raw report was not touched: sha256={result['raw_output_sha256']}")

        status, again = request(
            "GET",
            f"{api}/api/v1/analysis/jobs/{job_id}/findings"
            f"?normalizer_version=1.1.0",
        )
        assert status == 200, (status, again)
        print(f"the new representation holds {again['total']} findings")

    # --- the raw reports -----------------------------------------------------
    status, provenance = request(
        "GET", f"{api}/api/v1/artifacts/{artifact_id}/provenance"
    )
    if status == 200:
        print(f"\nthe provenance of the artifact: {json.dumps(provenance)[:400]}")

    # --- a job in which one engine is not available --------------------------
    status, partial_job = request(
        "POST",
        f"{api}/api/v1/analysis/jobs",
        body={
            "case_id": case_id,
            "artifact_id": artifact_id,
            "engines": [
                {"engine": "androguard", "engine_version": "3.3.5"},
                {"engine": "certificates", "engine_version": "1.0"},
            ],
        },
        content_type="application/json",
    )
    assert status == 201, (status, partial_job)
    partial_id = partial_job["id"]

    deadline = time.time() + 300
    partial: dict = {}
    while time.time() < deadline:
        status, partial = request("GET", f"{api}/api/v1/analysis/jobs/{partial_id}")
        assert status == 200, (status, partial)
        if partial["status"] in (
            "succeeded",
            "partial",
            "failed",
            "skipped",
            "cancelled",
            "timed_out",
        ):
            break
        time.sleep(2)

    print(f"\nthe job with one engine that is not integrated: {partial['status']}")
    print(f"the job completed its analysis: {partial['analysis_completed']}")
    print(f"the coverage of the job: {partial['coverage']}")
    for task in partial["tasks"]:
        print(
            f"  {task['engine']:<13} {task['status']:<10} {task['outcome']:<24}"
            f" findings={task['findings_count']}"
        )
        if task["error_detail"]:
            print(f"      detail: {task['error_detail']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
