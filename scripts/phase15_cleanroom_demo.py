#!/usr/bin/env python3
"""Rehearse the analyst workflow from a clean-room starting point.

The script starts from the versioned corpus manifest, regenerates the
synthetic fixtures when asked, and drives the running API and worker through
the user-visible workflow: create a case, upload a benign control, an
intentionally suspicious fixture and a malformed fixture, verify each
artifact digest, run real engines, read findings, save reports, render PDFs,
build an evidence package, download it and verify the package locally.

The malformed fixture must finish partial rather than clean: its DEX coverage
is a gap, not a negative result. The package check recomputes every digest in
the detached manifest, including the report digest and the package digest.

Usage::

    worker/.venv/bin/python scripts/phase15_cleanroom_demo.py \
        --api http://127.0.0.1:8015 \
        --require-fresh \
        --generate-corpus \
        --output artifacts/phase15/cleanroom-demo
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "tests"))
sys.path.insert(0, str(REPOSITORY_ROOT))

from tests.quality.corpus import (  # noqa: E402
    GENERATED_ROOT,
    load_manifest,
    materialize_corpus,
    validate_manifest,
    write_manifest,
)

DEFAULT_OUTPUT = REPOSITORY_ROOT / "artifacts" / "phase15" / "cleanroom-demo"
FINAL_STATES = {
    "succeeded",
    "partial",
    "failed",
    "skipped",
    "cancelled",
    "timed_out",
}
SAMPLES = (
    ("F-001", "succeeded", True, "benign control"),
    ("F-003", "succeeded", True, "intentionally suspicious control"),
    ("F-005", "partial", False, "malformed DEX; the gap must remain visible"),
)


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass
class Demo:
    api: str
    checks: list[Check] = field(default_factory=list)
    samples: list[dict[str, Any]] = field(default_factory=list)

    def check(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append(Check(name, passed, detail))

    @property
    def failed(self) -> list[Check]:
        return [check for check in self.checks if not check.passed]


class Client:
    def __init__(self, api: str) -> None:
        self.api = api.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: Any | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        data = body
        headers: dict[str, str] = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif content_type:
            headers["Content-Type"] = content_type
        request = urllib.request.Request(
            f"{self.api}{path}", data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                return response.status, dict(response.headers.items()), response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read()

    def json_request(
        self,
        method: str,
        path: str,
        payload: Any | None = None,
    ) -> tuple[int, Any]:
        status, _, raw = self.request(method, path, payload=payload)
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return status, raw.decode("utf-8", errors="replace")

    def upload(self, case_id: str, filename: str, data: bytes) -> tuple[int, Any]:
        boundary = f"----droidtracephase15{int(time.time() * 1000)}"
        prefix = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            "Content-Type: application/vnd.android.package-archive\r\n\r\n"
        ).encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()
        status, _, raw = self.request(
            "POST",
            f"/api/v1/artifacts/upload?case_id={case_id}",
            body=prefix + data + suffix,
            content_type=f"multipart/form-data; boundary={boundary}",
        )
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return status, raw.decode("utf-8", errors="replace")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")


def fixture(manifest: dict[str, Any], fixture_id: str) -> dict[str, Any]:
    for entry in manifest["fixtures"]:
        if entry.get("fixture_id") == fixture_id:
            return entry
    raise KeyError(fixture_id)


def poll_job(client: Client, job_id: str, timeout_seconds: int = 300) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        status, current = client.json_request("GET", f"/api/v1/analysis/jobs/{job_id}")
        if status != 200 or not isinstance(current, dict):
            raise RuntimeError(f"the job could not be read: {status} {current}")
        last = current
        if current.get("status") in FINAL_STATES:
            return current
        time.sleep(0.5)
    raise RuntimeError(f"the job did not finish in {timeout_seconds}s: {last.get('status')}")


def verify_package(data: bytes, expected: dict[str, Any]) -> tuple[bool, list[str], dict[str, Any]]:
    failures: list[str] = []
    if sha256(data) != expected.get("package_digest"):
        failures.append("the downloaded bytes do not match the recorded package digest")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return False, ["the downloaded package is not a ZIP archive"], {}
    names = archive.namelist()
    if len(set(names)) != len(names):
        failures.append("the package has duplicate entries")
    for name in names:
        if (
            not name
            or name.startswith("/")
            or "\\" in name
            or any(part in ("", ".", "..") for part in name.split("/"))
        ):
            failures.append(f"the package has an unsafe entry: {name!r}")
    if "manifest.json" not in names:
        return False, [*failures, "the package has no manifest.json"], {}
    manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
    content = {key: value for key, value in manifest.items() if key != "manifest_digest"}
    if sha256(canonical_json(content)) != manifest.get("manifest_digest"):
        failures.append("the manifest digest does not match the manifest content")
    if manifest.get("manifest_digest") != expected.get("manifest_digest"):
        failures.append("the manifest digest does not match the created package")
    inventory = manifest.get("inventory") or []
    inventory_paths = {item.get("path") for item in inventory}
    if inventory_paths != set(names) - {"manifest.json"}:
        failures.append("the inventory does not cover exactly the package files")
    for item in inventory:
        path = item.get("path")
        if not isinstance(path, str) or path not in names:
            failures.append(f"an inventory path is missing: {path!r}")
            continue
        content_bytes = archive.read(path)
        if sha256(content_bytes) != item.get("sha256"):
            failures.append(f"the digest of {path} does not match the inventory")
        if len(content_bytes) != item.get("size_bytes"):
            failures.append(f"the size of {path} does not match the inventory")
    if manifest.get("report", {}).get("digest") != expected.get("report_digest"):
        failures.append("the report digest in the manifest does not match the saved report")
    if "report.json" in names:
        embedded = json.loads(archive.read("report.json").decode("utf-8"))
        if embedded.get("digest") != expected.get("report_digest"):
            failures.append("the embedded report digest does not match the saved report")
        if embedded.get("report_id") != expected.get("report_id"):
            failures.append("the embedded report id does not match the saved report")
    else:
        failures.append("the package has no report.json")
    return not failures, failures, manifest


def run(arguments: argparse.Namespace) -> int:
    demo = Demo(api=arguments.api)
    client = Client(arguments.api)
    output: Path = arguments.output
    if output.exists():
        if not arguments.replace:
            raise SystemExit(f"{output} already exists; pass --replace to rebuild it")
        shutil.rmtree(output)
    output.mkdir(parents=True)

    status, health = client.json_request("GET", "/health/ready")
    demo.check(
        "the API reports ready", status == 200 and health.get("status") == "ready", str(health)
    )
    if status != 200:
        return finish(demo, output, arguments)

    if arguments.generate_corpus:
        shutil.rmtree(GENERATED_ROOT, ignore_errors=True)
        materialize_corpus()
        write_manifest()

    errors = validate_manifest()
    manifest = load_manifest()
    demo.check(
        "the corpus manifest and every generated fixture validate",
        not errors,
        "; ".join(errors) if errors else f"{len(manifest['fixtures'])} entries",
    )
    demo.check(
        "the corpus contains the generated controls and the unresolved gaps",
        len([f for f in manifest["fixtures"] if f.get("availability") == "generated"]) == 16
        and len([f for f in manifest["fixtures"] if f.get("availability") == "unresolved_external"])
        == 2,
    )
    if errors:
        return finish(demo, output, arguments)

    if arguments.require_fresh:
        status, listing = client.json_request("GET", "/api/v1/cases?limit=1")
        demo.check(
            "the demo starts from an empty case store",
            status == 200 and isinstance(listing, dict) and listing.get("total") == 0,
            f"status={status} total={listing.get('total') if isinstance(listing, dict) else None}",
        )
        if status != 200 or listing.get("total") != 0:
            return finish(demo, output, arguments, manifest)

    name = f"Phase 15 clean-room rehearsal {datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    status, case = client.json_request("POST", "/api/v1/cases", {"name": name})
    demo.check("a case is created", status == 201, f"status={status}")
    if status != 201 or not isinstance(case, dict):
        return finish(demo, output, arguments, manifest)
    case_id = case["id"]

    reports: dict[str, dict[str, Any]] = {}
    for fixture_id, expected_status, expected_complete, purpose in SAMPLES:
        entry = fixture(manifest, fixture_id)
        path = REPOSITORY_ROOT / entry["path"]
        data = path.read_bytes()
        demo.check(
            f"{fixture_id}: the fixture matches its manifest digest",
            sha256(data) == entry["sha256"] and len(data) == entry["size_bytes"],
            f"{len(data)} bytes",
        )
        status, artifact = client.upload(case_id, path.name, data)
        if status != 201 or not isinstance(artifact, dict):
            demo.check(f"{fixture_id}: the artifact upload succeeds", False, f"status={status}")
            continue
        artifact_id = artifact["id"]
        demo.check(
            f"{fixture_id}: the API records the digest of the uploaded bytes",
            artifact.get("sha256") == entry["sha256"],
            f"api={artifact.get('sha256')}",
        )
        status, integrity = client.json_request("GET", f"/api/v1/artifacts/{artifact_id}/verify")
        demo.check(
            f"{fixture_id}: the API verifies the stored artifact",
            status == 200 and integrity.get("integrity_verified") is True,
            f"status={status}",
        )
        status, job = client.json_request(
            "POST",
            "/api/v1/analysis/jobs",
            {
                "case_id": case_id,
                "artifact_id": artifact_id,
                "engines": [
                    {"engine": "harness", "engine_version": "1.0.0"},
                    {"engine": "androguard", "engine_version": "3.3.5"},
                    {"engine": "apkid", "engine_version": "2.1.3"},
                ],
            },
        )
        if status != 201 or not isinstance(job, dict):
            demo.check(f"{fixture_id}: the analysis is submitted", False, f"status={status}")
            continue
        final = poll_job(client, job["id"])
        demo.check(
            f"{fixture_id}: the run finishes with {expected_status}",
            final.get("status") == expected_status,
            f"status={final.get('status')}",
        )
        demo.check(
            f"{fixture_id}: analysis_completed is {expected_complete}",
            final.get("analysis_completed") is expected_complete,
            f"analysis_completed={final.get('analysis_completed')}",
        )
        if fixture_id == "F-005":
            tasks = {task["engine"]: task for task in final.get("tasks", [])}
            skipped = tasks.get("androguard", {}).get("skipped_reasons", [])
            demo.check(
                "F-005: the unparsed DEX is reported as a gap, not as a clean result",
                final.get("coverage", {}).get("dex_classes") == 0.0
                and any("dex_not_parsed" in reason for reason in skipped),
                f"coverage={final.get('coverage')} skipped={skipped}",
            )
        status, findings = client.json_request(
            "GET", f"/api/v1/analysis/jobs/{job['id']}/findings?limit=100"
        )
        demo.check(
            f"{fixture_id}: the findings of the run are readable",
            status == 200 and isinstance(findings, dict) and "total" in findings,
            f"status={status} total={findings.get('total') if isinstance(findings, dict) else None}",
        )
        status, report = client.json_request(
            "POST",
            f"/api/v1/reports/cases/{case_id}/generate",
            {"analysis_run_id": job["id"]},
        )
        if status != 200 or not isinstance(report, dict):
            demo.check(f"{fixture_id}: the report is saved", False, f"status={status}")
            continue
        report_id = report["report_id"]
        demo.check(
            f"{fixture_id}: the report is saved with a digest",
            len(report.get("digest", "")) == 64,
            f"report_id={report_id}",
        )
        status, _, pdf = client.request("GET", f"/api/v1/reports/cases/{case_id}/{report_id}/pdf")
        demo.check(
            f"{fixture_id}: the exported PDF is a real PDF",
            status == 200 and pdf.startswith(b"%PDF"),
            f"status={status} bytes={len(pdf)}",
        )
        (output / f"{fixture_id}-report.pdf").write_bytes(pdf)
        reports[fixture_id] = {
            "report_id": report_id,
            "digest": report.get("digest"),
            "job_id": job["id"],
            "pdf_sha256": sha256(pdf),
            "pdf_size_bytes": len(pdf),
        }
        demo.samples.append(
            {
                "fixture_id": fixture_id,
                "purpose": purpose,
                "fixture_sha256": entry["sha256"],
                "artifact_id": artifact_id,
                "artifact_verified": True,
                "job_id": job["id"],
                "status": final.get("status"),
                "analysis_completed": final.get("analysis_completed"),
                "coverage": final.get("coverage"),
                "tasks": [
                    {
                        "engine": task.get("engine"),
                        "status": task.get("status"),
                        "outcome": task.get("outcome"),
                        "findings_count": task.get("findings_count"),
                        "skipped_reasons": task.get("skipped_reasons", []),
                        "error_detail": task.get("error_detail"),
                    }
                    for task in final.get("tasks", [])
                ],
                "findings_total": findings.get("total") if isinstance(findings, dict) else None,
                "report": reports[fixture_id],
            }
        )

    target = reports.get("F-003")
    package_record: dict[str, Any] = {}
    if target:
        base = f"/api/v1/reports/cases/{case_id}/{target['report_id']}"
        status, package = client.json_request("POST", f"{base}/package")
        demo.check("the evidence package is created", status == 201, f"status={status}")
        if status == 201 and isinstance(package, dict):
            status, _, data = client.request("GET", package["download_url"])
            demo.check("the evidence package is downloaded", status == 200, f"status={status}")
            if status == 200:
                expected = {
                    **package,
                    "report_id": target["report_id"],
                    "report_digest": target["digest"],
                }
                local_ok, failures, package_manifest = verify_package(data, expected)
                demo.check(
                    "every package digest, inventory entry and report link verifies locally",
                    local_ok,
                    "; ".join(failures) if failures else "all digests match",
                )
                (output / "evidence-package.zip").write_bytes(data)
                package_record = {
                    key: package.get(key)
                    for key in (
                        "package_id",
                        "package_digest",
                        "manifest_digest",
                        "export_id",
                        "export_at",
                        "size_bytes",
                        "artifact_count",
                        "file_count",
                    )
                }
                package_record["download_sha256"] = sha256(data)
                package_record["local_verification"] = local_ok
                package_record["inventory_entries"] = len(package_manifest.get("inventory", []))
            status, verification = client.json_request("POST", f"{base}/package/verify")
            demo.check(
                "the API verifies the stored package",
                status == 200
                and verification.get("verified") is True
                and not verification.get("failures"),
                f"verified={verification.get('verified')} status={status}",
            )
            demo.check(
                "the package declares SHA-256 integrity without claiming a signature",
                verification.get("signed") is False
                and verification.get("signature_verified") is False
                and "SHA-256 content integrity only" in verification.get("integrity_scope", ""),
                f"signed={verification.get('signed')}",
            )
    else:
        demo.check("the evidence package is created", False, "no report was saved")

    status, current = client.json_request("GET", f"/api/v1/cases/{case_id}")
    demo.check("the case survives the whole workflow", status == 200, f"status={status}")

    summary = {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "api": arguments.api,
        "corpus": {
            "corpus_id": manifest["corpus_id"],
            "corpus_version": manifest["corpus_version"],
            "corpus_digest": manifest["corpus_digest"],
            "generated_fixtures": len(
                [f for f in manifest["fixtures"] if f.get("availability") == "generated"]
            ),
            "unresolved_external": [
                f["fixture_id"]
                for f in manifest["fixtures"]
                if f.get("availability") == "unresolved_external"
            ],
        },
        "case": {"case_id": case_id, "name": name},
        "samples": demo.samples,
        "reports": reports,
        "package": package_record,
        "checks": [check.as_dict() for check in demo.checks],
        "limitations": [
            "The fixtures are synthetic controls with synthetic expectations and no human review.",
            "The benign and suspicious labels are not real-world detection performance evidence.",
            "The partial malformed-DEX run proves the gap is reported, not that every malformed input is handled.",
            "The package is content-addressed with SHA-256 and is not digitally signed.",
            "No external threat-intelligence provider or AI model was called.",
        ],
    }
    (output / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return finish(demo, output, arguments, manifest)


def finish(
    demo: Demo,
    output: Path,
    arguments: argparse.Namespace,
    manifest: dict[str, Any] | None = None,
) -> int:
    failed = demo.failed
    result = {
        "outcome": "pass" if not failed else "fail",
        "checks_total": len(demo.checks),
        "checks_failed": len(failed),
        "failed": [check.as_dict() for check in failed],
        "output": str(output),
        "corpus_digest": manifest["corpus_digest"] if manifest else None,
        "api": arguments.api,
    }
    (output / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for check in demo.checks:
        mark = "PASS" if check.passed else "FAIL"
        suffix = f" — {check.detail}" if check.detail else ""
        sys.stdout.write(f"[{mark}] {check.name}{suffix}\n")
    sys.stdout.write(
        f"\n{len(demo.checks) - len(failed)}/{len(demo.checks)} checks passed; "
        f"outcome={'pass' if not failed else 'fail'}\n"
    )
    sys.stdout.write(f"evidence: {output}\n")
    return 0 if not failed and demo.checks else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8015")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--require-fresh", action="store_true")
    parser.add_argument("--generate-corpus", action="store_true")
    parser.add_argument("--replace", action="store_true")
    arguments = parser.parse_args(argv)
    arguments.api = arguments.api.rstrip("/")
    if not re.match(r"^https?://[^/]+", arguments.api):
        parser.error("--api must be an http(s) origin")
    return run(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
