#!/usr/bin/env python3
"""Live evidence for the Phase 06 and Phase 07 engines.

The script builds one synthetic APK that carries a v1 signature, two DEX
members with known library namespaces, a nested archive, a high-entropy entry,
a packer marker, a masquerading filename and a native library. It uploads the
APK to a running DroidTrace stack, submits the seven Phase 06/07 engines, waits
for the worker and records the job, task, finding and rule evidence.

Usage::

    python scripts/live_phase06_07_check.py --api http://127.0.0.1:8010

The APK is generated from ``tests/droidtrace_fixtures``. The signing key is a
throwaway key created in a temporary directory; nothing is committed.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPOSITORY_ROOT / "tests"))

from droidtrace_fixtures.apk import ApkSpec, build_apk  # noqa: E402
from droidtrace_fixtures.dex import DexClass, DexMethod, build_dex  # noqa: E402

ENGINES = (
    "certificates",
    "sca",
    "zip_inventory",
    "nested_artifacts",
    "entropy_analysis",
    "packer_signals",
    "elf_jni",
)
TERMINAL = {"completed", "partial", "failed", "cancelled", "timed_out"}
EXPECTED_RULES = {
    "certificates": "certificates.signer",
    "sca": "sca.component.tier_b",
    "zip_inventory": "zip_inventory.double_extension",
    "nested_artifacts": "nested_artifacts.embedded_archive",
    "entropy_analysis": "entropy_analysis.high_entropy",
    "packer_signals": "packer_signals.packer",
    "elf_jni": "elf_jni.native_library",
}


def request(
    method: str,
    url: str,
    *,
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    data: bytes | None = None
    request_headers = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        else:
            data = body
    req = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as response:
            payload = response.read()
            if "json" in response.headers.get("Content-Type", ""):
                return response.status, json.loads(payload.decode("utf-8"))
            return response.status, payload.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, payload


def multipart(filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = "----droidtracephase0607"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/vnd.android.package-archive\r\n\r\n"
    ).encode("utf-8")
    body += content
    body += f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"


def _nested_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inside.txt", b"nested")
    return buffer.getvalue()


def build_signal_apk(directory: Path) -> Path:
    """Build and, when the JDK provides the tools, v1-sign the evidence APK."""
    apk = build_apk(
        ApkSpec(
            package="org.example.phase0607",
            permissions=["android.permission.INTERNET"],
            activities=["org.example.phase0607.MainActivity"],
            dex_classes=[
                DexClass(
                    descriptor="Lorg/example/phase0607/MainActivity;",
                    methods=[DexMethod("onCreate")],
                )
            ],
            extra_entries={
                "classes2.dex": build_dex(
                    [
                        DexClass(descriptor="Landroidx/core/app/ActivityCompat;"),
                        DexClass(descriptor="Lcom/squareup/okhttp3/OkHttpClient;"),
                    ]
                ),
                "assets/inner.zip": _nested_zip(),
                "assets/UPX-payload.bin": b"UPX" + b"\x00" * 64,
                "assets/photo.jpg.exe": b"not really an image",
                "assets/encrypted.bin": bytes(range(256)) * 8,
            },
            native_libraries=["libnative.so"],
        )
    )
    path = directory / "phase0607-signals.apk"
    path.write_bytes(apk)

    keytool = shutil.which("keytool")
    jarsigner = shutil.which("jarsigner")
    if keytool is None or jarsigner is None:
        print("keytool/jarsigner are not available; the APK stays unsigned")
        return path
    keystore = directory / "evidence-keystore.jks"
    commands = (
        [
            keytool,
            "-genkeypair",
            "-keystore",
            str(keystore),
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
            "-alias",
            "evidencetest",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "30",
            "-dname",
            "CN=DroidTrace Evidence, O=DroidTrace, C=IN",
        ],
        [
            jarsigner,
            "-keystore",
            str(keystore),
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
            str(path),
            "evidencetest",
        ],
    )
    for command in commands:
        completed = subprocess.run(command, capture_output=True, check=False)
        if completed.returncode != 0:
            print(
                f"signing step failed: {completed.stderr.decode('utf-8', errors='replace')}"
            )
            return path
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8010")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument(
        "--output",
        type=Path,
        default=REPOSITORY_ROOT / "artifacts/phase06-07-live/summary.json",
    )
    arguments = parser.parse_args(argv)
    api = arguments.api.rstrip("/")

    with tempfile.TemporaryDirectory(prefix="droidtrace-phase0607-") as temporary:
        directory = Path(temporary)
        apk = build_signal_apk(directory)
        payload = apk.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        print(f"the evidence APK is {len(payload)} bytes, sha256={digest}")

        status, case = request(
            "POST",
            f"{api}/api/v1/cases",
            body={"name": f"phase-06-07-live-{int(time.time())}"},
        )
        assert status == 201, (status, case)
        case_id = case["id"]
        print(f"the case was created: {case_id}")

        body, content_type = multipart(apk.name, payload)
        status, artifact = request(
            "POST",
            f"{api}/api/v1/artifacts/upload?case_id={case_id}",
            body=body,
            headers={"Content-Type": content_type},
        )
        assert status == 201, (status, artifact)
        artifact_id = artifact["id"]
        assert artifact["sha256"] == digest, (artifact["sha256"], digest)
        print(f"the artifact was uploaded: {artifact_id} sha256={digest}")

        status, job = request(
            "POST",
            f"{api}/api/v1/analysis/jobs",
            body={
                "case_id": case_id,
                "artifact_id": artifact_id,
                "engines": [
                    {"engine": engine, "engine_version": "1.0.0"} for engine in ENGINES
                ],
            },
        )
        assert status == 201, (status, job)
        job_id = job["id"]
        print(f"the job was submitted: {job_id}")

        deadline = time.time() + arguments.timeout
        final: dict[str, Any] = {}
        while time.time() < deadline:
            status, current = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}")
            assert status == 200, (status, current)
            final = current
            if current["status"] in TERMINAL:
                break
            time.sleep(2)
        else:
            raise SystemExit("the job did not reach a terminal state")

        print(f"the job finished with the status: {final['status']}")
        print(f"analysis_completed={final.get('analysis_completed')}")
        for task in final.get("tasks", []):
            print(
                f"  {task['engine']:<18} status={task['status']:<10}"
                f" outcome={task['outcome']:<24}"
                f" findings={task['findings_count']:<3}"
                f" tool={task['tool_version']}"
                f" format={task['raw_output_format']}"
            )
            if task.get("error_detail"):
                print(f"      detail: {task['error_detail']}")
            if task.get("skipped_reasons"):
                print(f"      skipped: {task['skipped_reasons']}")

        status, findings = request(
            "GET", f"{api}/api/v1/analysis/jobs/{job_id}/findings"
        )
        assert status == 200, (status, findings)
        rules_by_engine: dict[str, list[str]] = {}
        for finding in findings["items"]:
            rules_by_engine.setdefault(finding["engine"], []).append(finding["rule_id"])
        print(f"{findings['total']} findings")
        for engine, rules in sorted(rules_by_engine.items()):
            print(f"  {engine:<18} {sorted(set(rules))}")

        failures: list[str] = []
        tasks_by_engine = {task["engine"]: task for task in final.get("tasks", [])}
        sca_optional_gap = False
        for engine in ENGINES:
            task = tasks_by_engine.get(engine)
            if task is None:
                failures.append(f"{engine} has no task")
                continue
            if task["status"] == "partial" and engine == "sca":
                # Vulnerability matching is optional and needs an offline OSV
                # snapshot. The component inventory itself is still reported.
                sca_optional_gap = any(
                    "No offline OSV snapshot is configured" in reason
                    for reason in task.get("skipped_reasons", [])
                )
                if sca_optional_gap:
                    print(
                        "  sca: component inventory completed; vulnerability "
                        "matching is not configured (documented partial state)"
                    )
                else:
                    failures.append(
                        f"sca ended partial for an unexpected reason: "
                        f"{task.get('skipped_reasons')}"
                    )
            elif task["status"] != "succeeded":
                failures.append(
                    f"{engine} ended {task['status']}/{task['outcome']}: "
                    f"{task.get('error_detail')}"
                )
            if not task.get("raw_output_object_id"):
                failures.append(f"{engine} stored no raw report")
            if EXPECTED_RULES[engine] not in rules_by_engine.get(engine, []):
                failures.append(
                    f"{engine} did not produce {EXPECTED_RULES[engine]}"
                )

        expected_job_status = "partial" if sca_optional_gap else "completed"
        if final["status"] != expected_job_status:
            failures.append(
                f"job status is {final['status']!r}, expected {expected_job_status!r}"
            )
        if sca_optional_gap and final.get("analysis_completed"):
            failures.append("a partial SCA task was reported as a completed analysis")
        if not sca_optional_gap and not final.get("analysis_completed"):
            failures.append("a completed job is not reported as analysis_completed")

        summary = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "api": api,
            "case_id": case_id,
            "artifact_id": artifact_id,
            "artifact_sha256": digest,
            "artifact_size_bytes": len(payload),
            "job_id": job_id,
            "job_status": final["status"],
            "analysis_completed": final.get("analysis_completed"),
            "tasks": final.get("tasks", []),
            "findings_total": findings["total"],
            "finding_rules_by_engine": {
                engine: sorted(set(rules)) for engine, rules in sorted(rules_by_engine.items())
            },
            "expected_rules": EXPECTED_RULES,
            "expected_job_status": "partial" if sca_optional_gap else "completed",
            "sca_vulnerability_matching_configured": not sca_optional_gap,
            "documented_partial_reason": (
                "SCA component inventory completed; offline OSV vulnerability "
                "matching has no snapshot configured."
                if sca_optional_gap
                else None
            ),
            "failures": failures,
        }
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"the summary was written to {arguments.output}")

        if failures:
            print("FAILURES:")
            for failure in failures:
                print(f"  - {failure}")
            return 1
        print("PASS: all seven engines completed with their expected evidence.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
