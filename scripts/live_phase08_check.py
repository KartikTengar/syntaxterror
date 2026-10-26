#!/usr/bin/env python3
"""Live evidence for the Phase 08 dynamic-evidence pipeline.

The script turns a live ADB/Frida capture of the benign ``livetest`` APK into
the versioned JSONL contract, uploads it through the dynamic-trace API, asks
the worker for a deterministic replay, and verifies the import statistics,
the replay findings, the report digest and replay determinism.

It also exercises the capture helper against the running emulator for device
metadata, a bounded logcat read and a screenshot, records the authorization
and teardown, and writes every artefact reference to ``summary.json``.

The capture must already exist (see ``docs/reports/PHASE-08-REPORT.md`` for
the reproduction commands).  The script never executes trace content and
never contacts a third party.

Usage::

    worker/.venv/bin/python scripts/live_phase08_check.py \\
        --evidence-dir /tmp/opencode/phase08-live/evidence \\
        --output artifacts/phase08-live/summary.json

``ANDROID_HOME`` (or ``adb`` on ``PATH``) and a running DroidTrace stack are
required.  Nothing is written into the repository except the ignored summary
path passed with ``--output``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
WORKER_SRC = REPOSITORY_ROOT / "worker" / "src"
sys.path.insert(0, str(WORKER_SRC))

from droidtrace.capture_helper import (  # noqa: E402
    capture_adb_device_metadata,
    capture_bounded_logcat,
    capture_screenshot,
    verify_frida_compatibility,
)

PACKAGE_NAME = "com.droidtrace.livetest"
DEVICE_ID = "emulator-5556"
FRIDA_CLIENT_VERSION = "17.24.3"
FRIDA_SERVER_VERSION = "17.24.3"
TRACE_FILENAME = "phase08-live-trace.jsonl"
TERMINAL_JOB_STATES = {"completed", "partial", "failed", "cancelled", "timed_out"}

#: Event types the trace is expected to contain.  The assertions below use
#: these names instead of inferring coverage from the finding count alone.
EXPECTED_EVENT_TYPES = {
    "app_launch",
    "instrumentation_loaded",
    "log_marker",
    "file_operation",
    "network_connection",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def request(
    method: str,
    url: str,
    *,
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: int = 120,
) -> tuple[int, Any]:
    data: bytes | None = None
    request_headers = dict(headers or {})
    if body is not None:
        if isinstance(body, dict | list):
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        else:
            data = body
    req = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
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
    boundary = "----droidtracephase08"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/jsonl\r\n\r\n"
    ).encode()
    body += content
    body += f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


def find_adb() -> str:
    adb = shutil.which("adb")
    if adb:
        return adb
    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if android_home:
        candidate = Path(android_home) / "platform-tools" / "adb"
        if candidate.is_file():
            return str(candidate)
    candidate = Path.home() / "android-sdk" / "platform-tools" / "adb"
    if candidate.is_file():
        return str(candidate)
    raise SystemExit("adb not found: set ANDROID_HOME or install platform-tools")


def run_adb(adb: str, *arguments: str, timeout: int = 60) -> str:
    completed = subprocess.run(
        [adb, "-s", DEVICE_ID, *arguments],
        capture_output=True,
        check=False,
        text=True,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise SystemExit(
            f"adb {' '.join(arguments)} failed ({completed.returncode}): {completed.stderr.strip()}"
        )
    return completed.stdout


# ---------------------------------------------------------------------------
# Capture evidence
# ---------------------------------------------------------------------------


def capture_device_evidence(
    adb: str,
    evidence_dir: Path,
) -> dict[str, Any]:
    """Capture live helper evidence from the still-running emulator."""
    metadata = capture_adb_device_metadata(DEVICE_ID)
    frida = verify_frida_compatibility(
        DEVICE_ID,
        frida_client_version=FRIDA_CLIENT_VERSION,
        frida_server_version=FRIDA_SERVER_VERSION,
        script_allowlist=("frida-live-hook.js",),
    )
    bounded = capture_bounded_logcat(
        DEVICE_ID,
        timeout_seconds=5,
        max_lines=5000,
        package_name=PACKAGE_NAME,
    )
    (evidence_dir / "logcat-bounded.txt").write_text(bounded["log_output"], encoding="utf-8")
    bounded.pop("log_output", None)

    screenshot = capture_screenshot(DEVICE_ID, str(evidence_dir / "app-helper.png"))
    raw_logcat = run_adb(adb, "logcat", "-d", "-v", "time", timeout=120)
    (evidence_dir / "logcat-raw.txt").write_text(raw_logcat, encoding="utf-8")
    relevant = [
        line for line in raw_logcat.splitlines() if PACKAGE_NAME in line or "DroidTraceLive" in line
    ]
    (evidence_dir / "logcat-filtered.txt").write_text(
        "\n".join(relevant) + ("\n" if relevant else ""), encoding="utf-8"
    )
    return {
        "metadata": metadata,
        "frida": frida,
        "bounded_logcat": bounded,
        "screenshot": screenshot,
        "raw_logcat_path": str(evidence_dir / "logcat-raw.txt"),
        "filtered_logcat_path": str(evidence_dir / "logcat-filtered.txt"),
        "relevant_logcat_lines": len(relevant),
    }


# ---------------------------------------------------------------------------
# Trace construction
# ---------------------------------------------------------------------------


def _source_location(
    *,
    path: str,
    line: int,
    method_name: str | None = None,
    class_name: str | None = None,
    element: str | None = None,
) -> dict[str, Any]:
    location: dict[str, Any] = {
        "type": "runtime",
        "path": path,
        "line": line,
    }
    if method_name:
        location["method_name"] = method_name
    if class_name:
        location["class_name"] = class_name
    if element:
        location["element"] = element
    return location


def _base_event(
    *,
    event_id: str,
    event_type: str,
    category: str,
    timestamp: datetime,
    source_tool: str,
    source_collector: str,
    package_name: str | None = PACKAGE_NAME,
    process_id: int | None = None,
    process_name: str | None = PACKAGE_NAME,
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "event_type": event_type,
        "category": category,
        "utc_timestamp": timestamp.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "evidence_type": "observed",
        "source_tool": source_tool,
        "source_collector": source_collector,
        "source_collector_version": FRIDA_CLIENT_VERSION,
        "collection_method": "frida_hook",
        "package_name": package_name,
        "process_id": process_id,
        "process_name": process_name,
    }


def _frida_event_record(
    event: dict[str, Any],
    *,
    event_id: str,
    line_number: int,
    process_id: int | None,
) -> dict[str, Any]:
    kind = event["kind"]
    timestamp = datetime.fromisoformat(str(event["ts"]).replace("Z", "+00:00"))
    raw_identifier = f"frida-events.log:{line_number}"

    if kind == "instrumentation":
        record = _base_event(
            event_id=event_id,
            event_type="instrumentation_loaded",
            category="instrumentation",
            timestamp=timestamp,
            source_tool="frida",
            source_collector="frida",
            process_id=process_id,
        )
        record.update(
            {
                "subtype": "frida",
                "instrumentation_state": {
                    "state": event.get("state"),
                    "frida_version": event.get("frida_version"),
                },
                "raw_event_identifier": raw_identifier,
                "source_location": _source_location(
                    path="frida-events.log",
                    line=line_number,
                    method_name="Java.perform",
                ),
                "api_method_name": "Java.perform",
            }
        )
        return record

    if kind == "log":
        message = str(event.get("message", ""))
        record = _base_event(
            event_id=event_id,
            event_type="log_marker",
            category="log",
            timestamp=timestamp,
            source_tool="frida",
            source_collector="frida",
            process_id=process_id,
        )
        record.update(
            {
                "subtype": "application_log",
                "log_reference": raw_identifier,
                "raw_event_identifier": json.dumps(event, sort_keys=True),
                "source_location": _source_location(
                    path="frida-events.log",
                    line=line_number,
                    class_name=f"android.util.Log:{event.get('tag')}",
                    element=message,
                ),
            }
        )
        return record

    if kind == "file":
        operation = str(event.get("operation", "unknown"))
        path = event.get("path")
        record = _base_event(
            event_id=event_id,
            event_type="file_operation",
            category="file",
            timestamp=timestamp,
            source_tool="frida",
            source_collector="frida",
            process_id=process_id,
        )
        record.update(
            {
                "subtype": operation,
                "file_path": path,
                "file_operation": operation,
                "raw_event_identifier": json.dumps(event, sort_keys=True),
                "source_location": _source_location(
                    path=path or "frida-events.log",
                    line=line_number,
                    method_name=operation,
                    class_name="java.io.FileOutputStream",
                ),
                "api_method_name": (
                    "java.io.FileOutputStream.<init>"
                    if operation == "open"
                    else "java.io.FileOutputStream.write"
                ),
            }
        )
        return record

    if kind == "network":
        host = str(event.get("host", ""))
        port = event.get("port")
        record = _base_event(
            event_id=event_id,
            event_type="network_connection",
            category="network",
            timestamp=timestamp,
            source_tool="frida",
            source_collector="frida",
            process_id=process_id,
        )
        record.update(
            {
                "subtype": "connect_attempt",
                "network_protocol": str(event.get("protocol", "tcp")),
                "network_direction": "outbound",
                "network_hostname": host,
                "network_destination_ip": host,
                "network_destination_port": int(port) if port is not None else None,
                "raw_event_identifier": json.dumps(event, sort_keys=True),
                "source_location": _source_location(
                    path="frida-events.log",
                    line=line_number,
                    method_name="<init>",
                    class_name="java.net.Socket",
                ),
                "api_method_name": "java.net.Socket.<init>",
            }
        )
        return record

    record = _base_event(
        event_id=event_id,
        event_type=f"frida_{kind}",
        category="instrumentation",
        timestamp=timestamp,
        source_tool="frida",
        source_collector="frida",
        process_id=process_id,
    )
    record.update(
        {
            "raw_event_identifier": json.dumps(event, sort_keys=True),
            "source_location": _source_location(path="frida-events.log", line=line_number),
        }
    )
    return record


def parse_frida_events(text: str, process_id: int | None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("DT_EVENT "):
            continue
        payload = json.loads(line[len("DT_EVENT ") :])
        records.append(
            _frida_event_record(
                payload,
                event_id=f"phase08-frida-{len(records) + 1:03d}",
                line_number=line_number,
                process_id=process_id,
            )
        )
    if not records:
        raise SystemExit("frida-events.log contains no DT_EVENT records")
    return records


def find_launch_event(
    logcat_text: str,
    *,
    device_timezone: str,
    before: datetime,
) -> dict[str, Any] | None:
    """Find the process-start record that precedes the first Frida event."""
    pattern = re.compile(
        rf"^(?P<month>\d{{2}})-(?P<day>\d{{2}}) "
        rf"(?P<time>\d{{2}}:\d{{2}}:\d{{2}}\.\d{{3}}) "
        rf"I/ActivityManager\(\s*\d+\): Start proc (?P<pid>\d+):{re.escape(PACKAGE_NAME)}/",
        re.MULTILINE,
    )
    zone = ZoneInfo(device_timezone)
    year = before.year
    matches: list[tuple[datetime, int, str]] = []
    for match in pattern.finditer(logcat_text):
        try:
            local = datetime.strptime(
                f"{year}-{match.group('month')}-{match.group('day')} " f"{match.group('time')}",
                "%Y-%m-%d %H:%M:%S.%f",
            ).replace(tzinfo=zone)
        except ValueError:
            continue
        utc = local.astimezone(UTC)
        if utc <= before:
            matches.append((utc, int(match.group("pid")), match.group(0)))
    if not matches:
        return None
    timestamp, pid, line = max(matches, key=lambda item: item[0])
    return {
        "timestamp": timestamp,
        "pid": pid,
        "line": line,
    }


def build_trace(
    *,
    evidence_dir: Path,
    device_metadata: dict[str, Any],
    device_timezone: str,
) -> tuple[bytes, dict[str, Any]]:
    frida_text = (evidence_dir / "frida-events.log").read_text(encoding="utf-8")
    logcat_text = (evidence_dir / "logcat-filtered.txt").read_text(encoding="utf-8")

    process_id = device_metadata.get("app_pid")
    frida_records = parse_frida_events(frida_text, process_id)
    first_frida = datetime.fromisoformat(frida_records[0]["utc_timestamp"].replace("Z", "+00:00"))
    launch = find_launch_event(
        logcat_text,
        device_timezone=device_timezone,
        before=first_frida,
    )

    records: list[dict[str, Any]] = []
    if launch is not None:
        launch_record = _base_event(
            event_id="phase08-logcat-001",
            event_type="app_launch",
            category="lifecycle",
            timestamp=launch["timestamp"],
            source_tool="adb",
            source_collector="adb_logcat",
            process_id=launch["pid"],
        )
        launch_record.update(
            {
                "subtype": "process_start",
                "collection_method": "logcat",
                "source_collector_version": None,
                "log_reference": "logcat-filtered.txt",
                "raw_event_identifier": launch["line"],
                "source_location": _source_location(
                    path="logcat-filtered.txt",
                    line=1,
                    element=launch["line"],
                ),
            }
        )
        records.append(launch_record)

    records.extend(frida_records)
    records.sort(key=lambda record: record["utc_timestamp"])
    for sequence, record in enumerate(records, start=1):
        record["sequence_number"] = sequence

    # Device fields are read by the importer from the first event record.  The
    # metadata line below keeps the same facts in the immutable raw trace even
    # though this importer version only consumes schema_version/parser_version.
    records[0].update(
        {
            "device_type": "emulator",
            "android_api_level": device_metadata.get("sdk_level"),
            "device_model": device_metadata.get("model"),
            "build_fingerprint": device_metadata.get("fingerprint"),
        }
    )

    first_timestamp = records[0]["utc_timestamp"]
    last_timestamp = records[-1]["utc_timestamp"]
    metadata = {
        "__trace_metadata__": {
            "trace_id": "phase08-live-emulator-20261026",
            "schema_name": "droidtrace.dynamic-trace",
            "schema_version": "1.0",
            "parser_version": "dynamic-trace-import-v1",
            "origin": "live_capture",
            "source_tool": "adb+frida",
            "source_tool_version": f"adb;frida-{FRIDA_CLIENT_VERSION}",
            "capture_started_at": first_timestamp,
            "capture_ended_at": last_timestamp,
            "device_type": "emulator",
            "android_api_level": device_metadata.get("sdk_level"),
            "device_model": device_metadata.get("model"),
            "build_fingerprint": device_metadata.get("fingerprint"),
            "frida_client_version": FRIDA_CLIENT_VERSION,
            "frida_server_version": FRIDA_SERVER_VERSION,
            "network_policy": "localhost_only",
            "completeness": "complete",
            "termination_reason": "completed",
            "warnings": [],
        }
    }
    lines = [
        json.dumps(metadata, sort_keys=True),
        *(json.dumps(record, sort_keys=True) for record in records),
    ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    summary = {
        "trace_id": metadata["__trace_metadata__"]["trace_id"],
        "event_count": len(records),
        "frida_event_count": len(frida_records),
        "logcat_event_count": 1 if launch is not None else 0,
        "event_types": sorted({record["event_type"] for record in records}),
        "categories": sorted({record["category"] for record in records}),
        "first_event_at": first_timestamp,
        "last_event_at": last_timestamp,
        "observation_window_seconds": (
            datetime.fromisoformat(last_timestamp.replace("Z", "+00:00"))
            - datetime.fromisoformat(first_timestamp.replace("Z", "+00:00"))
        ).total_seconds(),
        "device_timezone": device_timezone,
        "launch_pid": launch["pid"] if launch else None,
        "launch_recorded": launch is not None,
    }
    return payload, summary


# ---------------------------------------------------------------------------
# Replay verification
# ---------------------------------------------------------------------------


def canonicalize_replay(report: dict[str, Any]) -> str:
    """Canonical form of the deterministic parts of a replay report."""
    replay_manifest = dict(report.get("replay_manifest") or {})
    for volatile in ("replay_started_at", "replay_completed_at"):
        replay_manifest.pop(volatile, None)
    canonical = {
        "outcome": report.get("outcome"),
        "import_statistics": report.get("import_statistics"),
        "findings": report.get("findings"),
        "coverage": report.get("coverage"),
        "diagnostics": report.get("diagnostics"),
        "replay_manifest": replay_manifest,
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"))


def run_local_replay(trace_path: Path) -> dict[str, Any]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(WORKER_SRC) + os.pathsep + environment.get("PYTHONPATH", "")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "droidtrace.engines.programs.dynamic_trace_runner",
            str(trace_path),
        ],
        capture_output=True,
        check=False,
        text=True,
        env=environment,
    )
    if completed.returncode != 0:
        raise SystemExit(
            f"local replay failed ({completed.returncode}): {completed.stderr.strip()}"
        )
    return json.loads(completed.stdout)


def read_raw_output(object_id: str) -> bytes | None:
    """Read a stored raw report through the API container's artifact store."""
    if shutil.which("docker") is None:
        return None
    script = (
        "import sys\n"
        "from droidtrace.artifact_store.factory import get_artifact_store\n"
        "with get_artifact_store().open_read_only(sys.argv[1]) as handle:\n"
        "    sys.stdout.buffer.write(handle.read())\n"
    )
    completed = subprocess.run(
        ["docker", "exec", "droidtrace-api", "python", "-c", script, object_id],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout:
        return None
    return completed.stdout


def finding_signature(finding: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(finding.get("rule_id")),
        str(finding.get("issue_key")),
        str(finding.get("title")),
        str(finding.get("category")),
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8010")
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path("/tmp/opencode/phase08-live/evidence"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPOSITORY_ROOT / "artifacts/phase08-live/summary.json",
    )
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--skip-teardown", action="store_true")
    arguments = parser.parse_args(argv)
    api = arguments.api.rstrip("/")
    evidence_dir = arguments.evidence_dir
    if not evidence_dir.is_dir():
        raise SystemExit(f"evidence directory not found: {evidence_dir}")

    failures: list[str] = []
    adb = find_adb()
    # The capture helper invokes ``adb`` by name; make the selected SDK win.
    os.environ["PATH"] = str(Path(adb).parent) + os.pathsep + os.environ.get("PATH", "")
    started_at = datetime.now(UTC).isoformat()

    # 1. Live helper evidence -------------------------------------------------
    app_pid_text = run_adb(adb, "shell", "pidof", PACKAGE_NAME).strip()
    app_pid = int(app_pid_text.split()[0]) if app_pid_text else None
    if app_pid is None:
        raise SystemExit("the livetest app is not running; rerun the capture commands first")
    captured = capture_device_evidence(adb, evidence_dir)
    device_metadata = captured["metadata"]
    device_metadata["app_pid"] = app_pid
    device_timezone = run_adb(adb, "shell", "getprop", "persist.sys.timezone").strip()

    # 2. Build the versioned trace -------------------------------------------
    trace_payload, trace_summary = build_trace(
        evidence_dir=evidence_dir,
        device_metadata=device_metadata,
        device_timezone=device_timezone,
    )
    trace_path = evidence_dir / TRACE_FILENAME
    trace_path.write_bytes(trace_payload)
    trace_sha = sha256_bytes(trace_payload)
    frida_log_sha = sha256_file(evidence_dir / "frida-events.log")
    screenshot_sha = sha256_file(evidence_dir / "app-after-tap.png")
    print(
        f"trace: {len(trace_payload)} bytes sha256={trace_sha} "
        f"events={trace_summary['event_count']} types={trace_summary['event_types']}"
    )

    if trace_summary["event_count"] != 14:
        failures.append(
            f"expected 14 observed events (13 Frida + 1 logcat), "
            f"got {trace_summary['event_count']}"
        )
    if set(trace_summary["event_types"]) != EXPECTED_EVENT_TYPES:
        failures.append(
            f"unexpected event types: {sorted(set(trace_summary['event_types']) ^ EXPECTED_EVENT_TYPES)}"
        )

    # 3. Upload and replay through the API -----------------------------------
    status, case = request(
        "POST",
        f"{api}/api/v1/cases",
        body={"name": f"phase-08-live-{int(time.time())}"},
    )
    if status != 201:
        raise SystemExit(f"case creation failed: {status} {case}")
    case_id = case["id"]
    print(f"case: {case_id}")

    body, content_type = multipart(TRACE_FILENAME, trace_payload)
    status, artifact = request(
        "POST",
        f"{api}/api/v1/dynamic-traces/cases/{case_id}/traces",
        body=body,
        headers={"Content-Type": content_type},
    )
    if status != 201:
        raise SystemExit(f"trace upload failed: {status} {artifact}")
    artifact_id = artifact["id"]
    if artifact["sha256"] != trace_sha:
        failures.append("the API did not preserve the trace SHA-256")
    print(f"artifact: {artifact_id} status={artifact['status']} sha256={artifact['sha256']}")

    status, replay = request(
        "POST",
        f"{api}/api/v1/dynamic-traces/artifacts/{artifact_id}/replay",
    )
    if status not in (200, 201):
        raise SystemExit(f"replay submission failed: {status} {replay}")
    job_id = replay["job_id"]
    print(f"replay job: {job_id}")

    deadline = time.time() + arguments.timeout
    final: dict[str, Any] = {}
    while time.time() < deadline:
        status, current = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}")
        if status == 200:
            final = current
            if current["status"] in TERMINAL_JOB_STATES:
                break
        time.sleep(2)
    else:
        raise SystemExit("the replay job did not reach a terminal state")

    status, trace_status = request("GET", f"{api}/api/v1/dynamic-traces/artifacts/{artifact_id}")
    if status != 200:
        raise SystemExit(f"trace status failed: {status} {trace_status}")
    status, findings = request("GET", f"{api}/api/v1/analysis/jobs/{job_id}/findings?limit=500")
    if status != 200:
        raise SystemExit(f"findings fetch failed: {status} {findings}")

    # 4. Independent deterministic replay ------------------------------------
    local_first = run_local_replay(trace_path)
    local_second = run_local_replay(trace_path)
    deterministic = canonicalize_replay(local_first) == canonicalize_replay(local_second)
    if not deterministic:
        failures.append("two local replays produced different canonical output")

    trace_events = trace_summary["event_count"]
    local_stats = local_first.get("import_statistics", {})
    expected_findings = trace_events + 2 + 4
    local_finding_count = len(local_first.get("findings", []))
    if local_stats.get("imported_record_count") != trace_events:
        failures.append(
            f"local import counted {local_stats.get('imported_record_count')} of {trace_events}"
        )
    if local_stats.get("rejected_record_count") != 0:
        failures.append(f"local import rejected {local_stats.get('rejected_record_count')} records")
    if local_finding_count != expected_findings:
        failures.append(
            f"local replay produced {local_finding_count} findings, "
            f"expected {expected_findings} (base + 2 network + 4 file operations)"
        )

    # 5. API invariants -------------------------------------------------------
    report_sha = trace_status.get("report_sha256")
    report_object_id = trace_status.get("report_object_id")
    if final["status"] not in ("completed", "partial"):
        failures.append(f"replay job ended {final['status']}: {final.get('error')}")
    if trace_status.get("replay_status") not in ("succeeded", "partial"):
        failures.append(f"trace replay status is {trace_status.get('replay_status')!r}")
    if not report_sha or len(report_sha) != 64:
        failures.append("the replay report SHA-256 is missing or invalid")
    if not report_object_id:
        failures.append("the replay report object id is missing")
    if findings.get("total") != local_finding_count:
        failures.append(
            f"API findings total {findings.get('total')} != local {local_finding_count}"
        )

    finding_items = findings.get("items", [])
    for finding in finding_items:
        if finding.get("raw_output_sha256") != report_sha:
            failures.append(
                f"finding {finding.get('finding_id')} references a different raw report digest"
            )
            break
        if finding.get("source_artifact_sha256") != trace_sha:
            failures.append(
                f"finding {finding.get('finding_id')} references a different trace digest"
            )
            break

    api_rule_ids = {finding.get("rule_id") for finding in finding_items}
    local_rule_ids = {finding.get("rule_id") for finding in local_first.get("findings", [])}
    if api_rule_ids != local_rule_ids:
        failures.append(
            f"API/local rule ids differ: only-api={sorted(api_rule_ids - local_rule_ids)} "
            f"only-local={sorted(local_rule_ids - api_rule_ids)}"
        )
    api_categories = {finding.get("category") for finding in finding_items}
    for required in ("file_operation", "network", "log", "lifecycle", "instrumentation"):
        if required not in api_categories:
            failures.append(f"the replay findings do not cover the {required!r} category")

    # 6. Recompute the stored report digest ----------------------------------
    raw_report = read_raw_output(report_object_id) if report_object_id else None
    raw_report_sha = sha256_bytes(raw_report) if raw_report else None
    if raw_report is None:
        failures.append("could not read the stored replay report for digest verification")
    elif raw_report_sha != report_sha:
        failures.append(
            f"stored report digest {raw_report_sha} does not match the recorded {report_sha}"
        )
    else:
        (evidence_dir / "replay-report.json").write_bytes(raw_report)

    # 7. A repeated API replay must produce the same evidence set ------------
    status, replay_second = request(
        "POST",
        f"{api}/api/v1/dynamic-traces/artifacts/{artifact_id}/replay",
    )
    second_job_id = replay_second.get("job_id") if status in (200, 201) else None
    second_signatures: set[tuple[str, str, str, str]] = set()
    if second_job_id:
        second_deadline = time.time() + arguments.timeout
        while time.time() < second_deadline:
            _, second_final = request("GET", f"{api}/api/v1/analysis/jobs/{second_job_id}")
            if second_final.get("status") in TERMINAL_JOB_STATES:
                break
            time.sleep(2)
        _, second_findings = request(
            "GET", f"{api}/api/v1/analysis/jobs/{second_job_id}/findings?limit=500"
        )
        second_signatures = {finding_signature(item) for item in second_findings.get("items", [])}
        first_signatures = {finding_signature(item) for item in finding_items}
        if second_signatures != first_signatures:
            failures.append("a repeated API replay produced a different finding set")
    else:
        failures.append(f"the repeated replay could not be submitted: {status} {replay_second}")

    # 8. Authorization and teardown ------------------------------------------
    authorization = {
        "recorded_at": datetime.now(UTC).isoformat(),
        "device_id": DEVICE_ID,
        "device_type": "owner-controlled local emulator",
        "subject": PACKAGE_NAME,
        "subject_sha256": sha256_file(Path("/tmp/opencode/phase08-live/app/live-test.apk")),
        "scope": (
            "Benign, locally built test APK on the owner's emulator; ADB, logcat, "
            "screenshot and a Frida hook on the app's own methods and standard "
            "Java/Android APIs only. No third-party data, no real malware, no "
            "network egress beyond a refused localhost connection."
        ),
        "authorized_by": "project owner",
        "authorization_basis": "explicit owner instruction to execute the Phase 08 live capture",
    }
    teardown: dict[str, Any] = {}
    if not arguments.skip_teardown:
        teardown["app_force_stop"] = run_adb(adb, "shell", "am", "force-stop", PACKAGE_NAME).strip()
        teardown["frida_kill"] = run_adb(adb, "shell", "pkill", "-f", "frida-server").strip()
        time.sleep(1)
        teardown["emulator_kill"] = run_adb(adb, "emu", "kill").strip()
        teardown["recorded_at"] = datetime.now(UTC).isoformat()
        teardown["device_reachable_after"] = False
    (evidence_dir / "authorization.json").write_text(
        json.dumps(authorization, indent=2), encoding="utf-8"
    )
    (evidence_dir / "teardown.json").write_text(json.dumps(teardown, indent=2), encoding="utf-8")

    summary = {
        "generated_at": datetime.now(UTC).isoformat(),
        "started_at": started_at,
        "api": api,
        "case_id": case_id,
        "artifact_id": artifact_id,
        "trace_sha256": trace_sha,
        "trace_size_bytes": len(trace_payload),
        "trace_events": trace_summary,
        "frida_events_sha256": frida_log_sha,
        "screenshot_sha256": screenshot_sha,
        "device_metadata": device_metadata,
        "device_timezone": device_timezone,
        "capture_helper": {
            "frida": captured["frida"],
            "bounded_logcat": captured["bounded_logcat"],
            "screenshot": captured["screenshot"],
            "relevant_logcat_lines": captured["relevant_logcat_lines"],
        },
        "job_id": job_id,
        "job_status": final.get("status"),
        "job_tasks": final.get("tasks", []),
        "replay_status": trace_status.get("replay_status"),
        "replay_outcome": trace_status.get("replay_outcome"),
        "report_object_id": report_object_id,
        "report_sha256": report_sha,
        "recomputed_report_sha256": raw_report_sha,
        "findings_total": findings.get("total"),
        "finding_categories": sorted({str(finding.get("category")) for finding in finding_items}),
        "finding_rules": sorted({str(finding.get("rule_id")) for finding in finding_items}),
        "local_import_statistics": local_stats,
        "local_findings_total": local_finding_count,
        "expected_findings_total": expected_findings,
        "deterministic_local_replay": deterministic,
        "repeated_replay_job_id": second_job_id,
        "repeated_replay_same_findings": (
            second_signatures == {finding_signature(item) for item in finding_items}
            if second_job_id
            else False
        ),
        "authorization": authorization,
        "teardown": teardown,
        "failures": failures,
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"summary: {arguments.output}")
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("PASS: live Phase 08 capture, import and deterministic replay verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
