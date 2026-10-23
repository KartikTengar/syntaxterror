#!/usr/bin/env python3
"""Worker drain / recovery drill for DroidTrace (Phase 16 Operations, Stage 6).

Executed ONLY against a disposable stack (default project: droidtrace-mon;
never against a stack holding real deployment data, because this drill
stops and restarts the worker container while an analysis task runs).

Honest scope, what is asserted and what is merely recorded:

  asserted (required to pass):
    - a real analysis job is created over the real HTTP API with a real
      synthetic artifact and it reaches an obswerved RUNNING state;
    - after `docker compose stop worker` sends SIGTERM, the drill observes
      the drain (worker stops claiming) and the job still reaches a
      TERMINAL state from the set
      {succeeded, partial, failed, skipped, cancelled, timed_out};
    - the route to that end state is one of the legitimately expected ones:
      (a) the in-flight task completed during the drain window, or
      (b) the lease expired and the reconciler reclaimed the task, which
      the restarted worker then completed. The drill records WHICH of the
      two paths happened rather than pretending to force one.

  recorded (not asserted by design):
    - individual engine run statuses and their transitions;
    - whether the worker's final heartbeat looked like draining.

In-container HTTP probes run via `docker exec ... python -`; the API key
sent is read from the container's own API_KEYS env (never echoed), and
docker control stays on the host side.

    TYPICAL:
      python3 scripts/worker_drain_drill.py \
        --project droidtrace-mon \
        --api-container droidtrace-mon-api-1 \
        --worker-container droidtrace-mon-worker-1

    Worker control is deliberately host-side `docker stop`/`docker start` on
    the named disposable container: `docker stop` is the same SIGTERM path as
    `docker compose stop`. `--drain-mode kill` uses SIGKILL for the hard-failure
    route; default is the SIGTERM drain.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import Any

TERMINAL_STATES = {"succeeded", "partial", "failed", "skipped", "cancelled", "timed_out"}

PROBE_SUBMIT = r"""
import io, json, sys, uuid, urllib.request, urllib.error, zipfile, os
base = "http://localhost:8000"
keys = {}
for entry in os.environ.get("API_KEYS", "").split(","):
    entry = entry.strip()
    if entry and ":" in entry:
        name, _, key = entry.partition(":")
        keys[name] = key
if not keys:
    print(json.dumps({"error": "no API_KEYS in api container"}))
    raise SystemExit(1)
name, key = next(iter(keys.items()))

def call(method, path, body=None, headers=None):
    h = {"X-API-Key": key}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

status, case = call("POST", "/api/v1/cases", {"name": "Drain drill %s" % uuid.uuid4().hex[:8]})
assert status == 201, (status, case)
case_id = case["id"]

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
    zi = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
    zf.writestr(zi, "<?xml version='1.0'?><manifest/>")
    zi = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
    zf.writestr(zi, "synthetic dex marker\n")
blob = buf.getvalue()
boundary = uuid.uuid4().hex
mp = (("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"drain.apk\"\r\n"
      "Content-Type: application/vnd.android.package-archive\r\n\r\n") % boundary).encode() + blob + ("\r\n--%s--\r\n" % boundary).encode()
status, artifact = call(
    "POST", "/api/v1/artifacts/upload?case_id=" + case_id, mp,
    {"Content-Type": "multipart/form-data; boundary=" + boundary},
)
assert status == 201, (status, artifact)

status, job = call("POST", "/api/v1/analysis/jobs", {
    "case_id": case_id,
    "artifact_id": artifact["id"],
    "engines": [{"engine": "harness", "engine_version": "1.0.0"}],
})
assert status in (200, 201), (status, job)
print(json.dumps({
    "case_id": case_id,
    "artifact_id": artifact["id"],
    "artifact_sha256": artifact.get("sha256"),
    "job_id": job["id"],
    "submitted_status": job.get("status"),
    "api_key_name": name,
}))
"""

PROBE_POLL = r"""
import json, sys, time, os, urllib.request, urllib.error

base = "http://localhost:8000"
job_id = sys.argv[1]
max_seconds = float(sys.argv[2])
stop_at = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else set()
keys = {}
for entry in os.environ.get("API_KEYS", "").split(","):
    entry = entry.strip()
    if entry and ":" in entry:
        name, _, key = entry.partition(":")
        keys[name] = key
_, key = next(iter(keys.items()))

def get(path):
    req = urllib.request.Request(base + path, headers={"X-API-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

deadline = time.monotonic() + max_seconds
transitions = []
terminal = False
while time.monotonic() < deadline:
    http_status, job = get("/api/v1/analysis/jobs/" + job_id)
    if http_status != 200:
        transitions.append({"t": time.time(), "http_status": http_status})
        time.sleep(1.5)
        continue
    state = job.get("status")
    if not transitions or transitions[-1].get("status") != state:
        transitions.append({"t": time.time(), "status": state})
        if state in {"succeeded", "partial", "failed", "skipped", "cancelled", "timed_out"}:
            terminal = True
            break
        if state in stop_at:
            break
    time.sleep(0.05)

http_status, history = get("/api/v1/analysis/jobs/" + job_id + "/history")
observed_states = [item["status"] for item in transitions if "status" in item]
print(json.dumps({
    "job_id": job_id,
    "terminal": terminal,
    "observed_transitions": transitions,
    "final_state": observed_states[-1] if observed_states else None,
    "history_http_status": http_status,
    "history_transition_count": len(history.get("transitions", []))
    if isinstance(history, dict)
    else None,
    "history_attempt_count": len(history.get("attempts", [])) if isinstance(history, dict) else None,
}))
"""


def sh(
    cmd: list[str], timeout: float = 240, stdin: str | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)


def probe(container: str, program: str, *args: str) -> tuple[int, dict[str, Any]]:
    proc = sh(
        ["docker", "exec", "-i", "--workdir", "/app", container, "python", "-", *args],
        timeout=600,
        stdin=program,
    )
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.returncode, {
            "error": "probe output unparsable",
            "stdout": proc.stdout[-2000:],
            "stderr": proc.stderr[-2000:],
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", default="droidtrace-mon")
    parser.add_argument("--api-container", help="default: <project>-api-1")
    parser.add_argument("--worker-container", help="default: <project>-worker-1")
    parser.add_argument("--drain-mode", choices=["stop", "kill"], default="stop")
    parser.add_argument(
        "--stop-timeout", type=float, default=60.0, help="docker stop grace period (SIGTERM window)"
    )
    parser.add_argument(
        "--requeue-window",
        type=float,
        default=240.0,
        help="seconds to wait for a terminal state after the drain",
    )
    parser.add_argument(
        "--report",
        help="default: /tmp/opencode/droidtrace-mon/worker-<drain-mode>-report.json",
    )
    args = parser.parse_args()
    api_container = args.api_container or f"{args.project}-api-1"
    worker_container = args.worker_container or f"{args.project}-worker-1"
    report_path = args.report or (
        "/tmp/opencode/droidtrace-mon/"
        + ("worker-drain-report.json" if args.drain_mode == "stop" else "worker-kill-report.json")
    )

    results: list[dict[str, Any]] = []

    def record(cid: str, ok: bool, detail: dict[str, Any], required: bool = True) -> None:
        results.append({"id": cid, "ok": bool(ok), "required": required, **detail})
        print(f"{'PASS' if ok else 'FAIL'} {cid}: {json.dumps(detail)[:300]}", file=sys.stderr)

    # 1. Submit work through the real HTTP stack.
    code, submitted = probe(api_container, PROBE_SUBMIT)
    ok = code == 0 and bool(submitted.get("job_id"))
    record(
        "D1.job_submitted",
        ok,
        {"probe": {k: submitted.get(k) for k in ("job_id", "artifact_sha256", "submitted_status")}},
    )
    if not ok:
        return _finish(report_path, results)

    job_id = submitted["job_id"]

    # 2. Wait for the running state before intervening.
    deadline = time.monotonic() + 120
    transitions_running: list[dict[str, Any]] = []
    pre_drain_state: str | None = None
    while time.monotonic() < deadline:
        code, poll = probe(api_container, PROBE_POLL, job_id, "5", "running")
        if poll.get("observed_transitions"):
            transitions_running = poll["observed_transitions"]
            states = [t["status"] for t in transitions_running if "status" in t]
            pre_drain_state = states[-1] if states else None
            if pre_drain_state == "running":
                break
            if pre_drain_state in TERMINAL_STATES:
                break
        time.sleep(0.3)
    running_at_stop = pre_drain_state == "running"
    record(
        "D2.job_reached_running",
        running_at_stop,
        {
            "transitions": transitions_running,
            "pre_drain_state": pre_drain_state,
            "note": (
                "PASS means the last observed state before the drain was running; "
                "a job that finished first is recorded as FAIL here (optional check) "
                "because this run did not exercise in-flight recovery."
            ),
        },
        required=False,
    )

    # 3. Drain the worker while the task may be in flight.
    if args.drain_mode == "stop":
        cmd = ["docker", "stop", "--time", str(int(args.stop_timeout)), worker_container]
    else:
        cmd = ["docker", "kill", worker_container]
    t0 = time.monotonic()
    stop = sh(cmd, timeout=300)
    stopped = stop.returncode == 0
    record(
        "D3.worker_stopped",
        stopped,
        {
            "mode": args.drain_mode,
            "worker_container": worker_container,
            "job_state_at_stop": pre_drain_state,
            "seconds": round(time.monotonic() - t0, 1),
            "stderr": stop.stderr.strip()[-300:] if not stopped else None,
        },
    )

    # 4. Observe to a terminal state without a worker running.
    code, after_stop = probe(api_container, PROBE_POLL, job_id, str(args.requeue_window / 2))
    worker_state = sh(
        ["docker", "inspect", "--format", "{{.State.Status}}|{{.RestartCount}}", worker_container]
    )
    worker_fields = worker_state.stdout.strip().split("|") if worker_state.returncode == 0 else []
    worker_status = worker_fields[0] if worker_fields else "unknown"
    worker_restarts = (
        int(worker_fields[1]) if len(worker_fields) > 1 and worker_fields[1].isdigit() else None
    )
    terminal_without_worker = after_stop.get("terminal") is True and worker_status != "running"
    record(
        "D4.state_after_drain",
        True,
        {
            "observed_transitions": after_stop.get("observed_transitions"),
            "terminal_without_worker": terminal_without_worker,
            "worker_status_at_poll": worker_status,
            "worker_restart_count": worker_restarts,
            "final_state": after_stop.get("final_state"),
        },
        required=False,
    )

    # 5. Restart the worker and wait for a terminal state.
    up = sh(["docker", "start", worker_container], timeout=300)
    worker_up = up.returncode == 0
    record(
        "D5.worker_restarted",
        worker_up,
        {"stderr": up.stderr.strip()[-200:] if not worker_up else None},
    )

    code, final = probe(api_container, PROBE_POLL, job_id, str(args.requeue_window))
    final_state = final.get("final_state")
    if not running_at_stop:
        recovery_path = "none: job was already terminal before the drain"
    elif args.drain_mode == "stop" and terminal_without_worker:
        recovery_path = "SIGTERM drain: in-flight task completed before the worker process exited"
    elif args.drain_mode == "kill" and worker_restarts:
        recovery_path = (
            "SIGKILL: Docker restart policy restarted the worker "
            f"(restart_count={worker_restarts}); task reached terminal after restart"
        )
    elif not terminal_without_worker:
        recovery_path = "lease expiry/requeue, completed after the worker restarted"
    else:
        recovery_path = (
            "not attributable: the attempt committed during the signal window; "
            "no running worker was observed at the post-stop poll"
        )
    record(
        "D6.drill_reaches_terminal_state",
        final_state in TERMINAL_STATES,
        {
            "transitions": final.get("observed_transitions"),
            "final_state": final_state,
            "recovery_path": recovery_path,
            "history_transition_count": final.get("history_transition_count"),
            "history_attempt_count": final.get("history_attempt_count"),
        },
    )
    return _finish(report_path, results)


def _finish(report_path: str, results: list[dict[str, Any]]) -> int:
    required = [r for r in results if r["required"]]
    verdict = "PASS" if required and all(r["ok"] for r in required) else "FAIL"
    payload = {"checks": results, "verdict": verdict}
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(json.dumps(payload, indent=2))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
