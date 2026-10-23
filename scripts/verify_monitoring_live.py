#!/usr/bin/env python3
"""Live verification of the running DroidTrace monitoring profile.

Run AFTER a monitoring stack is up (typically the disposable drill stack
with the loopback-only ports). Produces machine-readable evidence for the
Phase 16 report; exit 0 iff every required check passed.

Host-side (loopback) checks:
  P1 Prometheus /-/healthy answers.
  P2 Prometheus has exactly one configured droidtrace-api target and it is
     scraped successfully (validates the bearer-credential mechanism end
     to end - a wrong token shows up here as an unhealthy target).
  P3 droidtrace_build_info is queryable with a real value (a fabricated
     series would be worse than no data; this proves a real time series
     traveled from the API into Prometheus).
  P4 Grafana /api/health answers.
  P5 Grafana refuses an UNAUTHENTICATED dashboard read with 401 (auth is
     actually enforced, not only configured).
  P6 Grafana serves the provisioned dashboard by uid (fetches
     droidtrace-operations via basic auth against the deployment env).
  P7 Grafana's datasource uid droidtrace-prom exists, default, pointing at
     the Compose-internal Prometheus.
  P8 Grafana's datasource proxy returns a real frame for
     droidtrace_build_info (proves dashboard panels can render real data;
     the UI itself is NOT verified visually - no browser in this run).

In-container checks (via docker exec when --api-container is given, or locally
when --api-url is given and this script itself runs inside a container on the
monitoring network):
  C1 GET /internal/metrics with NO token from inside -> 401.
  C2 GET /internal/metrics with a WRONG token from inside -> 401.
  C3 GET /internal/metrics reading the mounted token file from inside ->
     200 with at least one droidtrace_ family.

No secret value is ever printed: the token is read from the container's
own secret mount; the Grafana password comes from a --env-file that this
script reads without echoing.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

RESULTS: list[dict[str, Any]] = []


def record(check_id: str, ok: bool, detail: dict[str, Any], *, required: bool = True) -> None:
    RESULTS.append({"id": check_id, "ok": bool(ok), "required": required, **detail})
    print(
        f"{'PASS' if ok else 'FAIL'}  {check_id}: {json.dumps(detail, sort_keys=True)[:400]}",
        file=sys.stderr,
    )


def fetch(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=body)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def basic(value: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(value.encode()).decode()}


def dbdecode(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def docker_exec_python(container: str, program: str) -> tuple[int, Any]:
    proc = subprocess.run(
        ["docker", "exec", "-i", "--workdir", "/app", container, "python", "-"],
        input=program.encode(),
        capture_output=True,
        timeout=120,
    )
    return proc.returncode, dbdecode(proc.stdout)


def local_python(program: str, env_extra: dict[str, str]) -> tuple[int, Any]:
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, "-"],
        input=program.encode(),
        capture_output=True,
        timeout=120,
        env=env,
    )
    return proc.returncode, dbdecode(proc.stdout)


IN_CONTAINER_PROBE = r"""
import json, sys, urllib.request, urllib.error, os
base = os.environ.get("DROIDTRACE_PROBE_BASE", "http://localhost:8000")
token_path = os.environ.get("DROIDTRACE_PROBE_TOKEN", "/run/secrets/metrics_token")
out = {}
# C1: no token
try:
    urllib.request.urlopen(base + "/internal/metrics", timeout=20)
    out["no_token_status"] = 200
except urllib.error.HTTPError as e:
    out["no_token_status"] = e.code
# C2: wrong bearer token
req = urllib.request.Request(base + "/internal/metrics", headers={"Authorization": "Bearer definitely-not-the-token" + str(len(out))})
try:
    urllib.request.urlopen(req, timeout=20)
    out["wrong_token_status"] = 200
except urllib.error.HTTPError as e:
    out["wrong_token_status"] = e.code
# C3: the mounted secret, exactly as prometheus would read it
try:
    token = open(token_path).read().strip()
    req = urllib.request.Request(base + "/internal/metrics", headers={"Authorization": "Bearer " + token})
    resp = urllib.request.urlopen(req, timeout=30)
    body = resp.read().decode()
    out["token_status"] = resp.status
    out["families"] = sorted({line.split("{")[0] for line in body.splitlines()
                              if line and not line.startswith("#")})
except urllib.error.HTTPError as e:
    out["token_status"] = e.code
    out["families"] = []
print(json.dumps(out))
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prometheus-url", default="http://127.0.0.1:9091")
    parser.add_argument("--grafana-url", default="http://127.0.0.1:3001")
    parser.add_argument("--env-file", help="deployment env file with GRAFANA_ADMIN_USER/_PASSWORD")
    parser.add_argument(
        "--api-container", help="docker container name of the API for in-container probes"
    )
    parser.add_argument(
        "--api-url",
        help="probe this API base URL from the CURRENT process (run inside the monitoring network)",
    )
    args = parser.parse_args()

    # P1
    status, _ = fetch(f"{args.prometheus_url}/-/healthy")
    record("P1.prometheus_healthy", status == 200, {"status": status})

    # P2: target summary through the loopback UI port
    status, raw = fetch(f"{args.prometheus_url}/api/v1/targets?state=active")
    targets = ((dbdecode(raw) or {}).get("data") or {}).get("activeTargets") or []
    api_targets = [t for t in targets if t.get("labels", {}).get("job") == "droidtrace-api"]
    ok = status == 200 and len(api_targets) == 1 and api_targets[0].get("health") == "up"
    record(
        "P2.prometheus_target_up",
        ok,
        {
            "status": status,
            "target_count": len(api_targets),
            "health": api_targets[0].get("health") if api_targets else None,
            "last_error": api_targets[0].get("lastError") if api_targets else None,
        },
    )

    # P3: real series round-trip
    status, raw = fetch(
        f"{args.prometheus_url}/api/v1/query?query=" + urllib.request.quote("droidtrace_build_info")
    )
    result = ((dbdecode(raw) or {}).get("data") or {}).get("result") or []
    values = [r for r in result if r.get("value")]
    record(
        "P3.build_info_series",
        len(values) >= 1,
        {
            "status": status,
            "series": len(values),
            "labels": values[0]["metric"] if values else None,
            "value": values[0]["value"] if values else None,
        },
    )

    # P4
    status, _ = fetch(f"{args.grafana_url}/api/health")
    record("P4.grafana_healthy", status == 200, {"status": status})

    # Grafana credentials from the deployment env (never echoed). Environment
    # variables win only when present; --env-file then fills them in.
    user = os.environ.get("GRAFANA_ADMIN_USER") or "admin"
    password = os.environ.get("GRAFANA_ADMIN_PASSWORD") or ""
    if args.env_file:
        for line in open(args.env_file, encoding="utf-8"):
            if line.startswith("GRAFANA_ADMIN_USER="):
                user = line.split("=", 1)[1].strip()
            elif line.startswith("GRAFANA_ADMIN_PASSWORD="):
                password = line.split("=", 1)[1].strip()
    auth = basic(f"{user}:{password}" if password else user)

    # P5: dashboards locked down without credentials
    status, _ = fetch(f"{args.grafana_url}/api/dashboards/uid/droidtrace-operations")
    record("P5.grafana_requires_auth", status == 401, {"status": status})

    # P6: provisioned dashboard fetchable with credentials
    status, raw = fetch(
        f"{args.grafana_url}/api/dashboards/uid/droidtrace-operations", headers=auth
    )
    board = dbdecode(raw) or {}
    ok = (
        status == 200
        and (board.get("dashboard", {}).get("uid")) == "droidtrace-operations"
        and len(board.get("dashboard", {}).get("panels") or []) >= 1
    )
    record(
        "P6.dashboard_provisioned",
        ok,
        {
            "status": status,
            "uid": board.get("dashboard", {}).get("uid"),
            "panel_count": len(board.get("dashboard", {}).get("panels") or []),
            "title": board.get("dashboard", {}).get("title"),
        },
    )

    # P7: datasource wiring
    status, raw = fetch(f"{args.grafana_url}/api/datasources/uid/droidtrace-prom", headers=auth)
    ds = dbdecode(raw) or {}
    ok = (
        status == 200
        and ds.get("type") == "prometheus"
        and "prometheus:9090" in str(ds.get("url") or "")
        and ds.get("isDefault") is True
    )
    record(
        "P7.datasource_wired",
        ok,
        {
            "status": status,
            "type": ds.get("type"),
            "url": ds.get("url"),
            "isDefault": ds.get("isDefault"),
        },
    )

    # P8: datasource proxy returns a REAL frame (dashboard panels can render)
    # grafana basic auth also works for /api/ds/query
    payload = {
        "queries": [
            {
                "datasource": {"type": "prometheus", "uid": "droidtrace-prom"},
                "expr": "droidtrace_build_info",
                "instant": True,
                "refId": "A",
            }
        ],
        "from": "now-15m",
        "to": "now",
    }
    req_headers = {**auth, "Content-Type": "application/json"}
    status, raw = fetch(
        f"{args.grafana_url}/api/ds/query",
        headers=req_headers,
        method="POST",
        body=json.dumps(payload).encode(),
    )
    body = dbdecode(raw) or {}
    frames = body.get("results", {}).get("A", {}).get("frames", []) or []
    has_value = any(f.get("data", {}).get("values") and any(f["data"]["values"]) for f in frames)
    record(
        "P8.datasource_query_real_data",
        status == 200 and has_value,
        {"status": status, "frames": len(frames), "frame_has_values": has_value},
    )

    # C1-C3 from inside the API container (where the token file exists), either
    # via docker exec from the host or locally when this script itself runs in
    # a container attached to the monitoring network (--api-url).
    probe: Any = None
    code = 0
    probe_mode: str | None = None
    if args.api_container:
        probe_mode = f"docker-exec:{args.api_container}"
        code, probe = docker_exec_python(args.api_container, IN_CONTAINER_PROBE)
    elif args.api_url:
        probe_mode = "local-network"
        code, probe = local_python(IN_CONTAINER_PROBE, {"DROIDTRACE_PROBE_BASE": args.api_url})
    if probe_mode is not None:
        if probe and isinstance(probe, dict):
            record(
                "C1.internal_metrics_requires_token",
                probe.get("no_token_status") == 401,
                {"status": probe.get("no_token_status"), "probe_mode": probe_mode},
                required=True,
            )
            record(
                "C2.internal_metrics_wrong_token",
                probe.get("wrong_token_status") == 401,
                {"status": probe.get("wrong_token_status"), "probe_mode": probe_mode},
                required=True,
            )
            families = probe.get("families") or []
            record(
                "C3.internal_metrics_with_mounted_token",
                probe.get("token_status") == 200 and len(families) >= 5,
                {
                    "status": probe.get("token_status"),
                    "family_count": len(families),
                    "families": families[:24],
                    "probe_mode": probe_mode,
                },
            )
        else:
            record(
                "C.docker_probe",
                False,
                {"exit_code": code, "probe_mode": probe_mode, "note": "container probe failed"},
                required=True,
            )

    required = [r for r in RESULTS if r["required"]]
    verdict = (
        "PASS"
        if required and all(r["ok"] for r in required)
        else ("FAIL" if required else "BLOCKED(no required checks ran)")
    )
    print(
        json.dumps(
            {
                "finished_at": subprocess.run(
                    ["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True
                ).stdout.strip(),
                "checks": RESULTS,
                "verdict": verdict,
            },
            indent=2,
        )
    )
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
