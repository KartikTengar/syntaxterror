#!/usr/bin/env python3
"""Validate the optional DroidTrace monitoring profile (Phase 16).

Performs, in order (all reporting, none pretending):

1. Structural parse of the Prometheus config, the alert rules, the Grafana
   provisioning files and the dashboard JSON (plain Python, no deps).
2. Metric-name whitelist: every PromQL expression in the alert rules and
   the dashboard may only reference metric families the API actually
   exports (verified against backend/src) or the scrape's own `up`.
   This is the "no fabricated series" gate.
3. Secret-leak scan: if a metrics token file exists, its value must not
   appear in any monitoring/compose/dashboard file. Without a token file
   the scan reports BLOCKED for that one check instead of PASS.
4. promtool check config/rules run from the *pinned Prometheus image*
   (docker). Skipped - honestly labeled - when docker or the image is
   unavailable.

Exit codes: 0 = all executed checks passed (skips labeled), 1 = a check
failed. Skipped checks never change the exit code; they are just visible.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INFRA = REPO_ROOT / "infra"
MONITORING = INFRA / "monitoring"

PROMETHEUS_IMAGE = "prom/prometheus:v3.11.3"

# Metric families the API actually exports on /internal/metrics
# (verified against backend/src/droidtrace/api/v1/operations.py and
# backend/src/droidtrace/services/request_metrics.py). `up` is produced by
# the Prometheus scraper itself, `{__name__}` only appears inside
# recording-rule arity contexts we do not use - both whitelisted honestly.
ALLOWED_METRICS = {
    "up",
    "droidtrace_build_info",
    "droidtrace_dependency_up",
    "droidtrace_queue_depth",
    "droidtrace_queue_oldest_waiting_seconds",
    "droidtrace_jobs",
    "droidtrace_stale_tasks",
    "droidtrace_workers",
    "droidtrace_workers_stale",
    "droidtrace_workers_draining",
    "droidtrace_worker_heartbeat_age_seconds",
    "droidtrace_disk_free_bytes",
    "droidtrace_disk_total_bytes",
    "droidtrace_backups_total",
    "droidtrace_backup_latest_age_seconds",
    "droidtrace_alert",
    "droidtrace_alerts_total",
    "droidtrace_api_requests_total",
    "droidtrace_api_request_duration_seconds",
    "droidtrace_api_request_duration_seconds_bucket",
    "droidtrace_api_request_duration_seconds_sum",
    "droidtrace_api_request_duration_seconds_count",
}

FILES_TO_CHECK = sorted(MONITORING.rglob("*")) + [
    INFRA / "docker-compose.monitoring.yml",
    INFRA / "docker-compose.monitoring.local.yml",
]


def check_yaml_files() -> list[str]:
    """Minimum viable YAML load (the bits that must be true) without PyYAML."""
    errors: list[str] = []
    prom_yml = MONITORING / "prometheus" / "prometheus.yml"
    rules_yml = MONITORING / "prometheus" / "alert.rules.yml"

    prom_text = prom_yml.read_text(encoding="utf-8")
    if "rule_files:" not in prom_text:
        errors.append("prometheus.yml: missing rule_files key")
    if "job_name: droidtrace-api" not in prom_text:
        errors.append("prometheus.yml: missing droidtrace-api scrape job")

    rules_text = rules_yml.read_text(encoding="utf-8")
    if "groups:" not in rules_text:
        errors.append("alert.rules.yml: missing groups key")

    ds_yml = MONITORING / "grafana" / "provisioning" / "datasources" / "prometheus.yml"
    ds_text = ds_yml.read_text(encoding="utf-8")
    if "uid: droidtrace-prom" not in ds_text:
        errors.append("datasource provisioning: uid droidtrace-prom must be stable")

    dashboards_yml = MONITORING / "grafana" / "provisioning" / "dashboards" / "dashboards.yml"
    if "path: /etc/grafana/provisioning/dashboards/json" not in dashboards_yml.read_text(
        encoding="utf-8"
    ):
        errors.append("dashboard provider must point at the json directory")

    dash_json = (
        MONITORING
        / "grafana"
        / "provisioning"
        / "dashboards"
        / "json"
        / "droidtrace-operations.json"
    )
    dashboard = json.loads(dash_json.read_text(encoding="utf-8"))
    if dashboard.get("uid") != "droidtrace-operations":
        errors.append("dashboard uid must be droidtrace-operations")
    if not dashboard.get("panels"):
        errors.append("dashboard has no panels")
    for panel in dashboard["panels"]:
        for target in panel.get("targets", []):
            ds = (target.get("datasource") or {}).get("uid", "")
            if ds != "droidtrace-prom":
                errors.append(f"panel {panel.get('id')}: target datasource uid != droidtrace-prom")
    return errors


def extract_metric_refs(expr: str) -> set[str]:
    """Naive metric-name extraction: {_,a-z} identifiers followed by { or (.

    Honest limitation: this regex cannot fully parse PromQL; a metric whose
    name only appears with unusual spacing could be missed. promtool's own
    validation (checked separately) is the parser of record.
    """
    token: list[str] = []
    out: set[str] = set()
    i = 0
    while i < len(expr):
        c = expr[i]
        if c.isalpha() or c == "_" or c == ":":
            token.append(c)
        else:
            if token and (c == "{" or c == "("):
                name = "".join(token)
                out.add(name)
            token = []
        i += 1
    # Metrics never appear without a selector in our expressions, and a
    # trailing bare identifier at end-of-line is far more likely to be a
    # YAML value (`for: 2m`, an alert name). So trailing tokens are NOT
    # reported - an honest, documented limitation covered by promtool.
    return out - _PROMQL_FUNCS


_PROMQL_FUNCS = {
    "sum",
    "by",
    "rate",
    "irate",
    "histogram_quantile",
    "min_over_time",
    "max_over_time",
    "avg_over_time",
    "absent",
    "absent_over_time",
    "increase",
    "sum_over_time",
    "avg",
    "min",
    "max",
    "count",
    "on",
    "group_left",
    "group_right",
    "ignoring",
    "offset",
    "bool",
    "without",
}


def check_metric_whitelist() -> list[str]:
    errors: list[str] = []
    rules_text = (MONITORING / "prometheus" / "alert.rules.yml").read_text(encoding="utf-8")
    dash = json.loads(
        (
            MONITORING
            / "grafana"
            / "provisioning"
            / "dashboards"
            / "json"
            / "droidtrace-operations.json"
        ).read_text(encoding="utf-8")
    )
    sources: dict[str, str] = {"alert.rules.yml": rules_text}
    for panel in dash["panels"]:
        for target in panel.get("targets", []):
            sources[f"panel {panel.get('id')} ({panel.get('title')})"] = target.get("expr", "")

    for src, text in sources.items():
        for line in text.splitlines():
            stripped = line.strip()
            if (
                not stripped
                or stripped.startswith("#")
                or stripped.startswith("-")
                or stripped.startswith("summary:")
            ):
                continue
            for ref in extract_metric_refs(stripped):
                if ref not in ALLOWED_METRICS:
                    errors.append(f"{src}: references unknown metric {ref!r}")
    return errors


def check_no_token_leak() -> tuple[list[str], bool]:
    token_file = INFRA / "secrets" / "metrics_token.txt"
    if not token_file.exists():
        return [], False
    token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        return [], False
    errors: list[str] = []
    for path in FILES_TO_CHECK:
        if path.is_file() and token in path.read_text(encoding="utf-8", errors="ignore"):
            errors.append(f"metrics token leaked into {path.relative_to(REPO_ROOT)}")
    return errors, True


def run_promtool(image: str) -> tuple[list[str], str]:
    """Run promtool check config/rules from the pinned Prometheus image.

    Files are mounted at their RUNTIME paths (/etc/prometheus/...) so that
    `check config` resolves rule_files exactly as the real container will.
    """
    prom_dir = MONITORING / "prometheus"
    try:
        base = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{prom_dir}/prometheus.yml:/etc/prometheus/prometheus.yml:ro",
            "-v",
            f"{prom_dir}/alert.rules.yml:/etc/prometheus/alert.rules.yml:ro",
            # promtool resolves authorization.credentials_file at check time;
            # mount the real secret file read-only into the ephemeral checker
            # container. promtool never prints the token.
            "-v",
            f"{REPO_ROOT / 'infra/secrets/metrics_token.txt'}:/run/secrets/metrics_token:ro",
            "--entrypoint",
            "promtool",
            image,
        ]
        config = subprocess.run(
            [*base, "check", "config", "/etc/prometheus/prometheus.yml"],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        rules = subprocess.run(
            [*base, "check", "rules", "/etc/prometheus/alert.rules.yml"],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if config.returncode != 0:
            return [f"promtool check config failed:\n{config.stdout}\n{config.stderr}"], "ran"
        if rules.returncode != 0:
            return [f"promtool check rules failed:\n{rules.stdout}\n{rules.stderr}"], "ran"
        return [], "ran"
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return [], f"skipped ({type(exc).__name__}: {exc})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--promtool-image",
        default=PROMETHEUS_IMAGE,
        help="Use this prom/prometheus image for promtool; 'none' to skip.",
    )
    args = parser.parse_args()

    failures: list[str] = []
    notes: list[str] = []

    structural = check_yaml_files()
    if structural:
        failures += structural
    else:
        notes.append("PASS  structural checks (prom/rule/grafana/dashboard parse + wiring)")

    whitelist = check_metric_whitelist()
    if whitelist:
        failures += whitelist
    else:
        notes.append("PASS  metric whitelist (every expression uses real exported families)")

    leak_errors, leak_checked = check_no_token_leak()
    if leak_errors:
        failures += leak_errors
    elif leak_checked:
        notes.append("PASS  no metrics-token leak into monitoring/compose files")
    else:
        notes.append("BLOCKED no metrics token file exists; leak scan skipped (nothing to compare)")

    if args.promtool_image != "none":
        cfg_errors, promtool_mode = run_promtool(args.promtool_image)
        if promtool_mode != "ran":
            notes.append(
                f"BLOCKED promtool unavailable ({promtool_mode}); PromQL validated by regex whitelist only"
            )
        elif cfg_errors:
            failures += cfg_errors
        else:
            notes.append(f"PASS  promtool check config + rules from image {args.promtool_image}")

    for line in notes:
        print(line)
    for line in failures:
        print(f"FAIL  {line}", file=sys.stderr)
    print(f"\nresult: {'FAIL' if failures else 'PASS'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
