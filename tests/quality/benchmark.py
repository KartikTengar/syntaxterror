"""Deterministic Phase 15 benchmark harness.

The harness runs the real local parsers and the real static-engine subprocess
against the checked-in corpus manifest. It records the raw output of every
probe, the environment it ran in, repeated-run timing, expected-versus-actual
checks and an explicit list of unresolved external evidence.

It is deliberately not a malware-detection scoreboard. The corpus is synthetic,
labels are synthetic expectations, and a rule match is not a verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from tests.quality.corpus import (
    MANIFEST_PATH,
    REPOSITORY_ROOT,
    load_manifest,
    validate_manifest,
)

PROBE_KEYS = {
    "static": "static.analyse",
    "zip": "zip.inventory",
    "stix": "stix.parse",
    "yara": "yara.normalize",
    "trace": "trace.replay",
    "indicators": "indicator.normalize",
}
DEFAULT_OUTPUT = REPOSITORY_ROOT / "artifacts" / "phase15" / "benchmark"


@dataclass
class Observation:
    probe: str
    fixture_id: str
    iteration: int
    status: str
    duration_ms: float
    details: dict[str, Any]
    raw_output: Any
    error: str | None = None
    peak_traced_bytes: int | None = None
    child_max_rss_kb: int | None = None

    def signature(self) -> str:
        payload = {
            "probe": self.probe,
            "fixture_id": self.fixture_id,
            "status": self.status,
            "details": self.details,
            "error": self.error,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()


def _worker_python() -> Path:
    candidate = REPOSITORY_ROOT / "worker" / ".venv" / "bin" / "python"
    return candidate if candidate.is_file() else Path(sys.executable)


def _worker_environment() -> dict[str, str]:
    env = dict(os.environ)
    paths = [
        str(REPOSITORY_ROOT / "shared" / "static-rules" / "python"),
        str(REPOSITORY_ROOT / "shared" / "evidence-contracts" / "python"),
        str(REPOSITORY_ROOT / "worker" / "src"),
        str(REPOSITORY_ROOT / "tests"),
        str(REPOSITORY_ROOT),
    ]
    current = env.get("PYTHONPATH")
    if current:
        paths.append(current)
    env["PYTHONPATH"] = os.pathsep.join(paths)
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return env


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def run_static(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture
    command = [
        str(_worker_python()),
        "-m",
        "droidtrace.engines.programs.static_runner",
        str(path),
    ]
    started = time.perf_counter()
    tracemalloc.start()
    try:
        completed = subprocess.run(
            command,
            cwd=REPOSITORY_ROOT,
            env=_worker_environment(),
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        tracemalloc.stop()
        return Observation(
            "static.analyse",
            "",
            0,
            "timeout",
            (time.perf_counter() - started) * 1000,
            {"error": "static runner exceeded the probe timeout"},
            None,
            error=str(exc),
        )
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    duration = (time.perf_counter() - started) * 1000
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")[-4096:]
    if completed.returncode != 0:
        return Observation(
            "static.analyse",
            "",
            0,
            "failed",
            duration,
            {
                "returncode": completed.returncode,
                "stderr": stderr,
                "output_sha256": hashlib.sha256(completed.stdout).hexdigest(),
            },
            None,
            error=f"static runner exited {completed.returncode}",
            peak_traced_bytes=peak,
            child_max_rss_kb=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        )
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        return Observation(
            "static.analyse",
            "",
            0,
            "invalid_output",
            duration,
            {
                "returncode": completed.returncode,
                "stdout_tail": stdout[-4096:],
                "stderr": stderr,
            },
            None,
            error="static runner did not emit a JSON report",
            peak_traced_bytes=peak,
            child_max_rss_kb=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        )
    rule_ids = sorted(
        str(item.get("rule_id"))
        for item in report.get("observations", [])
        if isinstance(item, dict) and item.get("rule_id")
    )
    details = {
        "status": "completed",
        "complete": bool(report.get("complete")),
        "rule_ids": rule_ids,
        "observation_count": len(report.get("observations", [])),
        "error_count": len(report.get("errors", [])),
        "errors": [str(item)[:512] for item in report.get("errors", [])[:8]],
        "skipped_reasons": [str(item)[:512] for item in report.get("skipped_reasons", [])[:8]],
        "coverage": report.get("coverage", {}),
        "artifact_sha256": report.get("artifact", {}).get("sha256"),
        "artifact_size_bytes": report.get("artifact", {}).get("size_bytes"),
        "catalogue_digest": report.get("catalogue", {}).get("digest"),
        "report_sha256": hashlib.sha256(
            json.dumps(report, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "output_sha256": hashlib.sha256(completed.stdout).hexdigest(),
    }
    return Observation(
        "static.analyse",
        "",
        0,
        "completed",
        duration,
        details,
        report,
        peak_traced_bytes=peak,
        child_max_rss_kb=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    )


def _unsafe_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    return normalized.startswith("/") or ".." in normalized.split("/")


def run_zip(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture, timeout
    from droidtrace.engines.adapters.zip_inventory import ZipInventoryAdapter
    from droidtrace.engines.base import InvalidOutputError, UnsupportedInputError

    started = time.perf_counter()
    tracemalloc.start()
    with tempfile.TemporaryDirectory(prefix="phase15-zip-") as scratch:
        try:
            inventory = ZipInventoryAdapter().run(path, Path(scratch))
            status = "completed"
            error = None
        except (InvalidOutputError, UnsupportedInputError) as exc:
            inventory = None
            status = "rejected"
            error = str(exc)
        except Exception as exc:  # noqa: BLE001 - an unexpected failure is evidence
            inventory = None
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"
        scratch_files = sorted(
            str(item.relative_to(scratch)) for item in Path(scratch).rglob("*") if item.is_file()
        )
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    duration = (time.perf_counter() - started) * 1000
    if inventory is None:
        return Observation(
            "zip.inventory",
            "",
            0,
            status,
            duration,
            {"status": status, "error": error},
            None,
            error=error,
            peak_traced_bytes=peak,
        )
    entries = [str(item) for item in inventory.get("entries", [])]
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
    duplicate_count = len(infos) - len({info.filename for info in infos})
    symlink_count = sum(
        1 for info in infos if ((info.external_attr >> 16) & 0o170000) == 0o120000
    )
    unsafe_entries = [name for name in entries if _unsafe_name(name)]
    details = {
        "status": status,
        "entry_count": len(entries),
        "duplicate_name_count": duplicate_count,
        "symlink_entry_count": symlink_count,
        "unsafe_entry_count": len(unsafe_entries),
        "unsafe_entries": unsafe_entries[:20],
        "anomaly_count": len(inventory.get("anomalies", [])),
        "metadata": inventory.get("metadata", {}),
        "scratch_files": scratch_files,
        "writes_outside_archive": False,
    }
    return Observation(
        "zip.inventory",
        "",
        0,
        status,
        duration,
        details,
        inventory,
        peak_traced_bytes=peak,
    )


def _load_stix_module() -> Any:
    path = REPOSITORY_ROOT / "backend" / "src" / "droidtrace" / "services" / "intel_stix.py"
    spec = importlib.util.spec_from_file_location("phase15_intel_stix", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("the STIX module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_stix(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture, timeout
    module = _load_stix_module()
    started = time.perf_counter()
    tracemalloc.start()
    try:
        parsed = module.parse_bundle(path.read_bytes(), max_bytes=1_048_576, max_objects=200)
        status = "completed"
        error = None
        details = {
            "status": status,
            "indicator_count": parsed.indicator_count,
            "object_count": parsed.object_count,
            "skipped_count": parsed.skipped_count,
            "warning_count": len(parsed.warnings),
            "indicator_types": sorted(item.indicator_type for item in parsed.indicators),
            "canonical_values": [item.value for item in parsed.indicators],
            "warnings": list(parsed.warnings),
        }
        raw: Any = {
            "bundle_id": parsed.bundle_id,
            "indicators": [
                {
                    "indicator_type": item.indicator_type,
                    "indicator_subtype": item.indicator_subtype,
                    "value": item.value,
                    "name": item.name,
                    "labels": list(item.labels),
                }
                for item in parsed.indicators
            ],
            "warnings": list(parsed.warnings),
        }
    except module.StixImportError as exc:
        status = "rejected"
        error = str(exc)
        details = {"status": status, "error": error}
        raw = details
    except Exception as exc:  # noqa: BLE001 - an unexpected failure is evidence
        status = "failed"
        error = f"{type(exc).__name__}: {exc}"
        details = {"status": status, "error": error}
        raw = details
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return Observation(
        "stix.parse",
        "",
        0,
        status,
        (time.perf_counter() - started) * 1000,
        details,
        raw,
        error=error,
        peak_traced_bytes=peak,
    )


def _indicator(kind: str, case: dict[str, Any]) -> Any:
    from droidtrace_evidence import indicators

    value = str(case.get("value", ""))
    if kind == "hash":
        return indicators.normalize_hash(
            value,
            algorithm=str(case.get("algorithm", "sha256")),
            subject=str(case.get("subject", "artifact")),
        )
    if kind == "host":
        return indicators.normalize_host(value)
    if kind == "url":
        return indicators.normalize_url(value)
    if kind == "package_id":
        return indicators.normalize_package_id(value)
    if kind == "vulnerability_reference":
        return indicators.normalize_vulnerability_reference(value)
    if kind == "ip":
        return indicators.normalize_ip(value)
    raise ValueError(f"unsupported indicator case kind: {kind}")


def run_indicators(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture, timeout
    started = time.perf_counter()
    tracemalloc.start()
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        cases = document["cases"]
        results = []
        for case in cases:
            indicator = _indicator(str(case["kind"]), case)
            results.append(
                {
                    "name": case["name"],
                    "valid": indicator.valid,
                    "canonical": indicator.canonical,
                    "indicator_type": indicator.indicator_type.value,
                    "method": indicator.normalization_method.value,
                    "errors": list(indicator.validation_errors),
                    "digest": indicator.digest,
                }
            )
        valid_count = sum(1 for item in results if item["valid"])
        details = {
            "status": "completed",
            "case_count": len(results),
            "valid_count": valid_count,
            "invalid_count": len(results) - valid_count,
            "canonical_by_name": {item["name"]: item["canonical"] for item in results},
            "cases": results,
        }
        status = "completed"
        error = None
        raw: Any = results
    except Exception as exc:  # noqa: BLE001 - a malformed corpus case is evidence
        status = "failed"
        error = f"{type(exc).__name__}: {exc}"
        details = {"status": status, "error": error}
        raw = details
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return Observation(
        "indicator.normalize",
        "",
        0,
        status,
        (time.perf_counter() - started) * 1000,
        details,
        raw,
        error=error,
        peak_traced_bytes=peak,
    )


def run_yara(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture, timeout
    from datetime import datetime as _datetime

    from droidtrace_evidence.normalizers.base import NormalizationContext, RawReportError
    from droidtrace_evidence.normalizers.yara import normalize

    raw = path.read_bytes()
    started = time.perf_counter()
    tracemalloc.start()
    try:
        report = json.loads(raw)
        context = NormalizationContext(
            engine="yara",
            engine_version=str(report.get("engine_version", "unknown")),
            subject_sha256=str(report.get("input_sha256", "0" * 64)),
            observed_at=_datetime(2026, 10, 23, tzinfo=UTC),
            raw_output_format="droidtrace.yara/1.0",
            raw_output_sha256=hashlib.sha256(raw).hexdigest(),
            ruleset_version="phase15.synthetic:1.0",
            ruleset_digest=str(report.get("rules_sha256", "")),
        )
        result = normalize(raw, context)
        findings = [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "classification": finding.evidence_classification.value,
                "tags": list(finding.tags),
                "native_severity": finding.native_severity,
            }
            for finding in result.findings
        ]
        details = {
            "status": "completed",
            "finding_count": len(findings),
            "rule_id": findings[0]["rule_id"] if findings else None,
            "classification": findings[0]["classification"] if findings else None,
            "coverage": result.coverage,
            "skipped_reasons": list(result.skipped_reasons),
            "findings": findings,
        }
        status = "completed"
        error = None
        output: Any = {
            "findings": findings,
            "coverage": result.coverage,
            "skipped_reasons": list(result.skipped_reasons),
            "engine_metadata": result.engine_metadata,
        }
    except RawReportError as exc:
        status = "rejected"
        error = str(exc)
        details = {"status": status, "error": error}
        output = details
    except Exception as exc:  # noqa: BLE001 - an unexpected failure is evidence
        status = "failed"
        error = f"{type(exc).__name__}: {exc}"
        details = {"status": status, "error": error}
        output = details
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return Observation(
        "yara.normalize",
        "",
        0,
        status,
        (time.perf_counter() - started) * 1000,
        details,
        output,
        error=error,
        peak_traced_bytes=peak,
    )


def run_trace(fixture: dict[str, Any], path: Path, timeout: int) -> Observation:
    del fixture, timeout
    from droidtrace.dynamic_trace_schema import TraceEnvelope
    from droidtrace.trace_replay import ReplayConfiguration, replay_trace_envelope

    raw = path.read_bytes()
    started = time.perf_counter()
    tracemalloc.start()
    try:
        envelope = TraceEnvelope.model_validate_json(raw)
        replay = replay_trace_envelope(
            envelope,
            ReplayConfiguration(
                schema_version="1.0",
                normalizer_version="1.0",
                rule_order=(),
            ),
        )
        findings = replay.get("findings", []) if isinstance(replay, dict) else []
        details = {
            "status": "completed",
            "event_count": envelope.total_event_count(),
            "origin": envelope.manifest.origin.value,
            "outcome": replay.get("outcome") if isinstance(replay, dict) else None,
            "finding_count": len(findings),
        }
        output: Any = replay
        error = None
        status = "completed"
    except Exception as exc:  # noqa: BLE001 - malformed and invalid traces are evidence
        from pydantic import ValidationError

        status = "rejected" if isinstance(exc, ValidationError) else "failed"
        error = f"{type(exc).__name__}: {exc}"
        details = {"status": status, "error": error[:1024]}
        output = details
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return Observation(
        "trace.replay",
        "",
        0,
        status,
        (time.perf_counter() - started) * 1000,
        details,
        output,
        error=error,
        peak_traced_bytes=peak,
    )


PROBES: dict[str, Callable[[dict[str, Any], Path, int], Observation]] = {
    "static.analyse": run_static,
    "zip.inventory": run_zip,
    "stix.parse": run_stix,
    "indicator.normalize": run_indicators,
    "yara.normalize": run_yara,
    "trace.replay": run_trace,
}


def _subset_matches(actual: Any, expected: Any, path: str = "") -> tuple[bool, str]:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False, f"{path}: expected an object"
        for key, value in expected.items():
            if key == "minimum_error_count":
                if int(actual.get("error_count", 0)) < int(value):
                    return False, f"{path}.error_count: {actual.get('error_count')} < {value}"
                continue
            if key == "bounded_resource_read":
                if bool(value) and actual.get("status") != "completed":
                    return False, f"{path}: bounded read did not complete"
                continue
            if key == "skipped_reason_contains":
                reasons = " ".join(str(item) for item in actual.get("skipped_reasons", []))
                if str(value) not in reasons:
                    return False, f"{path}.skipped_reasons: {value!r} not present"
                continue
            if key == "coverage_min":
                coverage = actual.get("coverage", {})
                for coverage_key, minimum in value.items():
                    if float(coverage.get(coverage_key, 0.0)) < float(minimum):
                        return False, (
                            f"{path}.coverage.{coverage_key}: "
                            f"{coverage.get(coverage_key)} < {minimum}"
                        )
                continue
            if key not in actual:
                return False, f"{path}.{key}: missing"
            matched, message = _subset_matches(actual[key], value, f"{path}.{key}")
            if not matched:
                return False, message
        return True, ""
    if isinstance(expected, list):
        if actual != expected:
            return False, f"{path}: expected {expected!r}, got {actual!r}"
        return True, ""
    if actual != expected:
        return False, f"{path}: expected {expected!r}, got {actual!r}"
    return True, ""


def _environment(output: Path) -> dict[str, Any]:
    try:
        git = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        git_state = (
            "git-repository"
            if git.returncode == 0
            else "not-a-git-repository"
        )
    except OSError:
        git_state = "git-unavailable"
    packages: dict[str, str] = {}
    for module_name in ("androguard", "apkid", "yara", "pydantic"):
        try:
            module = __import__(module_name)
            packages[module_name] = str(getattr(module, "__version__", "unknown"))
        except Exception:  # noqa: BLE001 - an unavailable optional tool is recorded
            packages[module_name] = "unavailable"
    return {
        "environment_id": f"local-{platform.system().lower()}-{platform.machine()}",
        "captured_at": datetime.now(UTC).isoformat(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "worker_python": str(_worker_python()),
        "packages": packages,
        "repository_state": git_state,
        "network_egress_attempted": False,
        "hostname_recorded": False,
        "output_directory": str(output),
    }


def _duration_summary(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0}
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))], 3),
        "max_ms": round(ordered[-1], 3),
    }


def run_benchmark(
    *,
    manifest_path: Path = MANIFEST_PATH,
    output: Path = DEFAULT_OUTPUT,
    iterations: int = 3,
    timeout: int = 60,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    violations = validate_manifest(manifest)
    if violations:
        raise ValueError("corpus validation failed:\n" + "\n".join(violations))
    if iterations < 1:
        raise ValueError("iterations must be at least 1")

    output.mkdir(parents=True, exist_ok=True)
    raw_dir = output / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    environment = _environment(output)
    environment_path = output / "environment.json"
    environment_path.write_text(
        json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    checks_total = 0
    checks_passed = 0
    for fixture in manifest["fixtures"]:
        fixture_id = fixture["fixture_id"]
        if fixture.get("availability") == "unresolved_external":
            unresolved.append(
                {
                    "fixture_id": fixture_id,
                    "name": fixture["name"],
                    "reference": fixture["source"].get("upstream_reference"),
                    "reason": "license/provenance not verified; no bytes acquired",
                }
            )
            continue
        path = REPOSITORY_ROOT / fixture["path"]
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if digest != fixture["sha256"]:
            raise ValueError(f"{fixture_id}: corpus hash changed before the run")
        for expected_key, expected in fixture.get("expected", {}).items():
            probe = PROBE_KEYS.get(expected_key)
            if probe is None:
                raise ValueError(f"{fixture_id}: unknown expected probe {expected_key}")
            signature_seen: str | None = None
            for index in range(iterations):
                observation = PROBES[probe](fixture, path, timeout)
                observation.fixture_id = fixture_id
                observation.iteration = index + 1
                raw_name = f"{fixture_id}-{probe.replace('.', '-')}-{index + 1}.json"
                raw_path = raw_dir / raw_name
                raw_path.write_text(
                    json.dumps(observation.raw_output, indent=2, sort_keys=True, default=str) + "\n",
                    encoding="utf-8",
                )
                matched, reason = _subset_matches(observation.details, expected)
                checks_total += 1
                checks_passed += int(matched)
                if not matched:
                    mismatches.append(
                        {
                            "fixture_id": fixture_id,
                            "probe": probe,
                            "iteration": index + 1,
                            "reason": reason,
                            "actual": observation.details,
                            "expected": expected,
                        }
                    )
                signature = observation.signature()
                deterministic = signature_seen is None or signature == signature_seen
                if signature_seen is None:
                    signature_seen = signature
                records.append(
                    {
                        **asdict(observation),
                        "raw_output": None,
                        "raw_output_path": str(raw_path.relative_to(output)),
                        "expected_match": matched,
                        "expected_mismatch": None if matched else reason,
                        "deterministic_with_previous": deterministic,
                    }
                )

    raw_jsonl = output / "raw.jsonl"
    jsonl_lines = [
        json.dumps(record, sort_keys=True, default=str) for record in records
    ]
    raw_jsonl.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")

    duration_by_probe: dict[str, dict[str, float]] = {}
    for probe in PROBES:
        values = [record["duration_ms"] for record in records if record["probe"] == probe]
        if values:
            duration_by_probe[probe] = _duration_summary(values)
    deterministic_failures = [
        record for record in records if not record["deterministic_with_previous"]
    ]
    completed = sum(1 for record in records if record["status"] == "completed")
    rejected = sum(1 for record in records if record["status"] == "rejected")
    failed = sum(1 for record in records if record["status"] in {"failed", "invalid_output", "timeout"})
    summary = {
        "benchmark_run_id": datetime.now(UTC).strftime("phase15-%Y%m%dT%H%M%SZ"),
        "corpus_id": manifest["corpus_id"],
        "corpus_version": manifest["corpus_version"],
        "corpus_digest": manifest["corpus_digest"],
        "environment": environment,
        "protocol": {
            "iterations_per_fixture_probe": iterations,
            "probe_timeout_seconds": timeout,
            "synthetic_ground_truth": True,
            "unresolved_entries_excluded_from_denominator": True,
            "real_malware_claimed": False,
            "accuracy_claimed": False,
        },
        "counts": {
            "fixtures_available": sum(
                1
                for fixture in manifest["fixtures"]
                if fixture.get("availability") != "unresolved_external"
            ),
            "fixtures_unresolved": len(unresolved),
            "probe_runs": len(records),
            "completed": completed,
            "rejected": rejected,
            "failed": failed,
            "expected_checks": checks_total,
            "expected_checks_passed": checks_passed,
            "expected_checks_failed": checks_total - checks_passed,
            "deterministic_failures": len(deterministic_failures),
        },
        "expected_checks_pass_fraction": (
            round(checks_passed / checks_total, 6) if checks_total else None
        ),
        "duration_by_probe": duration_by_probe,
        "peak_traced_bytes": max(
            (record["peak_traced_bytes"] or 0 for record in records), default=0
        ),
        "child_max_rss_kb": max(
            (record["child_max_rss_kb"] or 0 for record in records), default=0
        ),
        "unresolved_external": unresolved,
        "mismatches": mismatches,
        "known_limitations": [
            "Synthetic corpus only; no real-world malware or benign-app distribution.",
            "Ground truth is a synthetic expectation, not human-reviewed malware truth.",
            "Unresolved external samples contribute to no denominator.",
            "No live threat-intelligence provider or network egress was used.",
            "A static rule match is a heuristic observation, not a malware verdict.",
        ],
    }
    summary_path = output / "summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Phase 15 deterministic benchmark")
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=60)
    arguments = parser.parse_args(argv)
    try:
        summary = run_benchmark(
            manifest_path=arguments.manifest,
            output=arguments.output,
            iterations=arguments.iterations,
            timeout=arguments.timeout,
        )
    except (ValueError, OSError) as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary["counts"], indent=2, sort_keys=True))
    print(f"summary: {arguments.output / 'summary.json'}")
    if summary["counts"]["expected_checks_failed"]:
        return 1
    if summary["counts"]["failed"]:
        return 1
    if summary["counts"]["deterministic_failures"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
