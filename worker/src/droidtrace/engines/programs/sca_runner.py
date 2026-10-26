"""The SCA runner program (Phase 06).

The runner reads an Android package as a ZIP archive, scans every
``classes*.dex`` member for known third-party namespace families and writes a
bounded report. It optionally matches the identified components against an
offline OSV-format snapshot supplied by the deployment.

It never decompiles the DEX, never executes the application and never contacts
a network service. A version the APK does not carry stays unknown; no
placeholder version is invented.

Usage::

    python -m droidtrace.engines.programs.sca_runner <input> [--output <file>] [--snapshot <file>]

The report format is ``droidtrace.sca.report/1.0``. The exit code is 0 when
the archive was read and non-zero when it could not be read.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from droidtrace.engines.adapters.cyclonedx_generator import generate_sbom_from_sca
from droidtrace.engines.adapters.sca_adapter import _identify_from_apk
from droidtrace.engines.adapters.vuln_matcher import VulnerabilityMatcher

REPORT_FORMAT = "droidtrace.sca.report/1.0"
REPORT_SCHEMA_VERSION = "1.0"
ENGINE_NAME = "sca"
ENGINE_VERSION = "1.0.0"

#: The maximum number of components the report carries. The runner is a
#: signature scan; a package with more families than this is bounded and the
#: truncation is recorded.
MAX_COMPONENTS = 500

#: The maximum number of vulnerability matches the report carries.
MAX_MATCHES = 1000


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _snapshot_records(document: Any) -> dict[str, dict[str, Any]] | None:
    """Read an OSV snapshot in one of the shapes the matcher supports.

    * ``{"advisories": {id: {...}}}`` — the matcher's documented shape,
    * a list of OSV records — each record needs an ``id``,
    * a mapping of id to record.
    """
    if isinstance(document, dict):
        advisories = document.get("advisories")
        if isinstance(advisories, dict):
            return {str(key): value for key, value in advisories.items() if isinstance(value, dict)}
        if all(isinstance(value, dict) for value in document.values()):
            return {str(key): value for key, value in document.items()}
        return None
    if isinstance(document, list):
        records: dict[str, dict[str, Any]] = {}
        for item in document:
            if not isinstance(item, dict):
                continue
            identifier = item.get("id")
            if identifier:
                records[str(identifier)] = item
        return records
    return None


def _load_snapshot(path: Path) -> tuple[dict[str, dict[str, Any]] | None, str | None, str | None]:
    """Load an offline snapshot, returning the records, digest and error."""
    try:
        payload = path.read_bytes()
    except OSError as exc:
        return None, None, f"the OSV snapshot could not be read: {exc}"
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _sha256(payload), f"the OSV snapshot is not valid JSON: {exc}"
    records = _snapshot_records(document)
    if records is None:
        return None, _sha256(payload), "the OSV snapshot has an unsupported shape"
    return records, _sha256(payload), None


def _match_vulnerabilities(
    identifications: list[dict[str, Any]],
    snapshot_path: Path | None,
) -> dict[str, Any]:
    """Match the identified components against the configured snapshot."""
    if snapshot_path is None:
        return {
            "state": "not_configured",
            "snapshot_digest": None,
            "matches": [],
            "reason": (
                "No offline OSV snapshot is configured. No vulnerability claim is "
                "made; the component inventory is still reported."
            ),
        }
    records, digest, error = _load_snapshot(snapshot_path)
    if records is None:
        return {
            "state": "source_unavailable",
            "snapshot_digest": digest,
            "matches": [],
            "reason": error,
        }
    matcher = VulnerabilityMatcher(records)
    matches: list[dict[str, Any]] = []
    for identification in identifications[:MAX_COMPONENTS]:
        if not isinstance(identification, dict):
            continue
        name = identification.get("name")
        if not name:
            continue
        version = identification.get("version")
        result = matcher.match(
            "maven",
            str(name),
            str(version) if version else "unknown",
        )
        matches.append(
            {
                "component": {
                    "group": identification.get("group"),
                    "name": name,
                    "version": version,
                },
                **result,
            }
        )
    return {
        "state": "completed",
        "snapshot_digest": digest,
        "matches": matches[:MAX_MATCHES],
        "truncated": len(matches) > MAX_MATCHES,
    }


def analyse(apk_path: Path, snapshot_path: Path | None = None) -> dict[str, Any]:
    """Read the component inventory and, when configured, match advisories."""
    payload = apk_path.read_bytes()
    identifications, problems, dex_count = _identify_from_apk(apk_path)
    truncated = len(identifications) > MAX_COMPONENTS
    identifications = identifications[:MAX_COMPONENTS]
    vulnerability_matching = _match_vulnerabilities(identifications, snapshot_path)
    report: dict[str, Any] = {
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "report_format": REPORT_FORMAT,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": REPORT_SCHEMA_VERSION,
        "input_sha256": _sha256(payload),
        "input_size_bytes": len(payload),
        "complete": not any("could not be read as a ZIP archive" in item for item in problems),
        "dex_members_scanned": dex_count,
        "tier_a_components": [],
        "tier_b_identifications": identifications,
        # A deterministic CycloneDX 1.4-shaped inventory. It is built from the
        # same evidence as the component list; unknown versions stay absent.
        "sbom": generate_sbom_from_sca({"components": []}, {"components": identifications}),
        "truncated": truncated,
        "vulnerability_matching": vulnerability_matching,
        "skipped_reasons": problems,
        "limitations": [
            "Tier B identifies library families from DEX namespace signatures; it "
            "does not resolve the artifact version and does not prove reachability "
            "or runtime use.",
            "The worker path receives the APK, not the build's Gradle/Maven "
            "metadata, so Tier A build-provenance analysis is not available here.",
            "No vulnerability match is not proof that a component has no known "
            "vulnerabilities; only a configured snapshot is consulted.",
        ],
    }
    if truncated:
        report["skipped_reasons"].append(
            f"the component list was truncated at {MAX_COMPONENTS} families"
        )
    if vulnerability_matching["state"] != "completed":
        report["skipped_reasons"].append(
            "vulnerability matching was not completed: "
            + str(vulnerability_matching.get("reason") or vulnerability_matching["state"])
        )
    return report


def write_report(report: dict[str, Any], output: Path | None) -> None:
    data = json.dumps(report, sort_keys=True, indent=2).encode("utf-8")
    if output is None:
        sys.stdout.buffer.write(data + b"\n")
    else:
        output.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    output: Path | None = None
    snapshot: Path | None = None
    for option, target in (("--output", "output"), ("--snapshot", "snapshot")):
        if option not in arguments:
            continue
        index = arguments.index(option)
        try:
            value = Path(arguments[index + 1])
        except IndexError:
            print(f"{option} requires a path", file=sys.stderr)
            return 2
        if target == "output":
            output = value
        else:
            snapshot = value
        del arguments[index : index + 2]
    if snapshot is None:
        configured = os.environ.get("DROIDTRACE_OSV_SNAPSHOT", "")
        if configured:
            snapshot = Path(configured)
    if len(arguments) != 1:
        print(
            "usage: sca_runner <input> [--output <file>] [--snapshot <file>]",
            file=sys.stderr,
        )
        return 2
    input_path = Path(arguments[0])
    if not input_path.is_file():
        print(f"input is not a file: {input_path}", file=sys.stderr)
        return 2
    report = analyse(input_path, snapshot)
    write_report(report, output)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
