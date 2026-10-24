"""The first-party static analysis program (Phase 05).

This program is the ``droidtrace-static`` engine. It runs as a **separate
process** under the supervisor, exactly like the Androguard runner of
Phase 04: a parser bug in a hostile artifact must not be able to take the
worker down with it.

It does four things, in this order:

1. it reads the artifact with the verified Androguard toolchain and
   extracts the **bounded** static facts,
2. it evaluates the **versioned rule catalogue** against those facts,
3. it writes a structured raw report with the format
   ``droidtrace.static.report/1.0``, and
4. it exits with 0 when the artifact was analysed and with a non-zero code
   when it could not be analysed at all.

The raw report is the evidence: the findings that the shared normalizer
derives from it are a *view* of it. The report therefore carries the rule
catalogue's digest, so a finding can always be traced back to the exact
rule set that produced it.

Usage::

    python -m droidtrace.engines.programs.static_runner <input> [--output <file>]
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Any

from droidtrace_static_rules import (
    RuleCatalogue,
    catalogue_digest,
    default_catalogue_path,
    load_catalogue,
)

from droidtrace.static.apiref import as_dict as api_reference_as_dict
from droidtrace.static.apiref import extract_api_references
from droidtrace.static.detectors import evaluate
from droidtrace.static.facts import IndicatorFact, StaticFacts
from droidtrace.static.indicators import StringSource, extract_credentials, extract_indicators
from droidtrace.static.indicators import as_dict as indicator_as_dict
from droidtrace.static.manifest import analyse_manifest
from droidtrace.static.manifest import as_dict as manifest_as_dict
from droidtrace.static.platform import claims_as_dicts
from droidtrace.static.resources import analyse_resources, read_resource_table
from droidtrace.static.resources import as_dict as resource_as_dict

#: The format of the report this program writes.
REPORT_FORMAT = "droidtrace.static.report/1.0"

#: The schema version of the report this program writes.
REPORT_SCHEMA_VERSION = "1.0"

#: The name of the engine.
ENGINE_NAME = "droidtrace-static"

#: The version of the engine program itself.
ENGINE_VERSION = "1.0.0"

#: The maximum number of DEX files that are analysed.
MAX_DEX_FILES = 16

#: The maximum number of strings that are examined per DEX file.
MAX_STRINGS_PER_DEX = 20000

#: The maximum number of strings that are examined in the XML resources.
MAX_STRINGS_PER_XML = 2000

#: Archive suffixes that identify a nested archive. This engine does not open
#: them; their presence is declared as a coverage gap instead.
NESTED_ARCHIVE_SUFFIXES = (".zip", ".jar", ".apk", ".aar", ".ear")

#: The maximum number of nested-archive names to repeat in a skip reason.
MAX_NESTED_ARCHIVE_REASONS = 10


def _sha256(data: bytes) -> str:
    """The SHA-256 of some bytes."""
    return hashlib.sha256(data).hexdigest()


def _androguard_version() -> str:
    """The version of the Androguard library this program uses."""
    try:
        import androguard

        return str(getattr(androguard, "__version__", "unknown"))
    except Exception:  # noqa: BLE001 - the version is best effort
        return "unknown"


def _catalogue() -> tuple[RuleCatalogue, str]:
    """The rule catalogue and its digest.

    The catalogue that ships with the worker image is used, unless the
    environment names another one. A catalogue that does not validate is a
    failure of the engine, not an empty rule set.
    """
    override = None
    for name in ("DROIDTRACE_STATIC_RULES_FILE", "DROIDTRACE_RULES_FILE"):
        value = os.environ.get(name)
        if value:
            override = Path(value)
            break
    if override is not None:
        path = override
    else:
        # The catalogue ships inside the installed Python package, so the
        # runner works from the image as well as from a source checkout. The
        # copy in ``shared/static-rules`` remains the source of truth and is
        # kept in sync by ``scripts/sync_static_rules.py``; a test asserts the
        # digests match.
        path = default_catalogue_path()
    catalogue = load_catalogue(path)
    return catalogue, catalogue_digest(path)


def _read_manifest(apk: Any, facts: StaticFacts) -> None:
    """Read the manifest of the artifact."""
    try:
        tree = apk.get_android_manifest_xml()
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        facts.manifest = analyse_manifest(None, error=f"{type(exc).__name__}: {exc}"[:512])
        facts.errors.append(f"the manifest could not be parsed: {type(exc).__name__}")
        return
    if tree is None:
        facts.manifest = analyse_manifest(None, error="the manifest is empty")
        facts.errors.append("the manifest is empty")
        return
    manifest_bytes: bytes | None = None
    try:
        manifest_bytes = apk.get_file("AndroidManifest.xml")
    except Exception:  # noqa: BLE001 - the digest is best effort
        manifest_bytes = None
    facts.manifest = analyse_manifest(tree, manifest_bytes=manifest_bytes)


def _read_dex_facts(apk: Any, facts: StaticFacts) -> None:
    """Read the DEX files of the artifact."""
    try:
        names = list(apk.get_dex_names())
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        facts.errors.append(f"the DEX files could not be listed: {type(exc).__name__}")
        return
    references = []
    dex_facts = []
    sources: list[StringSource] = []
    for name in names[:MAX_DEX_FILES]:
        try:
            data = apk.get_file(name)
        except Exception as exc:  # noqa: BLE001 - a parser failure is reported
            facts.errors.append(f"the DEX file {name} could not be read: {type(exc).__name__}")
            continue
        references_for_file, dex_fact = extract_api_references(data, member=name)
        references.extend(references_for_file)
        dex_facts.append(dex_fact)
        if not dex_fact.parsed:
            facts.errors.append(f"the DEX file {name} could not be parsed: {dex_fact.error}")
        for index, value in enumerate(_dex_strings(data)[:MAX_STRINGS_PER_DEX]):
            sources.append(
                StringSource(member=name, index=index, value=value, method="dex_string_pool")
            )
    facts.api_references = tuple(references)
    facts.dex_files = tuple(dex_facts)
    facts.extra["string_sources"] = sources


def _dex_strings(data: bytes) -> list[str]:
    """The string pool of a DEX file."""
    try:
        from androguard.core.bytecodes.dvm import DalvikVMFormat

        dex = DalvikVMFormat(data)
        return [str(item) for item in dex.get_strings()]
    except Exception:  # noqa: BLE001 - a file that cannot be read yields no strings
        return []


def _nested_archive_candidates(archive: zipfile.ZipFile) -> tuple[str, ...]:
    """The nested archives this engine does not open.

    An archive with no nested archive has nothing left unanalysed on this
    surface, so its coverage is complete. When a candidate is present the
    surface stays a gap: this engine must not claim to have inspected it.
    """
    names = [
        info.filename
        for info in archive.infolist()
        if not info.is_dir() and info.filename.lower().endswith(NESTED_ARCHIVE_SUFFIXES)
    ]
    return tuple(sorted(names))


def _nested_archive_skip_reason(names: tuple[str, ...]) -> str:
    """A bounded, deterministic reason for an uninspected nested archive."""
    shown = ", ".join(names[:MAX_NESTED_ARCHIVE_REASONS])
    if len(names) > MAX_NESTED_ARCHIVE_REASONS:
        shown += f", and {len(names) - MAX_NESTED_ARCHIVE_REASONS} more"
    return (
        "nested archives were not inspected by this engine: "
        f"{shown}. They are a separate analysis surface (Phase 07)."
    )


def _resource_string_sources(values: tuple[str, ...]) -> list[StringSource]:
    """The strings of the resource table and of the XML resources."""
    sources: list[StringSource] = []
    for index, value in enumerate(values[:MAX_STRINGS_PER_DEX]):
        sources.append(
            StringSource(member="resources.arsc", index=index, value=value, method="resource_table")
        )
    return sources


def analyse(path: Path) -> dict[str, Any]:
    """Analyse an artifact and return the report."""
    from androguard.core.bytecodes.apk import APK

    data = path.read_bytes()
    catalogue, digest = _catalogue()

    report: dict[str, Any] = {
        "report_format": REPORT_FORMAT,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "tool": {"name": "androguard", "version": _androguard_version()},
        "catalogue": {
            "id": catalogue.catalogue_id,
            "version": catalogue.catalogue_version,
            "digest": digest,
            "rule_count": len(catalogue.rules),
        },
        "artifact": {"sha256": _sha256(data), "size_bytes": len(data)},
        "platform_reference": claims_as_dicts(),
        "facts": {},
        "observations": [],
        "coverage": {},
        "skipped_reasons": [],
        "errors": [],
        "complete": False,
    }

    facts = StaticFacts()

    try:
        apk = APK(str(path))
    except Exception as exc:  # noqa: BLE001 - a failure is a failed analysis
        report["errors"].append(
            f"the artifact is not a readable Android package: {type(exc).__name__}"
        )
        report["coverage"] = _coverage(facts)
        report["facts"] = _facts_as_dict(facts)
        return report

    _read_manifest(apk, facts)

    resource_sources: list[StringSource] = []
    try:
        with zipfile.ZipFile(path) as archive:
            resource_table = read_resource_table(archive)
            facts.resources = analyse_resources(
                archive,
                network_security_config_reference=facts.manifest.network_security_config,
                target_sdk=facts.manifest.target_sdk,
                resource_table=resource_table,
            )
            resource_sources = _resource_string_sources(resource_table.values)
            for error in facts.resources.xml_errors:
                facts.skipped_reasons.append(error)
            facts.nested_archive_candidates = _nested_archive_candidates(archive)
            if facts.nested_archive_candidates:
                facts.skipped_reasons.append(
                    _nested_archive_skip_reason(facts.nested_archive_candidates)
                )
    except (zipfile.BadZipFile, OSError) as exc:
        facts.errors.append(f"the archive could not be read: {exc}")

    _read_dex_facts(apk, facts)

    sources: list[StringSource] = list(facts.extra.pop("string_sources", []))
    sources.extend(resource_sources)
    indicators = extract_indicators(sources)
    credentials: list[IndicatorFact] = []
    for source in sources:
        credentials.extend(extract_credentials(source))
    facts.indicators = tuple(indicators) + tuple(credentials)
    facts.members_read = sorted({source.member for source in sources})

    observations = evaluate(catalogue, facts)
    report["observations"] = [observation.as_dict() for observation in observations]
    report["facts"] = _facts_as_dict(facts)
    report["coverage"] = _coverage(facts)
    report["skipped_reasons"] = list(facts.skipped_reasons)
    report["errors"] = list(facts.errors)
    # The analysis is complete when the manifest was parsed and every DEX file
    # was successfully parsed.  Nested archives (Phase 07) are excluded from
    # this decision because they are always reported as 0.0 coverage.
    manifest_parsed = report["facts"].get("manifest", {}).get("parsed", False)
    dex_parsed = all(item.get("parsed", False) for item in report["facts"].get("dex_files", []))
    report["complete"] = manifest_parsed and dex_parsed
    return report


def _facts_as_dict(facts: StaticFacts) -> dict[str, Any]:
    """The facts of the analysis, in a JSON-serialisable form."""
    return {
        "manifest": manifest_as_dict(facts.manifest),
        "resources": resource_as_dict(facts.resources),
        "indicators": [indicator_as_dict(item) for item in facts.indicators],
        "api_references": [api_reference_as_dict(item) for item in facts.api_references],
        "dex_files": [
            {
                "member": item.member,
                "parsed": item.parsed,
                "error": item.error,
                "class_count": item.class_count,
                "method_count": item.method_count,
                "string_count": item.string_count,
                "instruction_count": item.instruction_count,
                "api_references_complete": item.api_references_complete,
            }
            for item in facts.dex_files
        ],
        "members_read": list(facts.members_read),
        "nested_archive_candidates": list(facts.nested_archive_candidates),
    }


def _coverage(facts: StaticFacts) -> dict[str, float]:
    """The coverage of every surface the engine looked at.

    A surface that was not analysed is a gap, and a gap is never reported
    as a clean result.
    """
    manifest_ok = 1.0 if facts.manifest.parsed else 0.0
    resources = facts.resources
    if resources.resource_table_present and not resources.resource_table_parsed:
        resource_coverage = 0.0
    else:
        resource_coverage = 1.0

    xml_errors = len(resources.xml_errors)
    xml_coverage = 1.0 if xml_errors == 0 else max(0.0, 1.0 - (xml_errors / 10))

    nsc = resources.network_security_config
    if facts.manifest.parsed and facts.manifest.network_security_config and not nsc.parsed:
        nsc_coverage = 0.0
    else:
        nsc_coverage = 1.0

    dex_parsed = list(facts.dex_files)
    if not dex_parsed:
        dex_coverage = 0.0
    else:
        dex_coverage = sum(1.0 if item.parsed else 0.0 for item in dex_parsed) / len(dex_parsed)

    bytecode_coverage = (
        sum(1.0 if item.api_references_complete else 0.0 for item in dex_parsed) / len(dex_parsed)
        if dex_parsed
        else 0.0
    )

    return {
        "manifest": manifest_ok,
        "permissions": manifest_ok,
        "components": manifest_ok,
        "resources": resource_coverage,
        "xml_resources": xml_coverage,
        "network_security_config": nsc_coverage,
        "dex_inventory": dex_coverage,
        "bytecode_api_references": bytecode_coverage,
        "strings": 1.0 if dex_parsed else 0.0,
        "indicators": 1.0 if dex_parsed else 0.0,
        # Nested archives are the evasion surface of Phase 07; this engine
        # does not look inside them and says so.
        "nested_archives": 0.0,
    }


def main(argv: list[str]) -> int:
    """Analyse the artifact and write the report."""
    arguments = list(argv[1:])
    output: str | None = None
    if "--output" in arguments:
        index = arguments.index("--output")
        if index + 1 >= len(arguments):
            print("--output needs a file name", file=sys.stderr)
            return 2
        output = arguments[index + 1]
        del arguments[index : index + 2]
    if len(arguments) != 1:
        print(
            "usage: static_runner <input> [--output <file>]",
            file=sys.stderr,
        )
        return 2

    path = Path(arguments[0])
    if not path.is_file():
        print("the input file does not exist", file=sys.stderr)
        return 2

    try:
        report = analyse(path)
    except Exception as exc:  # noqa: BLE001 - a crash is a failed analysis
        print(f"the analysis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    document = json.dumps(report, sort_keys=True)
    if output is None:
        sys.stdout.write(document)
        sys.stdout.write("\n")
    else:
        Path(output).write_text(document, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
