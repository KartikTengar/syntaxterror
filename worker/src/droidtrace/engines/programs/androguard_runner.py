"""The Androguard runner program (Phase 04).

Androguard is a *library*, not a command line tool that produces a report.
To keep the security model of the project intact, the analysis still runs as
a **separate process** under the supervisor: the worker never analyses an
artifact inside its own process, where a parser bug could take the worker
down with it.

This program is that process. It reads the artifact, analyses it with
Androguard and writes a JSON report with a documented format
(``droidtrace.androguard.report/1.0``).

Usage::

    python -m droidtrace.engines.programs.androguard_runner <input> [--output <file>]

The report is written to the file given with ``--output``; without it the
report goes to standard output. The exit code is 0 when the artifact was
analysed (even if parts of it could not be parsed — the report says so) and
non-zero when the artifact could not be analysed at all.
"""

from __future__ import annotations

import hashlib
import json
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Any

#: The format of the report this program writes.
REPORT_FORMAT = "droidtrace.androguard.report/1.0"

#: The schema version of the report this program writes.
REPORT_SCHEMA_VERSION = "1.0"

ANDROID_NS = "http://schemas.android.com/apk/res/android"

#: The application attributes that are reported as observations.
REPORTED_APPLICATION_FLAGS = (
    "debuggable",
    "usesCleartextTraffic",
    "allowBackup",
)

#: The component elements that are reported as observations.
COMPONENT_ELEMENTS = ("activity", "activity-alias", "service", "receiver", "provider")

#: The maximum number of strings the report carries per DEX file. The full
#: string pool stays in the artifact; the report carries what the detectors
#: need.
MAX_REPORTED_STRINGS = 5000

#: The maximum number of class names the report carries per DEX file.
MAX_REPORTED_CLASSES = 5000


def _android(attribute: str) -> str:
    """The namespaced name of an Android attribute."""
    return f"{{{ANDROID_NS}}}{attribute}"


def _attribute(element: Any, name: str) -> str | None:
    """Read an attribute, with or without the Android namespace."""
    value: Any = element.get(_android(name))
    if value is None:
        value = element.get(name)
    if value is None:
        return None
    return str(value)


def _sha256(data: bytes) -> str:
    """The SHA-256 of some bytes."""
    return hashlib.sha256(data).hexdigest()


def _text(value: Any) -> str | None:
    """Read a text value, tolerating a missing or malformed field."""
    if value is None:
        return None
    return str(value)


def _manifest_facts(root: ElementTree.Element) -> dict[str, Any]:
    """The facts the report carries about the manifest."""
    facts: dict[str, Any] = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "max_sdk": None,
        "permissions": [],
        "activities": [],
        "activity_aliases": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "application_flags": {},
    }

    facts["package"] = root.get("package")
    facts["version_code"] = root.get("versionCode")
    facts["version_name"] = root.get("versionName")

    for element in root:
        tag = element.tag
        if tag == "uses-sdk":
            facts["min_sdk"] = _attribute(element, "minSdkVersion")
            facts["target_sdk"] = _attribute(element, "targetSdkVersion")
            facts["max_sdk"] = _attribute(element, "maxSdkVersion")
        elif tag == "uses-permission":
            name = _attribute(element, "name")
            if name:
                facts["permissions"].append(name)
        elif tag == "application":
            for flag in REPORTED_APPLICATION_FLAGS:
                facts["application_flags"][flag] = _attribute(element, flag)
            for child in element:
                if child.tag not in COMPONENT_ELEMENTS:
                    continue
                name = _attribute(child, "name")
                if not name:
                    continue
                exported = _attribute(child, "exported")
                if exported is None:
                    # An exported component without an explicit attribute is
                    # exported on the platforms where that is the default.
                    continue
                key = {
                    "activity": "activities",
                    "activity-alias": "activity_aliases",
                    "service": "services",
                    "receiver": "receivers",
                    "provider": "providers",
                }[child.tag]
                facts[key].append(name)
    return facts


def _dex_facts(name: str, data: bytes) -> dict[str, Any]:
    """The facts the report carries about one DEX file."""
    entry: dict[str, Any] = {
        "name": name,
        "sha256": _sha256(data),
        "size_bytes": len(data),
        "parsed": False,
        "error": None,
        "class_count": 0,
        "method_count": 0,
        "string_count": 0,
        "classes": [],
        "urls": [],
    }
    try:
        from androguard.core.bytecodes.dvm import DalvikVMFormat

        dex = DalvikVMFormat(data)
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        entry["error"] = f"{type(exc).__name__}: {exc}"[:512]
        return entry

    entry["parsed"] = True
    try:
        classes = list(dex.get_classes())
        entry["class_count"] = len(classes)
        entry["classes"] = [str(item.get_name()) for item in classes[:MAX_REPORTED_CLASSES]]
        entry["method_count"] = len(list(dex.get_methods()))
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        entry["error"] = f"{type(exc).__name__}: {exc}"[:512]
        return entry

    try:
        strings = [str(item) for item in dex.get_strings()]
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        entry["error"] = f"{type(exc).__name__}: {exc}"[:512]
        return entry

    entry["string_count"] = len(strings)
    entry["urls"] = [
        value
        for value in strings[:MAX_REPORTED_STRINGS]
        if value.startswith("http://") or value.startswith("https://")
    ]
    return entry


def analyse(path: Path) -> dict[str, Any]:
    """Analyse an artifact and return the report."""
    from androguard.core.bytecodes.apk import APK

    data = path.read_bytes()
    report: dict[str, Any] = {
        "report_format": REPORT_FORMAT,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "engine": "androguard",
        "artifact": {"sha256": _sha256(data), "size_bytes": len(data)},
        "analysis": {
            "manifest": {"parsed": False, "error": None},
            "dex": [],
            "native_libraries": [],
            "errors": [],
        },
        "complete": False,
    }

    try:
        import androguard

        report["engine_version"] = str(getattr(androguard, "__version__", "unknown"))
    except Exception:  # noqa: BLE001 - the version is best effort
        report["engine_version"] = "unknown"

    try:
        apk = APK(str(path))
    except Exception as exc:  # noqa: BLE001 - a failure is a failed analysis
        report["analysis"]["manifest"]["error"] = f"{type(exc).__name__}: {exc}"[:512]
        report["analysis"]["errors"].append(
            f"the artifact is not a readable APK: {type(exc).__name__}"
        )
        return report

    # --- the manifest -------------------------------------------------------
    try:
        manifest_tree = apk.get_android_manifest_xml()
        if manifest_tree is None:
            raise ValueError("the manifest is empty")
        manifest_bytes = apk.get_file("AndroidManifest.xml")
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        report["analysis"]["manifest"]["error"] = f"{type(exc).__name__}: {exc}"[:512]
        report["analysis"]["errors"].append(
            f"the manifest could not be parsed: {type(exc).__name__}"
        )
    else:
        facts = _manifest_facts(manifest_tree)
        facts["parsed"] = True
        facts["error"] = None
        facts["manifest_xml_sha256"] = _sha256(manifest_bytes)
        report["analysis"]["manifest"] = facts

    # --- the DEX files ------------------------------------------------------
    try:
        dex_names = list(apk.get_dex_names())
    except Exception as exc:  # noqa: BLE001 - a parser failure is reported
        dex_names = []
        report["analysis"]["errors"].append(
            f"the DEX files could not be listed: {type(exc).__name__}"
        )
    for dex_name in dex_names:
        try:
            dex_bytes = apk.get_file(dex_name)
        except Exception as exc:  # noqa: BLE001 - a parser failure is reported
            report["analysis"]["dex"].append(
                {
                    "name": dex_name,
                    "sha256": None,
                    "size_bytes": 0,
                    "parsed": False,
                    "error": f"{type(exc).__name__}: {exc}"[:512],
                    "class_count": 0,
                    "method_count": 0,
                    "string_count": 0,
                    "classes": [],
                    "urls": [],
                }
            )
            continue
        report["analysis"]["dex"].append(_dex_facts(dex_name, dex_bytes))

    # --- the native libraries -----------------------------------------------
    try:
        report["analysis"]["native_libraries"] = sorted(
            name for name in apk.get_files() if name.endswith(".so")
        )
    except Exception:  # noqa: BLE001 - the list is best effort
        report["analysis"]["native_libraries"] = []

    manifest_ok = bool(report["analysis"]["manifest"].get("parsed"))
    dex_ok = all(entry.get("parsed") for entry in report["analysis"]["dex"])
    report["complete"] = manifest_ok and dex_ok
    return report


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
            "usage: androguard_runner <input> [--output <file>]",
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
