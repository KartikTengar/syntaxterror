"""Generate offline application dependency inventories for a release.

This script intentionally makes no network calls. It inventories the packages
installed in each Python component and the production packages recorded in the
frontend lock file, writes CycloneDX JSON, and emits a licence inventory and a
NOTICE draft.

It is an *application* SBOM, not a full container or operating-system SBOM.
Container base images, OS packages and native binaries need a scanner such as
Syft/Trivy; where those are unavailable the gap is recorded rather than
papered over with an empty section.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON_COMPONENTS = {
    "backend": PROJECT_ROOT / "backend/.venv",
    "worker": PROJECT_ROOT / "worker/.venv",
}
FRONTEND_DIR = PROJECT_ROOT / "frontend"

_PYTHON_INVENTORY = r"""
import importlib.metadata as metadata
import json
items = []
for dist in metadata.distributions():
    name = dist.metadata.get("Name") or ""
    version = dist.version or ""
    if not name or not version:
        continue
    license_value = (
        dist.metadata.get("License-Expression")
        or dist.metadata.get("License")
        or ""
    )
    classifiers = [
        value.split(" :: ", 2)[-1]
        for value in dist.metadata.get_all("Classifier", [])
        if value.startswith("License ::")
    ]
    items.append(
        {
            "name": name,
            "version": version,
            "license": " ".join(str(license_value).split())[:256],
            "classifiers": classifiers,
            "url": dist.metadata.get("Home-page") or "",
        }
    )
print(json.dumps(items))
"""


def _python_packages(venv: Path) -> list[dict[str, Any]]:
    python = venv / "bin/python"
    result = subprocess.run(
        [str(python), "-c", _PYTHON_INVENTORY],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"could not inventory {venv}: {result.stderr.strip()}")
    return list(json.loads(result.stdout))


def _normalise_license(package: dict[str, Any]) -> str:
    license_value = str(package.get("license") or "").strip()
    if not license_value or len(license_value) > 120:
        license_value = ""
    if not license_value:
        classifiers = [str(item) for item in package.get("classifiers") or []]
        license_value = classifiers[0] if classifiers else "UNKNOWN"
    aliases = {
        "Apache Software License": "Apache-2.0",
        "BSD License": "BSD-3-Clause",
        "MIT License": "MIT",
        "Python Software Foundation License": "PSF-2.0",
        "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    }
    return aliases.get(license_value, license_value)


def _component_python(package: dict[str, Any], component: str) -> dict[str, Any]:
    name = str(package["name"])
    version = str(package["version"])
    licence = _normalise_license(package)
    component_data: dict[str, Any] = {
        "type": "library",
        "bom-ref": f"pkg:pypi/{name.lower().replace('_', '-')}@{version}",
        "name": name,
        "version": version,
        "purl": f"pkg:pypi/{name.lower().replace('_', '-')}@{version}",
        "properties": [{"name": "droidtrace:component", "value": component}],
    }
    if licence != "UNKNOWN":
        component_data["licenses"] = [{"license": {"name": licence}}]
    if package.get("url"):
        component_data["externalReferences"] = [{"type": "website", "url": str(package["url"])}]
    return component_data


def _frontend_packages() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    lock_path = FRONTEND_DIR / "package-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    included: list[dict[str, Any]] = []
    licence_rows: list[dict[str, Any]] = []
    for path, entry in sorted(packages.items()):
        if not path.startswith("node_modules/") or entry.get("dev") is True:
            continue
        name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
        if not name or name.startswith("node_modules/"):
            continue
        version = str(entry.get("version") or "")
        if not version:
            continue
        package_json = PROJECT_ROOT / path / "package.json"
        license_value = str(entry.get("license") or "")
        if not license_value and package_json.is_file():
            try:
                license_value = str(
                    json.loads(package_json.read_text(encoding="utf-8")).get("license") or ""
                )
            except (json.JSONDecodeError, OSError):
                license_value = ""
        license_value = license_value or "UNKNOWN"
        encoded_name = quote(name, safe="")
        purl = f"pkg:npm/{encoded_name}@{quote(version, safe='')}"
        component = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
            "properties": [{"name": "droidtrace:component", "value": "frontend"}],
        }
        if license_value != "UNKNOWN":
            component["licenses"] = [{"license": {"name": license_value}}]
        included.append(component)
        licence_rows.append(
            {
                "component": "frontend",
                "name": name,
                "version": version,
                "license": license_value,
            }
        )
    return included, licence_rows


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _bom(name: str, components: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{__import__('uuid').uuid5(__import__('uuid').NAMESPACE_URL, name)}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "droidtrace-supply-chain",
                        "version": "1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"droidtrace-{name}",
                "name": f"droidtrace-{name}",
                "version": "0.0.0",
            },
            "properties": [
                {
                    "name": "droidtrace:scope",
                    "value": "application dependencies (offline inventory)",
                },
                {
                    "name": "droidtrace:limitations",
                    "value": "does not inventory OS/container packages",
                },
            ],
        },
        "components": sorted(components, key=lambda item: (item["name"], item["version"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "artifacts/phase16/supply-chain",
    )
    args = parser.parse_args()
    output: Path = args.output
    output.mkdir(parents=True, exist_ok=True)

    licence_rows: list[dict[str, Any]] = []
    all_components: list[dict[str, Any]] = []
    for component, venv in PYTHON_COMPONENTS.items():
        packages = _python_packages(venv)
        components = [_component_python(package, component) for package in packages]
        _write_json(output / f"sbom-{component}.cdx.json", _bom(component, components))
        for package in packages:
            licence_rows.append(
                {
                    "component": component,
                    "name": package["name"],
                    "version": package["version"],
                    "license": _normalise_license(package),
                }
            )
        all_components.extend(components)

    frontend_components, frontend_licences = _frontend_packages()
    _write_json(output / "sbom-frontend.cdx.json", _bom("frontend", frontend_components))
    all_components.extend(frontend_components)
    licence_rows.extend(frontend_licences)

    merged = _bom("deployment", all_components)
    _write_json(output / "sbom-deployment.cdx.json", merged)
    _write_json(
        output / "license-inventory.json",
        sorted(licence_rows, key=lambda row: (row["name"], row["component"])),
    )

    counts: dict[str, int] = {}
    for row in licence_rows:
        counts[row["license"]] = counts.get(row["license"], 0) + 1
    notice_lines = [
        "# Generated third-party licence inventory",
        "",
        f"Generated at {datetime.now(UTC).isoformat()} from installed package metadata.",
        "This is an application-dependency inventory, not a legal review and not a",
        "full container/OS SBOM. Restricted or unknown licences are flagged for review.",
        "",
        "| Component | Package | Version | Licence |",
        "|---|---|---|---|",
    ]
    for row in sorted(licence_rows, key=lambda item: (item["component"], item["name"])):
        notice_lines.append(
            f"| {row['component']} | {row['name']} | {row['version']} | {row['license']} |"
        )
    notice_lines.extend(
        [
            "",
            "## Licence counts",
            "",
            "| Licence | Packages |",
            "|---|---|",
        ]
    )
    for licence, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        notice_lines.append(f"| {licence} | {count} |")
    (output / "NOTICE.generated.md").write_text("\n".join(notice_lines) + "\n", encoding="utf-8")

    version_lines = [
        f"{row['component']}\t{row['name']}\t{row['version']}\t{row['license']}"
        for row in sorted(licence_rows, key=lambda item: (item["component"], item["name"]))
    ]
    (output / "dependency-versions.txt").write_text(
        "\n".join(version_lines) + "\n", encoding="utf-8"
    )

    manifest: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "scope": "application dependencies",
        "limitations": [
            "No OS or container base-image packages are inventoried.",
            "Licence values come from package metadata and may be incomplete.",
            "The scan is offline; no vulnerability feed was consulted.",
        ],
        "artifacts": {},
    }
    for path in sorted(output.glob("*")):
        if path.name == "manifest.json" or not path.is_file():
            continue
        manifest["artifacts"][path.name] = {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "bytes": path.stat().st_size,
        }
    _write_json(output / "manifest.json", manifest)
    sys.stdout.write(f"wrote {len(all_components)} components to {output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
