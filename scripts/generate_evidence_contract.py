#!/usr/bin/env python3
"""Publish the evidence contract into the components that use it.

The contract lives in exactly one place: ``shared/evidence-contracts/python``.
The backend and the worker each get a **generated** copy of it, because the
two components are independent distributions with separate virtual
environments (ADR-001) and neither may depend on the other.

The copies are generated, never hand-edited. This script:

* copies the package into ``backend/src`` and ``worker/src``,
* writes the JSON Schema of the contract into ``shared/evidence-contracts``.

Run it after every change to the contract::

    python scripts/generate_evidence_contract.py

Run it with ``--check`` to verify that the copies are in sync without
writing anything; that is what the test suites do.

The JSON Schema is produced by Pydantic, and Pydantic renders it slightly
differently from version to version. Run this script with the **pinned**
environment (``backend/.venv/bin/python``, Pydantic 2.7.1), otherwise the
schema it produces differs from the published one for reasons that have
nothing to do with the contract.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import shutil
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
SOURCE_PACKAGE = (
    REPOSITORY_ROOT / "shared" / "evidence-contracts" / "python" / "droidtrace_evidence"
)
TARGETS = (
    REPOSITORY_ROOT / "backend" / "src" / "droidtrace_evidence",
    REPOSITORY_ROOT / "worker" / "src" / "droidtrace_evidence",
)
SCHEMA_PATH = REPOSITORY_ROOT / "shared" / "evidence-contracts" / "evidence-contract-v1.schema.json"

#: The files that are copied. ``__pycache__`` is never part of the contract.
COPIED_FILES = (
    "__init__.py",
    "capabilities.py",
    "coverage.py",
    "fingerprint.py",
    "grouping.py",
    "graph.py",
    "graph_policy.py",
    "indicators.py",
    "models.py",
    "opacity.py",
    "schema.py",
    "scoring.py",
    "scoring_policy.py",
    "version.py",
)
COPIED_PACKAGES = ("normalizers",)


def _copy_tree(source: Path, target: Path) -> None:
    """Copy the package into a target directory."""
    target.mkdir(parents=True, exist_ok=True)
    for name in COPIED_FILES:
        shutil.copyfile(source / name, target / name)
    for package in COPIED_PACKAGES:
        source_package = source / package
        target_package = target / package
        target_package.mkdir(parents=True, exist_ok=True)
        for item in sorted(source_package.iterdir()):
            if item.suffix == ".py" and item.is_file():
                shutil.copyfile(item, target_package / item.name)


def _in_sync(source: Path, target: Path) -> list[str]:
    """The files that differ between the source and a copy."""
    differences: list[str] = []
    for name in COPIED_FILES:
        source_file = source / name
        target_file = target / name
        if not target_file.exists():
            differences.append(f"{target_file} is missing")
        elif not filecmp.cmp(source_file, target_file, shallow=False):
            differences.append(f"{target_file} differs from {source_file}")
    for package in COPIED_PACKAGES:
        source_package = source / package
        target_package = target / package
        for item in sorted(source_package.iterdir()):
            if not (item.suffix == ".py" and item.is_file()):
                continue
            target_file = target_package / item.name
            if not target_file.exists():
                differences.append(f"{target_file} is missing")
            elif not filecmp.cmp(item, target_file, shallow=False):
                differences.append(f"{target_file} differs from {item}")
    return differences


def _schema_text() -> str:
    """The JSON Schema of the contract, as it is published."""
    sys.path.insert(0, str(SOURCE_PACKAGE.parent))
    from droidtrace_evidence.schema import build_schema  # noqa: PLC0415

    return json.dumps(build_schema(), indent=2, sort_keys=True) + "\n"


def check() -> list[str]:
    """Everything that is out of sync."""
    problems: list[str] = []
    for target in TARGETS:
        problems.extend(_in_sync(SOURCE_PACKAGE, target))
    if not SCHEMA_PATH.exists():
        problems.append(f"{SCHEMA_PATH} is missing")
    else:
        expected = _schema_text()
        if SCHEMA_PATH.read_text(encoding="utf-8") != expected:
            problems.append(f"{SCHEMA_PATH} is out of date")
    return problems


def write() -> None:
    """Write the copies and the schema."""
    for target in TARGETS:
        _copy_tree(SOURCE_PACKAGE, target)
    SCHEMA_PATH.write_text(_schema_text(), encoding="utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify that the copies are in sync instead of writing them",
    )
    arguments = parser.parse_args(argv[1:])

    if arguments.check:
        problems = check()
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            print(
                "The evidence contract copies are out of sync. Run "
                "python scripts/generate_evidence_contract.py",
                file=sys.stderr,
            )
            return 1
        print("The evidence contract copies are in sync.")
        return 0

    write()
    print("The evidence contract was published to the backend and the worker.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
