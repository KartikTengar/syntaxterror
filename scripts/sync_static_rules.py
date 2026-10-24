#!/usr/bin/env python3
"""Publish the shared static-rule catalogue into the worker package.

The source of truth is ``shared/static-rules`` (ADR-013). Components do not
import across component boundaries (ADR-001), so the catalogue is copied into
the worker's ``src`` tree at build time. The copies are generated, never
hand-edited.

Usage::

    python3 scripts/sync_static_rules.py          # write the copies
    python3 scripts/sync_static_rules.py --check  # fail when a copy drifted
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_PACKAGE = REPOSITORY_ROOT / "shared" / "static-rules" / "python" / "droidtrace_static_rules"
SOURCE_CATALOGUE = REPOSITORY_ROOT / "shared" / "static-rules" / "droidtrace-static-rules.json"
DESTINATION = REPOSITORY_ROOT / "worker" / "src" / "droidtrace_static_rules"
SHARED_PACKAGE_CATALOGUE = SOURCE_PACKAGE / SOURCE_CATALOGUE.name


def _copies() -> list[tuple[Path, Path]]:
    """Every (source, destination) pair that must stay byte-identical."""
    pairs = [(path, DESTINATION / path.name) for path in sorted(SOURCE_PACKAGE.glob("*.py"))]
    pairs.append((SOURCE_CATALOGUE, DESTINATION / SOURCE_CATALOGUE.name))
    # The shared package itself ships the catalogue so that a runner which
    # imports it from ``shared/static-rules/python`` can load the default.
    pairs.append((SOURCE_CATALOGUE, SHARED_PACKAGE_CATALOGUE))
    return pairs


def check() -> int:
    """Report drift without writing anything."""
    drifted = [
        destination
        for source, destination in _copies()
        if not destination.is_file() or destination.read_bytes() != source.read_bytes()
    ]
    if drifted:
        for path in drifted:
            print(f"drift: {path.relative_to(REPOSITORY_ROOT)}")
        return 1
    print(f"up to date: {len(_copies())} generated files match shared/static-rules")
    return 0


def sync() -> int:
    """Copy every source file into the worker package."""
    DESTINATION.mkdir(parents=True, exist_ok=True)
    for source, destination in _copies():
        shutil.copy2(source, destination)
    print(f"copied {len(_copies())} files into {DESTINATION.relative_to(REPOSITORY_ROOT)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the generated copies match the source instead of writing them",
    )
    args = parser.parse_args()
    return check() if args.check else sync()


if __name__ == "__main__":
    sys.exit(main())
