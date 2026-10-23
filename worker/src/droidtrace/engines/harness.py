"""The orchestration self-test harness.

This program exists to exercise the orchestration path end to end: it is a
real executable, started as a real subprocess, under the real supervisor,
with the real resource limits, the real timeout and the real output bounds.

It is **not** an Android analysis engine and it produces no findings about
an application. What it does is deterministic and honest: it reads the bytes
it was given, computes their SHA-256, and reports the size, the digest and a
list of the ZIP entries of the input (when the input is a ZIP/APK). The
output is labelled ``engine: "harness"`` and ``synthetic: true`` so that it
can never be mistaken for the result of a real analysis engine.

Run it as a program::

    python -m droidtrace.engines.harness <input-file>

It writes a JSON document to standard output and exits 0. Any failure is
reported on standard error with a non-zero exit code.
"""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

#: Refuse to list more entries than this: a ZIP bomb may declare millions.
MAX_ENTRIES = 10_000

#: Refuse to report entries larger than this individually.
MAX_ENTRY_BYTES = 1 << 30


def describe(path: Path) -> dict[str, object]:
    """Describe the input file deterministically."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)

    result: dict[str, object] = {
        "engine": "harness",
        "synthetic": True,
        "sha256": digest.hexdigest(),
        "size_bytes": size,
        "is_zip": False,
        "entry_count": 0,
        "entries": [],
    }

    if zipfile.is_zipfile(path):
        result["is_zip"] = True
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            result["entry_count"] = len(infos)
            result["entries"] = [
                {
                    "name": info.filename,
                    "size_bytes": info.file_size,
                    "compressed_size": info.compress_size,
                }
                for info in infos[:MAX_ENTRIES]
                if info.file_size <= MAX_ENTRY_BYTES
            ]
            result["truncated"] = len(infos) > MAX_ENTRIES

    return result


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: droidtrace-harness <input-file>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    if not path.is_file():
        print(f"input not found: {path.name}", file=sys.stderr)
        return 2
    try:
        document = describe(path)
    except OSError as exc:
        print(f"could not read the input: {exc}", file=sys.stderr)
        return 1
    json.dump(document, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
