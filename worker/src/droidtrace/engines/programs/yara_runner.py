"""Run one compiled YARA rule pack over one artifact (Phase 14).

This program runs in the worker's supervised subprocess, never in the API and
never in the orchestrator's own process. It compiles the rule text it is
given with ``includes=False``: a rule cannot read another file, and a missing
include is a compile error rather than a silent lookup.

Its standard output is a bounded JSON report. It deliberately does not print
the whole matched byte sequences: the offsets and a short hexadecimal prefix
are enough for an analyst to locate a match, and the artifact itself remains
the evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import yara

MAX_RULES_BYTES = 2 * 1024 * 1024
MAX_MATCHES = 1000
MAX_STRINGS = 50
MAX_INSTANCES = 20
MAX_HEX_BYTES = 64
SCHEMA_VERSION = "1.0"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _meta(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, Any] = {}
    for key, item in list(value.items())[:32]:
        if isinstance(item, str):
            result[str(key)[:64]] = item[:512]
        elif isinstance(item, int | float | bool) or item is None:
            result[str(key)[:64]] = item
    return result


def _instance(offset: Any, data: Any) -> dict[str, Any]:
    length = len(data) if isinstance(data, bytes | bytearray) else 0
    result: dict[str, Any] = {}
    if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0:
        result["offset"] = offset
    result["length"] = length
    if isinstance(data, bytes | bytearray):
        result["data_hex"] = bytes(data[:MAX_HEX_BYTES]).hex()
    return result


def _strings(match: Any) -> tuple[list[dict[str, Any]], bool]:
    """Read YARA string matches across the yara-python API generations.

    Older releases expose ``(offset, identifier, data)`` tuples; current
    releases expose objects with ``identifier`` and ``instances``. Both are
    read, because pretending a supported runtime cannot happen is how a
    normalizer silently drops evidence.
    """
    strings: list[dict[str, Any]] = []
    truncated = False
    raw_strings = getattr(match, "strings", None) or []
    if len(raw_strings) > MAX_STRINGS:
        truncated = True
    for item in list(raw_strings)[:MAX_STRINGS]:
        if isinstance(item, tuple) and len(item) == 3:
            offset, identifier, data = item
            identifier_text = (
                identifier.decode("utf-8", "replace")
                if isinstance(identifier, bytes)
                else str(identifier)
            )
            strings.append(
                {
                    "identifier": identifier_text[:256],
                    "instances": [_instance(offset, data)],
                }
            )
            continue
        identifier = getattr(item, "identifier", None)
        if identifier is None:
            continue
        instances = list(getattr(item, "instances", None) or [])
        if len(instances) > MAX_INSTANCES:
            truncated = True
        strings.append(
            {
                "identifier": str(identifier)[:256],
                "instances": [
                    _instance(
                        getattr(instance, "offset", None),
                        getattr(instance, "matched_data", None),
                    )
                    for instance in instances[:MAX_INSTANCES]
                ],
            }
        )
    return strings, truncated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DroidTrace bounded YARA runner")
    parser.add_argument("rules", type=Path, help="rule pack source")
    parser.add_argument("input", type=Path, help="artifact to scan")
    parser.add_argument("expected_rules_sha256", help="digest of the rule pack")
    parser.add_argument("pack_id", nargs="?", default=None, help="optional pack identity")
    args = parser.parse_args(argv)

    rules_bytes = args.rules.read_bytes()
    if len(rules_bytes) > MAX_RULES_BYTES:
        print("the rule pack exceeds the runner limit", file=sys.stderr)
        return 2
    rules_sha256 = hashlib.sha256(rules_bytes).hexdigest()
    if rules_sha256 != args.expected_rules_sha256.lower():
        print("the rule pack does not match the digest the worker requested", file=sys.stderr)
        return 2
    try:
        rules_text = rules_bytes.decode("utf-8")
    except UnicodeDecodeError:
        print("the rule pack is not UTF-8", file=sys.stderr)
        return 2
    if "\x00" in rules_text:
        print("the rule pack contains a NUL byte", file=sys.stderr)
        return 2

    try:
        compiled = yara.compile(source=rules_text, includes=False)
    except yara.Error as exc:
        print(f"the rule pack did not compile: {exc}", file=sys.stderr)
        return 2

    try:
        raw_matches = compiled.match(filepath=str(args.input))
    except yara.Error as exc:
        print(f"the artifact could not be scanned: {exc}", file=sys.stderr)
        return 2

    truncated = len(raw_matches) > MAX_MATCHES
    matches: list[dict[str, Any]] = []
    for match in raw_matches[:MAX_MATCHES]:
        strings, strings_truncated = _strings(match)
        truncated = truncated or strings_truncated
        matches.append(
            {
                "rule": str(getattr(match, "rule", ""))[:256],
                "namespace": str(getattr(match, "namespace", "default"))[:128],
                "tags": [str(tag)[:128] for tag in list(getattr(match, "tags", []) or [])[:50]],
                "meta": _meta(getattr(match, "meta", {})),
                "strings": strings,
            }
        )

    report = {
        "schema_version": SCHEMA_VERSION,
        "engine": "yara",
        "engine_version": str(getattr(yara, "__version__", "unknown")),
        "pack_id": args.pack_id,
        "rules_sha256": rules_sha256,
        "input_sha256": _sha256(args.input),
        "rules_loaded": sum(1 for _ in compiled),
        "matches": matches,
        "truncated": truncated,
    }
    json.dump(report, sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
