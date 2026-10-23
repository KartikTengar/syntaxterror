"""Evaluate the claim-support checker against a versioned annotation file.

Usage::

    python -m droidtrace.tools.evaluate_claims annotations.jsonl

The command needs no database, provider or network. It prints the measured
counts as JSON and exits ``0`` when every fixture label that has a
determinate expected judgment agrees with the checker, ``1`` when a label
disagrees, and ``2`` when the file is missing or malformed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from droidtrace.services.brief_eval import (
    AnnotationFormatError,
    evaluate_annotations,
    load_annotations,
)


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="droidtrace-evaluate-claims",
        description="Evaluate the deterministic claim-support checker.",
    )
    parser.add_argument("annotations", type=Path, help="JSONL annotation file")
    args = parser.parse_args(argv)

    try:
        annotations = load_annotations(args.annotations)
    except OSError as exc:
        _emit(
            {
                "error": "the annotation file could not be read",
                "reason": type(exc).__name__,
            }
        )
        return 2
    except AnnotationFormatError as exc:
        _emit({"error": str(exc)})
        return 2

    result = evaluate_annotations(annotations)
    _emit(result)
    return 0 if not result["mismatches"] else 1


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    raise SystemExit(main())
