"""Prepare, record and export human review of AI-brief claim support.

Usage::

    python -m droidtrace.tools.review_claims prepare --annotations fixture.jsonl \
        --output packet.json --dataset-version 2026-10-22.1
    python -m droidtrace.tools.review_claims status --packet packet.json
    python -m droidtrace.tools.review_claims record --packet packet.json \
        --claim-id supported-observed --reviewer "Reviewer Name" \
        --judgment supported --rationale "The cited finding records the permission."
    python -m droidtrace.tools.review_claims export --packet packet.json \
        --output reviewed.jsonl

The packet is written only when no reviews exist, and export is refused until
every record is explicitly reviewed. The command never creates a reviewer
identity, never fills a judgment and never contacts a provider.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from droidtrace.services.claim_review import (
    ReviewFormatError,
    build_packet,
    export_human_annotations,
    load_packet,
    record_review,
    review_status,
    write_annotations,
    write_packet,
)


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")


def _prepare(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if output.exists():
        raise ReviewFormatError(
            "the output packet already exists; preserve it instead of overwriting"
        )
    packet = build_packet(
        Path(args.annotations),
        dataset_version=args.dataset_version,
        packet_id=args.packet_id,
    )
    write_packet(output, packet)
    _emit(
        {
            "prepared": str(output),
            "packet_id": packet.packet_id,
            "dataset_version": packet.dataset_version,
            "claim_count": packet.claim_count,
            "review_status": review_status(packet)["review_status"],
        }
    )
    return 0


def _status(args: argparse.Namespace) -> int:
    packet = load_packet(Path(args.packet))
    _emit(review_status(packet))
    return 0


def _record(args: argparse.Namespace) -> int:
    path = Path(args.packet)
    packet = load_packet(path)
    updated = record_review(
        packet,
        claim_id=args.claim_id,
        reviewer=args.reviewer,
        rationale=args.rationale,
        judgment=args.judgment,
        unresolved=args.unresolved,
        adjudication_notes=args.adjudication_notes,
    )
    write_packet(path, updated)
    _emit(
        {
            "recorded": args.claim_id,
            "review_status": review_status(updated)["review_status"],
            "human_reviewed_dataset_available": review_status(updated)[
                "human_reviewed_dataset_available"
            ],
        }
    )
    return 0


def _export(args: argparse.Namespace) -> int:
    path = Path(args.output)
    if path.exists() and not args.force:
        raise ReviewFormatError(
            "the output annotation file already exists; use --force to replace it"
        )
    packet = load_packet(Path(args.packet))
    annotations = export_human_annotations(packet)
    write_annotations(path, annotations)
    _emit(
        {
            "exported": str(path),
            "claim_count": len(annotations),
            "packet_id": packet.packet_id,
            "dataset_version": packet.dataset_version,
        }
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="droidtrace-review-claims",
        description="Prepare and record human review of claim-support annotations.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    prepare = commands.add_parser(
        "prepare", help="build a pending packet from an annotation fixture"
    )
    prepare.add_argument("--annotations", required=True, type=Path)
    prepare.add_argument("--output", required=True, type=Path)
    prepare.add_argument("--dataset-version", required=True)
    prepare.add_argument("--packet-id", default="phase13-brief-claim-support")
    prepare.set_defaults(handler=_prepare)

    status = commands.add_parser("status", help="show review progress")
    status.add_argument("--packet", required=True, type=Path)
    status.set_defaults(handler=_status)

    record = commands.add_parser("record", help="record one human decision")
    record.add_argument("--packet", required=True, type=Path)
    record.add_argument("--claim-id", required=True)
    record.add_argument("--reviewer", required=True)
    record.add_argument("--rationale", required=True)
    record.add_argument(
        "--judgment",
        choices=("supported", "rejected", "insufficient_evidence", "manual_review"),
    )
    record.add_argument("--unresolved", action="store_true")
    record.add_argument("--adjudication-notes")
    record.set_defaults(handler=_record)

    export = commands.add_parser("export", help="export completed human annotations")
    export.add_argument("--packet", required=True, type=Path)
    export.add_argument("--output", required=True, type=Path)
    export.add_argument("--force", action="store_true")
    export.set_defaults(handler=_export)

    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (ReviewFormatError, OSError) as exc:
        _emit({"error": str(exc)})
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    raise SystemExit(main())
