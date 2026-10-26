"""The normalizer of a dynamic-trace report.

The dynamic-trace engine report already carries normalized findings: the
replay pipeline built them with ``build_finding``, using the evidence
vocabulary of the trace (observed / imported / inferred /
ai_interpretation). This normalizer therefore does not re-derive the
findings: it re-validates them against the current evidence contract,
which is what lets a stored report be re-normalized under a later contract
version without losing the original representation.

What it *does* add is the coverage and the diagnostics of the replay, and
the guarantee that every finding keeps the classification it was produced
with, so a synthetic trace, an imported report and a live capture can
never be conflated downstream.
"""

from __future__ import annotations

from droidtrace_evidence.models import EvidenceClassification, Finding
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    NormalizedResult,
    RawReportError,
    parse_json_report,
)

#: The format of the dynamic-trace engine report.
REPORT_FORMAT = "droidtrace.dynamic-trace/1.0"

#: The classification vocabulary a trace event may be recorded with.
_KNOWN_CLASSIFICATIONS = {member.value for member in EvidenceClassification}


def _bind_to_raw_report(finding: Finding, context: NormalizationContext) -> Finding:
    """Point an embedded finding at the report it was just read from.

    Replay builds findings before the final engine report exists, so its
    provenance names the input trace digest.  Once the report is stored, the
    raw-output digest is known; a finding that still named the trace would
    send a reader to the wrong evidence.  The current normalizer version is
    bound at the same time, which is what makes re-normalization meaningful.
    """
    provenance = finding.provenance.model_copy(
        update={
            "normalizer_version": context.normalizer_version,
            "raw_output_format": (
                context.raw_output_format or finding.provenance.raw_output_format
            ),
        }
    )
    if context.raw_output_sha256:
        provenance = provenance.model_copy(
            update={
                "raw_output_sha256": context.raw_output_sha256,
                "raw_output_object_id": context.raw_output_object_id,
            }
        )
    evidence = tuple(
        ref.model_copy(
            update={
                "raw_output_object_id": (ref.raw_output_object_id or context.raw_output_object_id),
                "raw_output_sha256": (ref.raw_output_sha256 or context.raw_output_sha256),
            }
        )
        for ref in finding.evidence
    )
    return finding.model_copy(
        update={
            "normalizer_version": context.normalizer_version,
            "provenance": provenance,
            "evidence": evidence,
        }
    )


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a dynamic-trace report into normalized findings."""
    document = parse_json_report(raw)

    if document.get("outcome") == "import_failed":
        raise RawReportError(
            f"the dynamic trace failed to import: {document.get('error', 'unknown error')}"
        )

    result = NormalizedResult()

    entries = document.get("findings")
    if not isinstance(entries, list):
        entries = []

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        try:
            finding = Finding.model_validate(entry)
        except Exception as exc:  # noqa: BLE001 - a bad record is a diagnostic, not a crash
            result.skipped_reasons.append(
                f"dynamic finding {str(entry.get('finding_id', '?'))[:40]} "
                f"could not be validated: {exc}"
            )
            continue

        classification = entry.get("evidence_classification")
        if classification not in _KNOWN_CLASSIFICATIONS:
            # Never let an unknown classification through as observed data.
            result.skipped_reasons.append(
                f"dynamic finding {finding.finding_id[:12]} has an unknown "
                f"classification {classification!r}"
            )
            continue

        result.findings.append(_bind_to_raw_report(finding, context))

    coverage = document.get("coverage")
    if isinstance(coverage, dict):
        for key, value in coverage.items():
            if isinstance(value, int | float):
                result.coverage[str(key)] = float(value)

    for diagnostic in document.get("diagnostics") or []:
        if isinstance(diagnostic, str):
            result.diagnostics.append(diagnostic)

    if not result.findings and not result.skipped_reasons:
        # An honest empty result: the replay ran and found nothing.
        result.coverage.setdefault("dynamic_trace_replay", 0.0)

    return result


def normalize_v1_1_0(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """The 1.1.0 refinement: identical mapping, explicit replay coverage."""
    result = normalize(raw, context)
    if result.findings and not result.coverage:
        result.coverage["dynamic_trace_replay"] = 1.0
    return result


__all__ = ["REPORT_FORMAT", "normalize", "normalize_v1_1_0"]
