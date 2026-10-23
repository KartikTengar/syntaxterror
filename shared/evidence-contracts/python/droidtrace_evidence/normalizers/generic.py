"""The normalizer of a generic engine report.

Some engines in the registry have not declared an adapter of their own. They
are still run under the supervisor and their output is still preserved, but
there is nothing engine-specific to say about their report. This normalizer
therefore does the smallest honest thing:

* it refuses a report that is not a JSON object,
* it turns every entry of a ``findings`` list into a normalized finding, when
  the report has such a list,
* it turns the report itself into a single summary finding otherwise.

The summary finding says that the engine produced a report. It never says
that the application is clean: an engine without an adapter cannot say what
it looked at.
"""

from __future__ import annotations

from typing import Any

from droidtrace_evidence.models import (
    EvidenceClassification,
    EvidenceRef,
    EvidenceStrength,
    EvidenceType,
    NormalizedSeverity,
    SourceLocation,
    SourceLocationType,
)
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    NormalizedResult,
    build_finding,
    parse_json_report,
)

#: The format of a report that was read from the standard output of an engine
#: that has not declared an adapter of its own.
REPORT_FORMAT = "droidtrace.generic.stdout/1.0"

#: The keys of the report that are copied into the inline evidence.
SUMMARY_KEYS = ("sha256", "size_bytes", "entry_count", "is_zip")


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a generic engine report into normalized findings."""
    document = parse_json_report(raw)

    result = NormalizedResult()
    entries = document.get("findings")
    if isinstance(entries, list) and entries:
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            title = str(entry.get("title") or f"{context.engine} finding {index}")
            evidence = EvidenceRef(
                type=EvidenceType.RULE_MATCH,
                identifier=title[:2048],
                description="the engine reported this finding",
                location=SourceLocation(
                    type=SourceLocationType.UNKNOWN,
                    unavailable_reason="the engine did not report a location",
                ),
                raw_output_object_id=context.raw_output_object_id,
                raw_output_sha256=context.raw_output_sha256,
                data={"index": index},
            )
            result.findings.append(
                build_finding(
                    context,
                    rule_id=f"{context.engine}.finding.{index}",
                    title=title,
                    issue_key=f"{context.engine}-finding:{index}",
                    category="other",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.OBSERVED,
                    evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                    description=str(entry.get("description") or "")[:2048] or None,
                    evidence=(evidence,),
                )
            )
        return result

    data: dict[str, Any] = {
        key: document[key] for key in SUMMARY_KEYS if key in document and _is_simple(document[key])
    }
    evidence = EvidenceRef(
        type=EvidenceType.OTHER,
        identifier=f"{context.engine}-report",
        description="the engine produced a report",
        location=SourceLocation(
            type=SourceLocationType.UNKNOWN,
            unavailable_reason="the engine did not report a location",
        ),
        raw_output_object_id=context.raw_output_object_id,
        raw_output_sha256=context.raw_output_sha256,
        data=data,
    )
    result.findings.append(
        build_finding(
            context,
            rule_id=f"{context.engine}.report",
            title=f"The {context.engine} engine produced a report",
            issue_key=f"engine-report:{context.engine}",
            category="other",
            severity=NormalizedSeverity.INFO,
            classification=EvidenceClassification.OBSERVED,
            evidence_strength=EvidenceStrength.SINGLE_SOURCE,
            description=(
                "The engine completed and produced a report. The report does not "
                "state what was analysed, so no conclusion about the application "
                "can be drawn from it."
            ),
            evidence=(evidence,),
            tags=("synthetic",) if context.engine == "harness" else (),
        )
    )
    result.coverage["engine_report"] = 1.0
    return result


def _is_simple(value: Any) -> bool:
    """Whether a value can be stored in the inline evidence."""
    return isinstance(value, str | int | float | bool) and (
        not isinstance(value, str) or len(value) <= 512
    )


__all__ = ["REPORT_FORMAT", "SUMMARY_KEYS", "normalize"]
