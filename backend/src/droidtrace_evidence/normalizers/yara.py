"""The normalizer of the bounded YARA report (Phase 14).

A YARA match is a **rule match**, not a malware verdict. The finding keeps
the pack's rule name, tags and metadata, and its classification is
``heuristic``: a match says that bytes matched a rule an analyst supplied, not
that the application is malicious and not that the file is clean.

The report is produced by the runner in the worker's isolated process. This
normalizer refuses a report whose pack digest or input digest does not match
the execution it is attributed to: a finding must never point at a rule pack
or an artifact other than the one that actually produced it.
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
    RawReportError,
    build_finding,
    parse_json_report,
)

REPORT_FORMAT = "droidtrace.yara/1.0"
SUPPORTED_SCHEMA_VERSION = "1.0"
MAX_MATCHES = 1000
MAX_STRINGS = 50
MAX_INSTANCES = 20


def _bounded_meta(meta: Any) -> dict[str, Any]:
    if not isinstance(meta, dict):
        return {}
    result: dict[str, Any] = {}
    for key, value in list(meta.items())[:32]:
        if isinstance(value, str):
            result[str(key)[:64]] = value[:512]
        elif isinstance(value, int | float | bool) or value is None:
            result[str(key)[:64]] = value
    return result


def _instances(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    instances: list[dict[str, Any]] = []
    for item in value[:MAX_INSTANCES]:
        if not isinstance(item, dict):
            continue
        instance: dict[str, Any] = {}
        offset = item.get("offset")
        if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0:
            instance["offset"] = offset
        length = item.get("length")
        if isinstance(length, int) and not isinstance(length, bool) and length >= 0:
            instance["length"] = length
        data_hex = item.get("data_hex")
        if isinstance(data_hex, str):
            instance["data_hex"] = data_hex[:256]
        instances.append(instance)
    return instances


def _strings(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    strings: list[dict[str, Any]] = []
    for item in value[:MAX_STRINGS]:
        if not isinstance(item, dict):
            continue
        strings.append(
            {
                "identifier": str(item.get("identifier") or "")[:256],
                "instances": _instances(item.get("instances")),
            }
        )
    return strings


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a runner report into normalized, heuristic findings."""
    document = parse_json_report(raw)
    if document.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        raise RawReportError("the YARA report has an unsupported schema version")
    if document.get("engine") != "yara":
        raise RawReportError("the report is not a DroidTrace YARA report")
    rules_sha256 = document.get("rules_sha256")
    if not isinstance(rules_sha256, str) or len(rules_sha256) != 64:
        raise RawReportError("the YARA report does not carry a rule-pack digest")
    if context.ruleset_digest and rules_sha256 != context.ruleset_digest:
        raise RawReportError(
            "the YARA report was produced by a different rule pack than the "
            "execution is attributed to"
        )
    input_sha256 = document.get("input_sha256")
    if input_sha256 != context.subject_sha256:
        raise RawReportError(
            "the YARA report was produced for a different artifact than the "
            "execution is attributed to"
        )
    matches = document.get("matches")
    if not isinstance(matches, list):
        raise RawReportError("the YARA report has no matches array")

    result = NormalizedResult()
    result.engine_metadata["yara_version"] = document.get("engine_version")
    result.engine_metadata["yara_pack"] = document.get("pack_id")
    result.engine_metadata["yara_rules_sha256"] = rules_sha256
    result.engine_metadata["rules_loaded"] = document.get("rules_loaded")
    result.engine_metadata["report_truncated"] = bool(document.get("truncated"))

    if len(matches) > MAX_MATCHES:
        result.coverage["file_scan"] = 0.5
        result.skipped_reasons.append("yara_matches_truncated")
        matches = matches[:MAX_MATCHES]
    else:
        result.coverage["file_scan"] = 0.0 if document.get("truncated") else 1.0
        if document.get("truncated"):
            result.skipped_reasons.append("yara_report_truncated")

    for entry in matches:
        if not isinstance(entry, dict):
            continue
        rule = str(entry.get("rule") or "").strip()
        if not rule:
            continue
        namespace = str(entry.get("namespace") or "default")
        raw_tags = entry.get("tags")
        tags = (
            tuple(str(tag)[:128] for tag in raw_tags[:50] if tag)
            if isinstance(raw_tags, list)
            else ()
        )
        meta = _bounded_meta(entry.get("meta"))
        strings = _strings(entry.get("strings"))
        severity = meta.get("severity")
        evidence: list[EvidenceRef] = []
        if strings:
            for string in strings:
                instances = string["instances"]
                evidence.append(
                    EvidenceRef(
                        type=EvidenceType.RULE_MATCH,
                        identifier=f"{rule}:{string['identifier']}"[:2048],
                        description="the YARA rule matched this string",
                        location=SourceLocation(
                            type=SourceLocationType.UNKNOWN,
                            unavailable_reason=(
                                "YARA reports byte offsets in the scanned artifact, not "
                                "an archive member"
                            ),
                        ),
                        raw_output_object_id=context.raw_output_object_id,
                        raw_output_sha256=context.raw_output_sha256,
                        data={
                            "rule": rule[:256],
                            "namespace": namespace[:128],
                            "string": string["identifier"][:256],
                            "instances": instances,
                        },
                    )
                )
        else:
            evidence.append(
                EvidenceRef(
                    type=EvidenceType.RULE_MATCH,
                    identifier=f"yara-rule:{rule}"[:2048],
                    description="the YARA rule matched without a reported string",
                    location=SourceLocation(
                        type=SourceLocationType.UNKNOWN,
                        unavailable_reason=(
                            "YARA reports byte offsets in the scanned artifact, not "
                            "an archive member"
                        ),
                    ),
                    raw_output_object_id=context.raw_output_object_id,
                    raw_output_sha256=context.raw_output_sha256,
                    data={"rule": rule[:256], "namespace": namespace[:128]},
                )
            )
        result.findings.append(
            build_finding(
                context,
                rule_id=f"yara.rule.{rule}",
                title=f"YARA rule {rule} matched",
                issue_key=f"yara:{namespace}:{rule}",
                category="other",
                severity=NormalizedSeverity.INFO,
                native_severity=str(severity)[:128] if severity is not None else None,
                classification=EvidenceClassification.HEURISTIC,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The artifact matched a YARA rule from the active rule pack. "
                    "A rule match is an indicator supplied by the pack, not a "
                    "malware verdict and not evidence that the artifact is clean "
                    "when no rule matches."
                ),
                rule_version=context.ruleset_version,
                rule_title=str(meta.get("description") or rule)[:512],
                source_location=SourceLocation(
                    type=SourceLocationType.UNKNOWN,
                    unavailable_reason="YARA matched bytes in the scanned artifact",
                ),
                evidence=tuple(evidence),
                tags=tags,
            )
        )

    if not matches and document.get("rules_loaded") == 0:
        result.coverage["file_scan"] = 0.0
        result.skipped_reasons.append("no_yara_rules_loaded")
    return result


__all__ = [
    "MAX_MATCHES",
    "REPORT_FORMAT",
    "SUPPORTED_SCHEMA_VERSION",
    "normalize",
]
