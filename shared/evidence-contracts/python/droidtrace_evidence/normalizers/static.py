r"""The normalizer for the ``droidtrace.static.report/1.0`` format (Phase 05).

This normalizer turns the raw report written by the ``droidtrace-static`` engine
program into :class:`~droidtrace_evidence.models.NormalizedResult`\ s carrying
:class:`~droidtrace_evidence.models.Finding`\ s that follow the shared evidence
contract.

The normalizer is **pure**: it only reads the raw report bytes and the
normalization context. It never touches the original artifact, never calls the
engine and never uses the clock or the environment. This makes
re-normalisation possible: the same raw report and the same normalizer version
always produce the same findings.

Observations from the rule catalogue are mapped one-to-one to findings. The
``issue_key`` of each observation becomes the ``issue_key`` of the finding (after
canonical lower‑casing and whitespace‑collapsing). The ``rule_id`` of the
catalogue rule becomes the ``rule_id`` of the finding. The ``source_location``
and ``evidence`` of each observation are carried through verbatim.
"""

from __future__ import annotations

import json
from typing import Any

from droidtrace_evidence.models import (
    EvidenceRef,
    EvidenceType,
    NormalizedSeverity,
)
from droidtrace_evidence.normalizers.base import (
    NormalizedResult,
    RawReportError,
    SourceLocation,
    SourceLocationType,
    build_finding,
)

REPORT_FORMAT = "droidtrace.static.report/1.0"
"""The raw report format this normalizer understands."""

SUPPORTED_SCHEMA_VERSIONS = ("1.0",)
"""Schema versions this normalizer supports."""


def _observation_severity(severity: str) -> NormalizedSeverity:
    """Map the catalogue severity string to ``NormalizedSeverity``."""
    return NormalizedSeverity(severity.lower())


def _source_location(loc: dict[str, Any]) -> SourceLocation | None:
    """Convert the observation's ``source_location`` dict to a ``SourceLocation``."""
    if not isinstance(loc, dict):
        return None
    loc_type = loc.get("type", "manifest_element")
    element = loc.get("element")
    attribute = loc.get("attribute")
    path = loc.get("path")
    loc_type_enum = (
        SourceLocationType.MANIFEST_ELEMENT
        if loc_type == "manifest_element"
        else SourceLocationType.ARCHIVE_MEMBER
    )
    return SourceLocation(
        type=loc_type_enum,
        path=path or "",
        element=element or "",
        attribute=attribute or "",
    )


def _evidence_ref(ev: dict[str, Any]) -> EvidenceRef | None:
    """Convert an observation evidence entry to an ``EvidenceRef``."""
    if not isinstance(ev, dict):
        return None
    raw_data = ev.get("data")
    return EvidenceRef(
        type=EvidenceType(ev.get("type", "manifest")),
        identifier=ev.get("identifier", ""),
        description=ev.get("description", ""),
        location=ev.get("location"),
        raw_output_object_id=ev.get("raw_output_object_id"),
        raw_output_sha256=ev.get("raw_output_sha256"),
        data=raw_data if isinstance(raw_data, dict) else {},
    )


def normalize(raw: bytes, context: Any) -> NormalizedResult:
    """Turn a ``droidtrace.static.report/1.0`` raw report into normalized findings."""
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:  # noqa: BLE001 - invalid JSON is a hard error
        raise RawReportError(f"the raw report is not valid JSON: {exc}") from exc

    report_format = document.get("report_format")
    if report_format != REPORT_FORMAT:
        raise RawReportError(
            f"unexpected report format {report_format!r}; this normalizer understands {REPORT_FORMAT!r}"
        )

    schema_version = str(document.get("report_schema_version", ""))
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise RawReportError(f"unsupported report schema version {schema_version!r}")

    # The report carries a full rule catalogue digest for provenance.
    catalogue_digest = document.get("catalogue", {}).get("digest")

    result = NormalizedResult()

    # --- coverage ---
    coverage = document.get("coverage", {})
    if isinstance(coverage, dict):
        result.coverage = dict(coverage)

    # --- observations → findings ---
    observations = document.get("observations", [])
    if not isinstance(observations, list):
        raise RawReportError("the raw report has no observations section")

    for obs in observations:
        if not isinstance(obs, dict):
            continue

        rule_id = obs.get("rule_id", "unknown")
        severity = _observation_severity(obs.get("severity", "info"))
        issue_key = obs.get("issue_key", "")
        category = "manifest"  # default; could be enhanced per rule type
        title = obs.get("title") or f"Rule {rule_id} observation"
        description = obs.get("description")
        source_location = _source_location(obs.get("source_location", {}))
        evidence_items: list[Any] = obs.get("evidence", [])
        # Convert each evidence dict to an EvidenceRef; ignore non-dict items.
        evidence = tuple(
            ref
            for ref in (_evidence_ref(e) for e in evidence_items if isinstance(e, dict))
            if ref is not None
        )

        # Build the finding.  The ``issue_key`` is normalised by the
        # base‑function so that ``manifest:application:debuggable`` and
        # ``MANIFEST:APPLICATION:DEBUGGABLE`` become the same fingerprint.
        finding = build_finding(
            context,
            rule_id=rule_id,
            title=title,
            issue_key=issue_key,
            category=category,
            severity=severity,
            description=description,
            source_location=source_location,
            evidence=evidence,
        )
        result.findings.append(finding)

    # --- skipped_reasons and errors from the report ---
    result.skipped_reasons = list(document.get("skipped_reasons", []))
    result.diagnostics = [str(e) for e in document.get("errors", [])]

    # --- provenance / engine metadata ---
    result.engine_metadata = {
        "catalogue_digest": catalogue_digest,
        "rule_count": document.get("catalogue", {}).get("rule_count"),
        "engine_version": document.get("engine_version"),
    }

    return result
