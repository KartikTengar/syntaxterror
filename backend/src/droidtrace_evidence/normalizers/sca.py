"""The normalizer of the SCA report (Phase 06).

The SCA runner reports two distinct kinds of component evidence:

* **Tier A** — components supplied by the build provenance (lockfile, Maven
  metadata, version catalogue). Their coordinate and version are declared by
  that metadata.
* **Tier B** — library families inferred from DEX namespace signatures. The
  APK does not carry the artifact version, so a Tier B component is recorded
  with a null version and ``version_state=version_unknown``. A version is
  never invented to make a component look resolved.

Vulnerability matches are separate observations. A match is tied to the
recorded offline snapshot; the normalizer never turns a missing snapshot, an
unknown version or a non-match into a "clean" finding.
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

REPORT_FORMAT = "droidtrace.sca.report/1.0"
SUPPORTED_SCHEMA_VERSIONS = ("1.0",)

_MAX_TEXT = 2000


def _coordinate(group: Any, name: Any, version: Any) -> str | None:
    """The rendered coordinate, or None when the report gave no identity."""
    if not isinstance(group, str) or not isinstance(name, str):
        return None
    if not group.strip() or not name.strip():
        return None
    return f"{group}:{name}" + (f":{version}" if version else "")


def _version_state(component: dict[str, Any]) -> str:
    state = component.get("version_state")
    if isinstance(state, str) and state.strip():
        return state.strip()
    return "version_unknown" if not component.get("version") else "identified"


def _component_finding(
    component: dict[str, Any],
    *,
    tier: str,
    context: NormalizationContext,
    result: NormalizedResult,
) -> None:
    group = component.get("group")
    name = component.get("name")
    coordinate = _coordinate(group, name, component.get("version"))
    if coordinate is None:
        result.skipped_reasons.append(
            f"a Tier {tier} component did not carry a group and name; it was not "
            "presented as a resolved coordinate"
        )
        return

    version = component.get("version")
    state = _version_state(component)
    confidence = component.get("confidence")
    method = component.get("identification_method") or f"tier_{tier.lower()}"
    example_classes = [
        str(item)[:_MAX_TEXT]
        for item in component.get("example_classes", [])
        if isinstance(item, str)
    ]
    evidence_data: dict[str, Any] = {
        "group": str(group),
        "name": str(name),
        "version": str(version) if version else None,
        "version_state": state,
        "tier": tier,
        "identification_method": str(method),
        "confidence": str(confidence) if confidence else None,
    }
    if component.get("purl"):
        evidence_data["purl"] = str(component["purl"])[:2048]
    if example_classes:
        evidence_data["example_classes"] = example_classes[:5]
    if component.get("status"):
        evidence_data["status"] = str(component["status"])

    if tier == "B":
        classification = EvidenceClassification.HEURISTIC
        strength = EvidenceStrength.WEAK
        description = (
            "The APK's DEX class names match a known library namespace. The "
            "family is identified; the artifact version is not carried by the "
            "APK, so the version remains unknown. The signature does not prove "
            "that the library is reachable or used at run time."
        )
    else:
        classification = EvidenceClassification.OBSERVED
        strength = EvidenceStrength.SINGLE_SOURCE
        description = (
            "The component is declared by the build provenance supplied for "
            "this analysis. A declaration is not proof that the version was the "
            "one resolved into the build."
        )

    result.findings.append(
        build_finding(
            context,
            rule_id=f"sca.component.tier_{tier.lower()}",
            title=f"Component: {coordinate}",
            issue_key=f"component:{coordinate}",
            category="supply_chain",
            severity=NormalizedSeverity.INFO,
            classification=classification,
            evidence_strength=strength,
            description=description,
            source_location=SourceLocation(
                type=SourceLocationType.PACKAGE_METADATA,
                path=("build provenance" if tier == "A" else "classes*.dex string pool"),
            ),
            evidence=(
                EvidenceRef(
                    type=EvidenceType.PACKAGE_METADATA,
                    identifier=coordinate,
                    description=f"Tier {tier} component identification",
                    data=evidence_data,
                ),
            ),
            tags=("sca", f"tier_{tier.lower()}"),
        )
    )


def _vulnerability_findings(
    document: dict[str, Any],
    context: NormalizationContext,
    result: NormalizedResult,
) -> None:
    matching = document.get("vulnerability_matching")
    if not isinstance(matching, dict):
        return
    snapshot_state = matching.get("state")
    snapshot_digest = matching.get("snapshot_digest")
    matches = matching.get("matches")
    if not isinstance(matches, list):
        return

    for match in matches:
        if not isinstance(match, dict):
            continue
        advisory_id = match.get("advisory_id")
        if not isinstance(advisory_id, str) or not advisory_id.strip():
            continue
        component = match.get("component")
        component = component if isinstance(component, dict) else {}
        group = component.get("group")
        name = component.get("name")
        version = component.get("version")
        coordinate = _coordinate(group, name, version) or "component"
        match_state = str(match.get("state") or "unknown")
        snapshot_id = match.get("_snapshot_id") or snapshot_digest
        canonical = f"{advisory_id}:{coordinate}"

        data: dict[str, Any] = {
            "advisory_id": advisory_id,
            "match_state": match_state,
            "snapshot_state": snapshot_state,
            "snapshot_id": str(snapshot_id) if snapshot_id else None,
            "group": group,
            "name": name,
            "version": version,
        }
        result.findings.append(
            build_finding(
                context,
                rule_id=f"sca.vulnerability.{match_state}",
                title=f"Advisory {advisory_id} matches {coordinate}",
                issue_key=f"advisory:{canonical}",
                category="supply_chain",
                severity=NormalizedSeverity.UNKNOWN,
                classification=(
                    EvidenceClassification.OBSERVED
                    if match_state == "exact_match"
                    else EvidenceClassification.INFERRED
                ),
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The component matched an advisory in the recorded offline "
                    "snapshot. "
                    + (
                        "The package and version satisfied the advisory range."
                        if match_state == "exact_match"
                        else "The advisory names the package but the version could "
                        "not be confirmed to satisfy the recorded range; this is a "
                        "candidate for analyst validation, not a confirmed "
                        "vulnerability."
                    )
                    + " No match is not proof that a component has no known "
                    "vulnerabilities."
                ),
                source_location=SourceLocation(
                    type=SourceLocationType.PACKAGE_METADATA,
                    path="offline OSV snapshot",
                ),
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier=advisory_id,
                        description=f"offline snapshot match ({match_state})",
                        data=data,
                    ),
                ),
                tags=("sca", "vulnerability"),
            )
        )


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn an SCA report into normalized findings."""
    document = parse_json_report(raw)
    if document.get("report_format") != REPORT_FORMAT:
        raise RawReportError(
            f"unexpected report format {document.get('report_format')!r}; "
            f"this normalizer understands {REPORT_FORMAT!r}"
        )
    if str(document.get("report_schema_version")) not in SUPPORTED_SCHEMA_VERSIONS:
        raise RawReportError(
            "unsupported SCA report schema version " f"{document.get('report_schema_version')!r}"
        )

    result = NormalizedResult()
    complete = document.get("complete") is True
    result.coverage["sca_component_scan"] = 1.0 if complete else 0.0
    matching = document.get("vulnerability_matching")
    matching_state = matching.get("state") if isinstance(matching, dict) else "not_configured"
    result.coverage["sca_vulnerability_matching"] = 1.0 if matching_state == "completed" else 0.0
    result.skipped_reasons = [
        str(reason) for reason in document.get("skipped_reasons", []) if reason
    ]
    result.engine_metadata = {
        "complete": complete,
        "dex_members_scanned": document.get("dex_members_scanned"),
        "tier_a_component_count": len(document.get("tier_a_components", []))
        if isinstance(document.get("tier_a_components"), list)
        else None,
        "tier_b_component_count": len(document.get("tier_b_identifications", []))
        if isinstance(document.get("tier_b_identifications"), list)
        else None,
        "vulnerability_matching_state": matching_state,
        "vulnerability_snapshot_digest": (
            matching.get("snapshot_digest") if isinstance(matching, dict) else None
        ),
        "limitations": document.get("limitations", []),
    }

    tier_a = document.get("tier_a_components")
    if isinstance(tier_a, list):
        for component in tier_a:
            if isinstance(component, dict):
                _component_finding(component, tier="A", context=context, result=result)

    tier_b = document.get("tier_b_identifications")
    if isinstance(tier_b, list):
        for component in tier_b:
            if isinstance(component, dict):
                _component_finding(component, tier="B", context=context, result=result)

    _vulnerability_findings(document, context, result)
    return result


__all__ = ["REPORT_FORMAT", "SUPPORTED_SCHEMA_VERSIONS", "normalize"]
