"""The normalizer of the Quark Engine report.

Quark evaluates behavioural rules against an APK and reports, for every rule
it evaluated, a score and the evidence it collected. The report is preserved
verbatim; this normalizer turns it into normalized findings.

Two rules are absolute here:

* **Quark's score stays Quark's.** The rule score, the weighted score and
  the report's threat level are recorded as the *native* values. They are
  never turned into DroidTrace's severity or into DroidTrace's triage score:
  a native malware score is not a calibrated probability (AGENTS.md 1.4).
* **An evaluated rule is not a finding.** Quark reports every rule it
  evaluated, including the ones that did not match. Only the rules that
  actually produced an observation become findings.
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

#: The format of the native Quark JSON report.
REPORT_FORMAT = "quark.json/1.0"

#: The fields of a rule entry that hold the evidence Quark collected.
EVIDENCE_FIELDS = ("permissions", "native_api", "combination", "sequence", "register")


def _confidence(value: Any) -> float | None:
    """Read Quark's confidence, which it reports as a percentage string."""
    if isinstance(value, int | float):
        return max(0.0, min(1.0, float(value)))
    if isinstance(value, str):
        text = value.strip().rstrip("%")
        try:
            number = float(text)
        except ValueError:
            return None
        return max(0.0, min(1.0, number / 100.0))
    return None


def _rule_identifier(rule: str) -> str:
    """The rule reference, without the file extension."""
    if rule.endswith(".json"):
        return rule[: -len(".json")]
    return rule


def _evidence_location(api: dict[str, Any]) -> SourceLocation:
    """The location of an API that Quark matched."""
    class_name = api.get("class")
    method = api.get("method")
    descriptor = api.get("descriptor")
    return SourceLocation(
        type=SourceLocationType.DEX_METHOD,
        path="classes.dex",
        class_name=str(class_name) if class_name else None,
        method_name=str(method) if method else None,
        method_descriptor=str(descriptor) if descriptor else None,
    )


def _issue_key(entry: dict[str, Any], crime: str, rule: str) -> str:
    """The engine-independent identity of what the rule observed.

    A rule that matched a native API is about that API; a rule that matched
    only the permission stage is about the permission the application asked
    for. That is the same fact another engine observes when it reports the
    permission, so the two can be grouped as a corroboration.
    """
    native_api = entry.get("native_api")
    if isinstance(native_api, list) and native_api:
        first = native_api[0]
        if isinstance(first, dict):
            class_name = str(first.get("class") or "")
            method = str(first.get("method") or "")
            if class_name or method:
                return f"api:{class_name}->{method}"

    permissions = entry.get("permissions")
    if isinstance(permissions, list) and permissions:
        names = sorted(str(item) for item in permissions)
        if len(names) == 1:
            return f"permission:{names[0]}"
        return "permission-set:" + ",".join(names)

    return f"behaviour:{crime}" if crime else f"quark-rule:{rule}"


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a Quark report into normalized findings."""
    document = parse_json_report(raw)

    if "crimes" not in document:
        raise RawReportError("the Quark report has no 'crimes' section")
    crimes = document.get("crimes")
    if not isinstance(crimes, list):
        raise RawReportError("the 'crimes' section of the Quark report is not a list")

    result = NormalizedResult()
    result.engine_metadata["quark_threat_level"] = document.get("threat_level")
    result.engine_metadata["quark_total_score"] = document.get("total_score")

    evaluated = 0
    triggered = 0

    for entry in crimes:
        if not isinstance(entry, dict):
            continue
        evaluated += 1

        evidence_items: list[EvidenceRef] = []
        for field_name in EVIDENCE_FIELDS:
            values = entry.get(field_name)
            if not isinstance(values, list) or not values:
                continue
            for value in values:
                if not isinstance(value, str | dict):
                    evidence_items.append(
                        EvidenceRef(
                            type=EvidenceType.RULE_MATCH,
                            identifier=str(value)[:2048],
                            description=f"the rule matched the {field_name} check",
                            location=SourceLocation(
                                type=SourceLocationType.UNKNOWN,
                                unavailable_reason=(
                                    "the rule did not report a class, a method or a member"
                                ),
                            ),
                            raw_output_object_id=context.raw_output_object_id,
                            raw_output_sha256=context.raw_output_sha256,
                            data={"check": field_name},
                        )
                    )
                    continue
                if isinstance(value, str):
                    evidence_items.append(
                        EvidenceRef(
                            type=EvidenceType.RULE_MATCH,
                            identifier=value[:2048],
                            description=f"the rule matched the {field_name} check",
                            location=SourceLocation(
                                type=SourceLocationType.UNKNOWN,
                                unavailable_reason=(
                                    "the rule did not report a class, a method or a member"
                                ),
                            ),
                            raw_output_object_id=context.raw_output_object_id,
                            raw_output_sha256=context.raw_output_sha256,
                            data={"check": field_name},
                        )
                    )
                    continue
                evidence_items.append(
                    EvidenceRef(
                        type=EvidenceType.DEX,
                        identifier=(
                            f"{value.get('class', '')}->{value.get('method', '')}".strip("->")
                        )[:2048],
                        description=f"the rule matched the {field_name} check",
                        location=_evidence_location(value),
                        raw_output_object_id=context.raw_output_object_id,
                        raw_output_sha256=context.raw_output_sha256,
                        data={"check": field_name},
                    )
                )

        if not evidence_items:
            # The rule was evaluated but produced no observation. It is not a
            # finding; it is part of the coverage.
            continue

        triggered += 1
        rule = str(entry.get("rule") or "")
        crime = str(entry.get("crime") or "")
        labels = entry.get("label")
        label_values = (
            tuple(str(item) for item in labels if isinstance(item, str))
            if isinstance(labels, list)
            else ()
        )

        score = entry.get("score")
        native_score = float(score) if isinstance(score, int | float) else None

        location = evidence_items[0].location
        result.findings.append(
            build_finding(
                context,
                rule_id=f"quark.rule.{_rule_identifier(rule)}",
                title=crime or f"Quark rule {rule} matched",
                issue_key=_issue_key(entry, crime, rule),
                category="other",
                severity=NormalizedSeverity.INFO,
                native_score=native_score,
                confidence=_confidence(entry.get("confidence")),
                classification=EvidenceClassification.INFERRED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "Quark Engine matched a behavioural rule against the artifact. The "
                    "rule's own score is kept as the native score and is not a "
                    "calibrated probability."
                ),
                rule_version=context.ruleset_version,
                rule_title=crime or None,
                source_location=location,
                evidence=tuple(evidence_items),
                tags=label_values,
            )
        )

    result.coverage["behavioural_rules"] = 1.0 if evaluated else 0.0
    result.engine_metadata["rules_evaluated"] = evaluated
    result.engine_metadata["rules_triggered"] = triggered
    if evaluated == 0:
        result.skipped_reasons.append("no_rules_evaluated")

    return result


def normalize_v1_1_0(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """The Quark mapping of normalizer version 1.1.0.

    Version 1.1.0 adds the report's own threat level to every finding as its
    ``native_severity``. The level belongs to the *run*, not to a single
    rule, so it is kept apart from the normalized severity; version 1.0.0
    left it empty.
    """
    result = normalize(raw, context)
    threat_level = result.engine_metadata.get("quark_threat_level")
    if not threat_level:
        return result
    result.findings = [
        finding.model_copy(update={"native_severity": str(threat_level)})
        for finding in result.findings
    ]
    return result


__all__ = ["EVIDENCE_FIELDS", "REPORT_FORMAT", "normalize", "normalize_v1_1_0"]
