"""Grouping of observations that describe the same issue.

Grouping is a *convenience*: it lets the UI and the scoring show one row per
issue instead of one row per engine observation. It never merges the
observations. Every member of a group keeps its own identity, its own
evidence, its own engine and its own raw report, and every member is still
stored as a finding.

The kinds of group are distinguished explicitly:

``same_rule_duplicate``
    The same rule fired more than once for the same issue.

``cross_engine_agreement``
    Independent engines observed the same issue.

``similar``
    The same engine reported the same issue with a different rule.

``correlated``
    The evidence of the members is not independently conclusive, so the
    group is a hint and not a confirmation.

Cross-engine agreement is **never** a confirmation. A group says
``constitutes_confirmation = False``, always: two engines agreeing is
corroboration, not proof.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from droidtrace_evidence.fingerprint import group_key
from droidtrace_evidence.models import (
    EvidenceStrength,
    Finding,
    FindingGroup,
    FindingGroupMember,
    GroupKind,
)

#: The evidence strengths that make a member conclusive on its own.
CONCLUSIVE_STRENGTHS = (EvidenceStrength.CONFIRMED, EvidenceStrength.CORROBORATED)


def _relation(finding: Finding, primary: Finding) -> str:
    """How a member relates to the primary member of its group."""
    if finding.finding_id == primary.finding_id:
        return "primary"
    if finding.engine != primary.engine:
        return "cross_engine"
    return "similar"


def _same_fingerprint(left: Finding, right: Finding) -> bool:
    """Whether two findings are the same observation."""
    return left.finding_id == right.finding_id


def group_findings(
    findings: Iterable[Finding],
    *,
    created_at: datetime | None = None,
) -> list[FindingGroup]:
    """Group the findings that describe the same issue.

    Only groups with more than one member are returned: a group of one is
    the finding itself and would only add noise.
    """
    moment = created_at or datetime.now(UTC)
    buckets: dict[str, list[Finding]] = {}
    for finding in findings:
        key = group_key(finding.source_artifact.sha256, finding.issue_key)
        buckets.setdefault(key, []).append(finding)

    groups: list[FindingGroup] = []
    for key, members in buckets.items():
        if len(members) < 2:
            continue
        members = sorted(members, key=lambda item: (item.engine, item.finding_id))
        primary = members[0]

        distinct_engines = tuple(sorted({member.engine for member in members}))
        fingerprints = {member.finding_id for member in members}
        strengths = {member.evidence_strength for member in members}

        if len(fingerprints) == 1:
            kind = GroupKind.SAME_RULE_DUPLICATE
        elif len(distinct_engines) > 1:
            kind = GroupKind.CROSS_ENGINE_AGREEMENT
        elif len(fingerprints) < len(members):
            kind = GroupKind.SAME_RULE_DUPLICATE
        else:
            kind = GroupKind.SIMILAR

        if not strengths & set(CONCLUSIVE_STRENGTHS):
            # Nothing in the group is conclusive on its own: the group is a
            # correlation, not a confirmation.
            kind = GroupKind.CORRELATED

        group_members = tuple(
            FindingGroupMember(
                finding_id=member.finding_id,
                engine=member.engine,
                fingerprint=member.finding_id,
                relation=_relation(member, primary),
                independently_conclusive=member.evidence_strength in CONCLUSIVE_STRENGTHS,
            )
            for member in members
        )

        groups.append(
            FindingGroup(
                group_id=key,
                kind=kind,
                issue_key=primary.issue_key,
                primary_finding_id=primary.finding_id,
                members=group_members,
                distinct_engines=distinct_engines,
                constitutes_confirmation=False,
                created_at=moment,
            )
        )

    groups.sort(key=lambda group: group.group_id)
    return groups


__all__ = ["CONCLUSIVE_STRENGTHS", "group_findings"]
