"""The normalizer of the APKiD report.

APKiD identifies packers, compilers, obfuscators and other traits of an
Android artifact. Its output is preserved verbatim as the raw report; this
normalizer turns it into normalized findings.

Two rules are absolute here:

* **An indicator is not a verdict.** A packer or an obfuscator is a
  heuristic identification; it says nothing about whether the application is
  malicious. The finding therefore carries the classification
  ``heuristic`` and the severity ``info``.
* **The native attribution is kept.** The APKiD rule that matched is
  recorded in the finding, so an analyst can go back to the rule and to the
  raw report.
"""

from __future__ import annotations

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

#: The format of the native APKiD JSON report.
REPORT_FORMAT = "apkid.json/1.0"

#: The categories APKiD reports. They are all *traits* of the artifact, not
#: verdicts about it.
INDICATOR_CATEGORIES = (
    "compiler",
    "packer",
    "protector",
    "obfuscator",
    "dropper",
    "embedded",
    "manipulator",
    "anti_vm",
    "anti_debug",
    "anti_disassembly",
    "abnormal",
    "internal",
    "file_type",
)

#: The separator APKiD uses between the archive and the member it scanned.
MEMBER_SEPARATOR = "!"


def _member_path(filename: str) -> str:
    """The archive member an APKiD match belongs to.

    APKiD reports ``<path of the input>!<member>``. The path of the input is
    the worker's scratch path, which must never reach a finding: it is
    nondeterministic and it leaks the layout of the worker.
    """
    if MEMBER_SEPARATOR in filename:
        return filename.rsplit(MEMBER_SEPARATOR, 1)[1]
    return filename


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn an APKiD report into normalized findings."""
    document = parse_json_report(raw)

    if "apkid_version" not in document:
        raise RawReportError("the APKiD report does not carry a version")
    files = document.get("files")
    if not isinstance(files, list):
        raise RawReportError("the APKiD report has no file list")

    result = NormalizedResult()
    result.coverage["archive_members"] = 1.0
    result.engine_metadata["apkid_version"] = str(document.get("apkid_version"))
    if "rules_sha256" in document:
        result.engine_metadata["apkid_rules_sha256"] = str(document.get("rules_sha256"))

    for entry in files:
        if not isinstance(entry, dict):
            continue
        filename = str(entry.get("filename") or "")
        matches = entry.get("matches")
        if not isinstance(matches, dict):
            continue
        member = _member_path(filename)
        for category, values in matches.items():
            if not isinstance(values, list):
                continue
            for value in values:
                if not isinstance(value, str):
                    continue
                indicator = f"{category}:{value}"
                evidence = EvidenceRef(
                    type=EvidenceType.RULE_MATCH,
                    identifier=indicator,
                    description=f"APKiD matched the {category} indicator {value!r}",
                    location=SourceLocation(
                        type=SourceLocationType.ARCHIVE_MEMBER,
                        path=member,
                        archive_member=member,
                    ),
                    raw_output_object_id=context.raw_output_object_id,
                    raw_output_sha256=context.raw_output_sha256,
                    data={"category": category, "indicator": value, "member": member},
                )
                result.findings.append(
                    build_finding(
                        context,
                        rule_id=f"apkid.indicator.{category}",
                        title=f"APKiD reports the {category} indicator {value}",
                        issue_key=f"apkid:{category}:{value}",
                        category="other",
                        severity=NormalizedSeverity.INFO,
                        classification=EvidenceClassification.HEURISTIC,
                        evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                        description=(
                            "APKiD identified this trait of the artifact. A packer, a "
                            "compiler or an obfuscator is an indicator about the binary, "
                            "not a judgement about the application."
                        ),
                        rule_version=context.ruleset_version,
                        source_location=SourceLocation(
                            type=SourceLocationType.ARCHIVE_MEMBER,
                            path=member,
                            archive_member=member,
                        ),
                        evidence=(evidence,),
                        tags=(f"apkid-{category}",),
                    )
                )

    if not result.findings:
        result.coverage["archive_members"] = 1.0

    return result


def normalize_v1_1_0(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """The APKiD mapping of normalizer version 1.1.0.

    The mapping is unchanged in this version: APKiD's indicators are
    indicators, and there was nothing to correct. The version exists so that
    a stored report can be re-normalized with a *different* version, which
    is what proves that the previous representation is preserved.
    """
    return normalize(raw, context)


__all__ = ["INDICATOR_CATEGORIES", "REPORT_FORMAT", "normalize", "normalize_v1_1_0"]
