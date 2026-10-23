"""The normalizer of the Androguard report.

The Androguard runner program (in the worker) analyses the APK with the
Androguard library and writes a JSON document with a documented format
(``droidtrace.androguard.report/1.0``). This normalizer turns that document
into normalized findings.

The observations produced here are *observations*, not judgements: they say
"the manifest declares this permission", not "this application is dangerous".
The detectors that turn observations into judged findings are Phase 05's
work; Phase 04 establishes the contract and integrates the real output.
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
    manifest_location,
    parse_json_report,
)

#: The format of the report the runner program writes.
REPORT_FORMAT = "droidtrace.androguard.report/1.0"

#: The schema version this normalizer understands.
SUPPORTED_SCHEMA_VERSIONS = ("1.0",)

#: The permissions that are considered sensitive. The list is only used to
#: label an observation; it never changes the severity of the finding.
SENSITIVE_PERMISSION_MARKERS = (
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "RECORD_AUDIO",
    "READ_CONTACTS",
    "READ_CALL_LOG",
    "CAMERA",
    "READ_PHONE_STATE",
    "ACCESS_FINE_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
)


def _string_list(value: Any) -> list[str]:
    """Read a list of strings, tolerating a missing or malformed field."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _add_manifest_metadata_finding(
    result: NormalizedResult,
    manifest: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """One observation of the manifest's identity and build attributes.

    The package identifier, the version and the SDK levels are facts the
    runner program read from the manifest. They are persisted as an
    observation so that later phases can compare them and match artifacts
    that declare the same package, without going back to the raw report.

    The finding is emitted when the manifest parsed, even if some attributes
    are missing: a missing attribute is recorded as absent, not guessed.
    """
    package = manifest.get("package")
    data: dict[str, Any] = {
        "package": package if isinstance(package, str) else None,
        "version_code": manifest.get("version_code"),
        "version_name": manifest.get("version_name"),
        "min_sdk": manifest.get("min_sdk"),
        "target_sdk": manifest.get("target_sdk"),
        "max_sdk": manifest.get("max_sdk"),
    }
    evidence = EvidenceRef(
        type=EvidenceType.MANIFEST,
        identifier=package if isinstance(package, str) else "",
        description="the manifest declares the package and its build attributes",
        location=manifest_location("manifest", "package"),
        raw_output_object_id=context.raw_output_object_id,
        raw_output_sha256=context.raw_output_sha256,
        data=data,
    )
    result.findings.append(
        build_finding(
            context,
            rule_id="androguard.observation.manifest_metadata",
            title="The manifest declares the application identity",
            issue_key="manifest-metadata",
            category="manifest",
            severity=NormalizedSeverity.INFO,
            classification=EvidenceClassification.OBSERVED,
            evidence_strength=EvidenceStrength.CONFIRMED,
            description=(
                "The manifest declares the package identifier, the version and the "
                "SDK levels the application was built for."
            ),
            source_location=manifest_location("manifest", "package"),
            evidence=(evidence,),
        )
    )


def _add_permission_findings(
    result: NormalizedResult,
    manifest: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """One observation per declared permission."""
    for permission in _string_list(manifest.get("permissions")):
        sensitive = any(marker in permission for marker in SENSITIVE_PERMISSION_MARKERS)
        evidence = EvidenceRef(
            type=EvidenceType.MANIFEST,
            identifier=permission,
            description="the permission is declared in the manifest",
            location=manifest_location("uses-permission", "name"),
            raw_output_object_id=context.raw_output_object_id,
            raw_output_sha256=context.raw_output_sha256,
            data={"permission": permission},
        )
        result.findings.append(
            build_finding(
                context,
                rule_id="androguard.observation.permission",
                title=f"The application declares the permission {permission}",
                issue_key=f"permission:{permission}",
                category="permission",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.CONFIRMED,
                description=(
                    "The AndroidManifest.xml of the application declares this permission."
                ),
                source_location=manifest_location("uses-permission", "name"),
                evidence=(evidence,),
                tags=("sensitive-permission",) if sensitive else (),
            )
        )


def _add_component_findings(
    result: NormalizedResult,
    manifest: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """One observation per exported component."""
    for element, key in (
        ("activity", "activities"),
        ("activity-alias", "activity_aliases"),
        ("service", "services"),
        ("receiver", "receivers"),
        ("provider", "providers"),
    ):
        for name in _string_list(manifest.get(key)):
            evidence = EvidenceRef(
                type=EvidenceType.MANIFEST,
                identifier=name,
                description="the component is declared as exported in the manifest",
                location=manifest_location(element, "exported"),
                raw_output_object_id=context.raw_output_object_id,
                raw_output_sha256=context.raw_output_sha256,
                data={"component": name, "kind": element},
            )
            result.findings.append(
                build_finding(
                    context,
                    rule_id="androguard.observation.exported_component",
                    title=f"The component {name} is exported",
                    issue_key=f"component:{name}",
                    category="component",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.OBSERVED,
                    evidence_strength=EvidenceStrength.CONFIRMED,
                    description=(
                        "The manifest declares this component with android:exported=true, "
                        "which makes it reachable by other applications."
                    ),
                    source_location=manifest_location(element, "exported"),
                    evidence=(evidence,),
                )
            )


def _add_flag_findings(
    result: NormalizedResult,
    manifest: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """One observation per reported application attribute."""
    flags = manifest.get("application_flags")
    if not isinstance(flags, dict):
        return
    for flag in ("debuggable", "usesCleartextTraffic", "allowBackup"):
        if not flags.get(flag):
            continue
        evidence = EvidenceRef(
            type=EvidenceType.MANIFEST,
            identifier=flag,
            description="the application attribute is set in the manifest",
            location=manifest_location("application", flag),
            raw_output_object_id=context.raw_output_object_id,
            raw_output_sha256=context.raw_output_sha256,
            data={"flag": flag, "value": True},
        )
        result.findings.append(
            build_finding(
                context,
                rule_id="androguard.observation.application_flag",
                title=f"The application sets {flag}",
                issue_key=f"application-flag:{flag}",
                category="manifest",
                severity=NormalizedSeverity.LOW,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.CONFIRMED,
                description=f"The manifest sets android:{flag} on the application element.",
                source_location=manifest_location("application", flag),
                evidence=(evidence,),
            )
        )


def _add_native_library_findings(
    result: NormalizedResult,
    analysis: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """One observation per native library."""
    for library in _string_list(analysis.get("native_libraries")):
        location = SourceLocation(
            type=SourceLocationType.ARCHIVE_MEMBER,
            path=library,
            archive_member=library,
        )
        evidence = EvidenceRef(
            type=EvidenceType.NATIVE,
            identifier=library,
            description="the archive member is a native library",
            location=location,
            raw_output_object_id=context.raw_output_object_id,
            raw_output_sha256=context.raw_output_sha256,
            data={"library": library},
        )
        result.findings.append(
            build_finding(
                context,
                rule_id="androguard.observation.native_library",
                title=f"The application ships the native library {library}",
                issue_key=f"native-library:{library}",
                category="native",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.CONFIRMED,
                source_location=location,
                evidence=(evidence,),
            )
        )


def _add_dex_findings(
    result: NormalizedResult,
    analysis: dict[str, Any],
    context: NormalizationContext,
) -> None:
    """The observations the DEX files yield, and the gaps they leave."""
    dex_files = analysis.get("dex")
    if not isinstance(dex_files, list):
        raise RawReportError("the Androguard report has no DEX section")
    if not dex_files:
        result.coverage["dex_classes"] = 0.0
        result.skipped_reasons.append("no_dex_found")

    for dex in dex_files:
        if not isinstance(dex, dict):
            continue
        name = str(dex.get("name") or "classes.dex")
        if not dex.get("parsed", False):
            reason = str(dex.get("error") or "the DEX file could not be parsed")
            result.diagnostics.append(f"{name}: {reason}")
            result.skipped_reasons.append(f"dex_not_parsed:{name}")
            result.coverage["dex_classes"] = 0.0
            location = SourceLocation(
                type=SourceLocationType.ARCHIVE_MEMBER,
                path=name,
                archive_member=name,
            )
            evidence = EvidenceRef(
                type=EvidenceType.DEX,
                identifier=name,
                description="the DEX file could not be parsed",
                location=location,
                raw_output_object_id=context.raw_output_object_id,
                raw_output_sha256=context.raw_output_sha256,
                data={"error": reason[:512]},
            )
            result.findings.append(
                build_finding(
                    context,
                    rule_id="androguard.observation.parse_failure",
                    title=f"The DEX file {name} could not be parsed",
                    issue_key=f"dex-parse-failure:{name}",
                    category="other",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.OBSERVED,
                    evidence_strength=EvidenceStrength.CONFIRMED,
                    description=(
                        "The DEX file is part of the artifact but Androguard could not "
                        "parse it, so its contents were not analysed."
                    ),
                    source_location=location,
                    evidence=(evidence,),
                )
            )
            continue

        result.coverage["dex_classes"] = 1.0
        result.coverage["dex_strings"] = 1.0

        for url in _string_list(dex.get("urls")):
            location = SourceLocation(
                type=SourceLocationType.STRING,
                path=name,
                archive_member=name,
            )
            evidence = EvidenceRef(
                type=EvidenceType.URL,
                identifier=url,
                description="the URL appears in the string pool of the DEX file",
                location=location,
                raw_output_object_id=context.raw_output_object_id,
                raw_output_sha256=context.raw_output_sha256,
                data={"url": url},
            )
            result.findings.append(
                build_finding(
                    context,
                    rule_id="androguard.observation.url",
                    title=f"The DEX file contains the URL {url}",
                    issue_key=f"url:{url}",
                    category="network",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.OBSERVED,
                    evidence_strength=EvidenceStrength.CONFIRMED,
                    source_location=location,
                    evidence=(evidence,),
                )
            )


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn an Androguard report into normalized findings."""
    document = parse_json_report(raw)

    report_format = document.get("report_format")
    if report_format != REPORT_FORMAT:
        raise RawReportError(
            f"unexpected Androguard report format {report_format!r}; "
            f"this normalizer understands {REPORT_FORMAT!r}"
        )
    schema_version = str(document.get("report_schema_version", ""))
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise RawReportError(f"unsupported Androguard report schema version {schema_version!r}")

    analysis = document.get("analysis")
    if not isinstance(analysis, dict):
        raise RawReportError("the Androguard report has no analysis section")

    manifest = analysis.get("manifest")
    if not isinstance(manifest, dict):
        raise RawReportError("the Androguard report has no manifest section")

    result = NormalizedResult()

    if not manifest.get("parsed", False):
        reason = str(manifest.get("error") or "the manifest could not be parsed")
        result.diagnostics.append(f"manifest: {reason}")
        result.skipped_reasons.append("manifest_not_parsed")
        result.coverage["manifest"] = 0.0
    else:
        result.coverage["manifest"] = 1.0
        result.coverage.setdefault("permissions", 1.0)
        _add_manifest_metadata_finding(result, manifest, context)
        _add_permission_findings(result, manifest, context)
        _add_component_findings(result, manifest, context)
        _add_flag_findings(result, manifest, context)

    _add_native_library_findings(result, analysis, context)
    _add_dex_findings(result, analysis, context)
    return result


def normalize_v1_1_0(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """The Androguard mapping of normalizer version 1.1.0.

    Version 1.1.0 reports the coverage of the DEX *methods* separately from
    the coverage of the DEX classes, so that a report that parsed the class
    table but not the method table is visible as a gap.
    """
    result = normalize(raw, context)
    document = parse_json_report(raw)
    dex_files = document.get("analysis", {}).get("dex", [])
    if not isinstance(dex_files, list) or not dex_files:
        result.coverage["dex_methods"] = 0.0
        return result
    parsed = sum(1 for entry in dex_files if isinstance(entry, dict) and entry.get("parsed"))
    result.coverage["dex_methods"] = round(parsed / len(dex_files), 4)
    return result


__all__ = [
    "REPORT_FORMAT",
    "SUPPORTED_SCHEMA_VERSIONS",
    "normalize",
    "normalize_v1_1_0",
]
