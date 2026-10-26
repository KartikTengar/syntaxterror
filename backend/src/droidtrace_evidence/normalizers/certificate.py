"""The normalizer of the certificate report (Phase 06).

The report is written by ``certificate_runner``. It records the certificates
that are *present* in the APK's v1 (JAR) signature files and in the v2/v3/v3.1
APK Signing Block, and the network-security configuration when the package
carries one.

Two distinctions are kept throughout:

* a certificate carried by the package is not proof that a signature
  verification passed, and
* a missing signer is an observation about the archive only when the archive
  was actually readable; it is never inferred from a failed read.

The signer finding carries a ``certificate`` evidence item whose identifier is
the SHA-256 of the DER certificate. That is the identifier the graph and the
APK comparison consume; a subject string is not treated as an identity.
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

REPORT_FORMAT = "droidtrace.certificate.report/1.0"
SUPPORTED_SCHEMA_VERSIONS = ("1.0",)

#: The maximum length of an inline string in an evidence item.
_MAX_TEXT = 2000


def _text(value: Any) -> str | None:
    """A bounded string, or None when the report did not carry one."""
    if value is None:
        return None
    text = str(value)
    return text[:_MAX_TEXT]


def _certificate_location() -> SourceLocation:
    return SourceLocation(
        type=SourceLocationType.CERTIFICATE,
        path="APK signing material",
        unavailable_reason=None,
    )


def _config_location() -> SourceLocation:
    return SourceLocation(
        type=SourceLocationType.RESOURCE_PATH,
        path="network security configuration",
    )


def _signer_findings(
    document: dict[str, Any],
    context: NormalizationContext,
    result: NormalizedResult,
) -> None:
    """One finding per distinct signer certificate."""
    signers = document.get("signers")
    if not isinstance(signers, list):
        raise RawReportError("the certificate report has no signers list")

    verification = document.get("verification")
    verification = verification if isinstance(verification, dict) else {}
    verified = verification.get("signature_verified") is True

    seen: set[str] = set()
    for signer in signers:
        if not isinstance(signer, dict):
            continue
        digest = signer.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            result.skipped_reasons.append(
                "a signer record did not carry a SHA-256 certificate digest"
            )
            continue
        digest = digest.lower()
        if digest in seen:
            continue
        seen.add(digest)

        subject = _text(signer.get("subject"))
        issuer = _text(signer.get("issuer"))
        sources = [str(source) for source in signer.get("sources", []) if isinstance(source, str)]
        evidence = EvidenceRef(
            type=EvidenceType.CERTIFICATE,
            identifier=digest,
            description=(
                f"Signing certificate {digest[:16]}…" + (f" ({subject})" if subject else "")
            ),
            location=_certificate_location(),
            data={
                "algorithm": "sha256",
                "subject_kind": "certificate",
                "subject": subject,
                "issuer": issuer,
                "serial_number": _text(signer.get("serial_number")),
                "sources": sources[:8],
                "signature_verified": verified,
            },
        )
        result.findings.append(
            build_finding(
                context,
                rule_id="certificates.signer",
                title=f"Signing certificate present: {digest[:12]}",
                issue_key=f"certificate:{digest}",
                category="certificates",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The package carries this signing certificate in its v1 or "
                    "v2/v3/v3.1 signing material. The certificate's presence is "
                    "observed directly; a passing signature verification is a "
                    "separate claim and is recorded in the report's verification "
                    "section."
                ),
                source_location=_certificate_location(),
                evidence=(evidence,),
                tags=("certificate", "signing"),
            )
        )

    if not signers and document.get("input_readable") is True:
        result.findings.append(
            build_finding(
                context,
                rule_id="certificates.no_signer",
                title="No signing certificate found",
                issue_key="certificate:none",
                category="certificates",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The archive was read and no v1, v2, v3 or v3.1 signer "
                    "certificate was found. This is an observation about the "
                    "archive, not proof that the package was never signed."
                ),
                source_location=_certificate_location(),
                tags=("certificate", "unsigned"),
            )
        )


def _network_security_config_findings(
    document: dict[str, Any],
    context: NormalizationContext,
    result: NormalizedResult,
) -> None:
    """Observations from the network security configuration, when present."""
    config = document.get("network_security_config")
    if not isinstance(config, dict):
        return
    location = _config_location()

    if config.get("cleartext_traffic_permitted") is True:
        result.findings.append(
            build_finding(
                context,
                rule_id="certificates.network_security_config.cleartext_permitted",
                title="Network security config permits cleartext traffic",
                issue_key="network_security_config:cleartext_traffic_permitted",
                category="network_security",
                severity=NormalizedSeverity.LOW,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The package's network security configuration sets "
                    "cleartextTrafficPermitted=true. The setting permits cleartext "
                    "traffic; it does not prove that cleartext traffic is used."
                ),
                source_location=location,
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier="cleartextTrafficPermitted=true",
                        description="network security configuration value",
                        location=location,
                        data={"setting": "cleartextTrafficPermitted", "value": True},
                    ),
                ),
                tags=("network_security_config",),
            )
        )

    if config.get("debug_only_trust") is True:
        result.findings.append(
            build_finding(
                context,
                rule_id="certificates.network_security_config.debug_trust",
                title="Network security config contains debug-only trust overrides",
                issue_key="network_security_config:debug_overrides",
                category="network_security",
                severity=NormalizedSeverity.LOW,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The network security configuration contains a debug-overrides "
                    "section. Android applies it only to debuggable builds; its "
                    "presence in this archive does not prove the released build is "
                    "debuggable."
                ),
                source_location=location,
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier="debug-overrides",
                        description="network security configuration section",
                        location=location,
                        data={"section": "debug-overrides"},
                    ),
                ),
                tags=("network_security_config",),
            )
        )

    anchors = config.get("custom_trust_anchors")
    if isinstance(anchors, list) and anchors:
        result.findings.append(
            build_finding(
                context,
                rule_id="certificates.network_security_config.custom_trust_anchors",
                title="Network security config declares custom trust anchors",
                issue_key="network_security_config:custom_trust_anchors",
                category="network_security",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The network security configuration declares trust anchors other "
                    "than the system store. The declared sources are recorded; the "
                    "certificates they resolve to are not read by this engine."
                ),
                source_location=location,
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier="custom trust anchors",
                        description="network security configuration trust sources",
                        location=location,
                        data={"trust_anchor_sources": [str(source) for source in anchors[:16]]},
                    ),
                ),
                tags=("network_security_config", "trust_anchors"),
            )
        )


def normalize(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a certificate report into normalized findings."""
    document = parse_json_report(raw)
    if document.get("report_format") != REPORT_FORMAT:
        raise RawReportError(
            f"unexpected report format {document.get('report_format')!r}; "
            f"this normalizer understands {REPORT_FORMAT!r}"
        )
    if str(document.get("report_schema_version")) not in SUPPORTED_SCHEMA_VERSIONS:
        raise RawReportError(
            "unsupported certificate report schema version "
            f"{document.get('report_schema_version')!r}"
        )

    result = NormalizedResult()
    result.coverage["certificate_scan"] = (
        1.0 if document.get("input_readable") is True and document.get("complete") is True else 0.0
    )
    result.skipped_reasons = [
        str(reason) for reason in document.get("skipped_reasons", []) if reason
    ]
    result.engine_metadata = {
        "input_readable": document.get("input_readable"),
        "complete": document.get("complete"),
        "signer_count": document.get("signer_count"),
        "signature_schemes": document.get("signature_schemes", []),
        "verification": document.get("verification", {}),
        "limitations": document.get("limitations", []),
    }

    if document.get("input_readable") is not True:
        result.skipped_reasons.append(
            "the input was not readable as a ZIP archive, so no signing evidence was collected"
        )
        return result

    _signer_findings(document, context, result)
    _network_security_config_findings(document, context, result)
    return result


__all__ = ["REPORT_FORMAT", "SUPPORTED_SCHEMA_VERSIONS", "normalize"]
