"""The normalizers of the Phase 07 safe-archive reports.

The five engines inspect an archive without extracting or executing an entry.
Their reports describe observations, not verdicts:

* a double extension is a naming observation,
* a nested archive is an embedded container, not a hidden payload,
* high entropy has legitimate causes,
* a packer or anti-analysis string is a heuristic signal, and
* an ELF header and JNI string match are static metadata, not a loaded library.

Every finding therefore keeps a ``heuristic`` or ``observed`` classification
that says what was actually established, and its description repeats the
limitation. The normalizers are pure functions of the raw report and the
context.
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

ZIP_INVENTORY_FORMAT = "droidtrace.zip_inventory.report/1.0"
NESTED_ARTIFACTS_FORMAT = "droidtrace.nested_artifacts.report/1.0"
ENTROPY_ANALYSIS_FORMAT = "droidtrace.entropy_analysis.report/1.0"
PACKER_SIGNALS_FORMAT = "droidtrace.packer_signals.report/1.0"
ELF_JNI_FORMAT = "droidtrace.elf_jni.report/1.0"

SUPPORTED_SCHEMA_VERSIONS = ("1.0",)
_MAX_TEXT = 2000


def _clip(value: Any) -> str:
    return str(value)[:_MAX_TEXT]


def _document(raw: bytes, report_format: str) -> dict[str, Any]:
    document = parse_json_report(raw)
    if document.get("report_format") != report_format:
        raise RawReportError(
            f"unexpected report format {document.get('report_format')!r}; "
            f"this normalizer understands {report_format!r}"
        )
    if str(document.get("report_schema_version")) not in SUPPORTED_SCHEMA_VERSIONS:
        raise RawReportError(
            f"unsupported report schema version {document.get('report_schema_version')!r}"
        )
    return document


def _base_result(document: dict[str, Any], result_key: str) -> NormalizedResult:
    result = NormalizedResult()
    complete = document.get("complete") is True
    result.coverage["archive_scan"] = 1.0 if complete else 0.0
    result.skipped_reasons = [
        str(reason) for reason in document.get("skipped_reasons", []) if reason
    ]
    result.engine_metadata = {
        "complete": complete,
        "mode": document.get("engine"),
        "input_sha256": document.get("input_sha256"),
        "limitations": document.get("limitations", []),
        "result_key": result_key,
    }
    return result


def _member_location(entry_name: str) -> SourceLocation:
    return SourceLocation(
        type=SourceLocationType.ARCHIVE_MEMBER,
        archive_member=entry_name[:_MAX_TEXT],
    )


def _inventory_summary(inventory: dict[str, Any]) -> dict[str, Any]:
    metadata = inventory.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    return {
        "total_entries": metadata.get("total_entries"),
        "has_scripts": metadata.get("has_scripts"),
        "has_executables": metadata.get("has_executables"),
        "has_double_extensions": metadata.get("has_double_extensions"),
        "contradictory_metadata": metadata.get("contradictory_metadata"),
    }


# ──────────────────────────────────────────────────────────────────────
# ZIP inventory
# ──────────────────────────────────────────────────────────────────────

_INVENTORY_SEVERITY = {
    "double_extension": NormalizedSeverity.LOW,
    "suspicious_script": NormalizedSeverity.LOW,
    "executable": NormalizedSeverity.INFO,
    "contradictory_metadata": NormalizedSeverity.LOW,
}

_INVENTORY_TITLE = {
    "double_extension": "ZIP entry has a double extension",
    "suspicious_script": "ZIP entry has an executable script extension",
    "executable": "ZIP entry has an executable extension",
    "contradictory_metadata": "ZIP entry name contains credential-like text",
}


def normalize_zip_inventory(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """Turn a ZIP inventory report into naming and metadata observations."""
    document = _document(raw, ZIP_INVENTORY_FORMAT)
    result = _base_result(document, "inventory")
    inventory = document.get("inventory")
    if not isinstance(inventory, dict):
        raise RawReportError("the ZIP inventory report has no inventory object")
    entries = inventory.get("entries")
    anomalies = inventory.get("anomalies")
    if not isinstance(entries, list) or not isinstance(anomalies, list):
        raise RawReportError("the ZIP inventory report has no entries/anomalies lists")
    summary = _inventory_summary(inventory)
    result.engine_metadata["inventory"] = summary

    for item in anomalies:
        if not isinstance(item, str) or ":" not in item:
            continue
        kind, _, entry_name = item.partition(":")
        kind = kind.strip()
        entry_name = entry_name.strip()
        if kind not in _INVENTORY_SEVERITY:
            result.skipped_reasons.append(f"unknown ZIP anomaly kind: {kind}")
            continue
        description = "The entry name or metadata carries this signal. " + (
            "An executable extension, including .so, is common in Android "
            "packages and is not by itself suspicious."
            if kind == "executable"
            else "A naming signal is an observation for the analyst, not a " "malware verdict."
        )
        result.findings.append(
            build_finding(
                context,
                rule_id=f"zip_inventory.{kind}",
                title=_INVENTORY_TITLE[kind],
                issue_key=f"zip:{kind}:{entry_name}",
                category="archive",
                severity=_INVENTORY_SEVERITY[kind],
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=description,
                source_location=_member_location(entry_name),
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier=entry_name,
                        description="ZIP entry metadata",
                        location=_member_location(entry_name),
                        data={
                            "signal": kind,
                            "entry_name": entry_name,
                            "total_entries": summary.get("total_entries"),
                        },
                    ),
                ),
                tags=("zip", "archive_metadata"),
            )
        )
    return result


# ──────────────────────────────────────────────────────────────────────
# Nested artifacts
# ──────────────────────────────────────────────────────────────────────


def normalize_nested_artifacts(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """One observation per nested archive entry, without extracting it."""
    document = _document(raw, NESTED_ARTIFACTS_FORMAT)
    result = _base_result(document, "nested")
    nested = document.get("nested")
    if not isinstance(nested, list):
        raise RawReportError("the nested-artifact report has no nested list")
    result.engine_metadata["nested_count"] = len(nested)

    for entry in nested:
        if not isinstance(entry, dict):
            continue
        entry_name = entry.get("entry_name")
        if not isinstance(entry_name, str) or not entry_name:
            continue
        format_hint = str(entry.get("format_hint") or "unknown")
        result.findings.append(
            build_finding(
                context,
                rule_id="nested_artifacts.embedded_archive",
                title=f"Embedded {format_hint} archive: {entry_name}",
                issue_key=f"nested:{entry_name}",
                category="archive",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The archive contains an entry whose name and metadata identify "
                    "it as a nested archive. The entry was not extracted and its "
                    "content was not parsed."
                ),
                source_location=_member_location(entry_name),
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.OTHER,
                        identifier=entry_name,
                        description="nested archive entry metadata",
                        location=_member_location(entry_name),
                        data={
                            "format_hint": format_hint,
                            "size_bytes": entry.get("size"),
                            "compressed_size_bytes": entry.get("compressed_size"),
                        },
                    ),
                ),
                tags=("zip", "nested_archive"),
            )
        )
    return result


# ──────────────────────────────────────────────────────────────────────
# Entropy and decode candidates
# ──────────────────────────────────────────────────────────────────────


def normalize_entropy_analysis(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """High-entropy entries and decode candidates, with their limitations."""
    document = _document(raw, ENTROPY_ANALYSIS_FORMAT)
    result = _base_result(document, "entries")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise RawReportError("the entropy report has no entries list")
    result.engine_metadata["entries_scanned"] = len(entries)
    high_entropy = 0
    with_candidates = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_name = entry.get("entry_name")
        if not isinstance(entry_name, str) or not entry_name:
            continue
        entropy = entry.get("entropy")
        if isinstance(entropy, int | float) and entropy >= 7.0:
            high_entropy += 1
            result.findings.append(
                build_finding(
                    context,
                    rule_id="entropy_analysis.high_entropy",
                    title=f"High-entropy entry: {entry_name}",
                    issue_key=f"entropy:high:{entry_name}",
                    category="archive",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.HEURISTIC,
                    evidence_strength=EvidenceStrength.WEAK,
                    description=(
                        f"The entry's bytes have Shannon entropy {float(entropy):.2f} "
                        "bits per byte. Compressed, encoded or encrypted content has "
                        "high entropy for legitimate reasons; this is not a packer or "
                        "malware verdict."
                    ),
                    source_location=_member_location(entry_name),
                    evidence=(
                        EvidenceRef(
                            type=EvidenceType.OTHER,
                            identifier=entry_name,
                            description="entropy measurement",
                            location=_member_location(entry_name),
                            data={
                                "entropy_bits_per_byte": float(entropy),
                                "size_bytes": entry.get("size"),
                                "compressed_size_bytes": entry.get("compressed_size"),
                            },
                        ),
                    ),
                    tags=("zip", "entropy"),
                )
            )

        candidate_count = entry.get("candidate_count")
        if isinstance(candidate_count, int) and candidate_count > 0 and entry.get("has_candidates"):
            with_candidates += 1
            candidates = entry.get("candidates")
            candidates = candidates if isinstance(candidates, list) else []
            kinds: list[str] = []
            examples: list[str] = []
            for candidate in candidates[:5]:
                if not isinstance(candidate, dict):
                    continue
                kind = candidate.get("decode_attempt")
                if isinstance(kind, str) and kind not in kinds:
                    kinds.append(kind)
                value = candidate.get("candidate")
                if isinstance(value, str) and len(examples) < 3:
                    examples.append(value[:256])
            result.findings.append(
                build_finding(
                    context,
                    rule_id="entropy_analysis.decode_candidate",
                    title=f"Encoded-string candidates in entry: {entry_name}",
                    issue_key=f"entropy:candidates:{entry_name}",
                    category="archive",
                    severity=NormalizedSeverity.INFO,
                    classification=EvidenceClassification.HEURISTIC,
                    evidence_strength=EvidenceStrength.WEAK,
                    description=(
                        "The entry contains strings that look like base64, hex or "
                        "high-entropy text. A decode candidate is not evidence of "
                        "intent and the decoded text is not executed."
                    ),
                    source_location=_member_location(entry_name),
                    evidence=(
                        EvidenceRef(
                            type=EvidenceType.OTHER,
                            identifier=entry_name,
                            description="decoded-string candidates",
                            location=_member_location(entry_name),
                            data={
                                "candidate_count": candidate_count,
                                "candidate_kinds": kinds,
                                "examples": examples,
                            },
                        ),
                    ),
                    tags=("zip", "encoded_strings"),
                )
            )

    result.engine_metadata["high_entropy_entries"] = high_entropy
    result.engine_metadata["entries_with_candidates"] = with_candidates
    return result


# ──────────────────────────────────────────────────────────────────────
# Packer, obfuscation, anti-analysis and masquerade signals
# ──────────────────────────────────────────────────────────────────────

_PACKER_RULES = {
    "is_packer": (
        "packer_signals.packer",
        "Packer signature present",
        NormalizedSeverity.INFO,
    ),
    "is_obfuscated": (
        "packer_signals.obfuscation",
        "Obfuscation-related naming/content signal",
        NormalizedSeverity.INFO,
    ),
    "is_anti_analysis": (
        "packer_signals.anti_analysis",
        "Anti-analysis-related string observed",
        NormalizedSeverity.LOW,
    ),
    "is_masquerade": (
        "packer_signals.masquerade",
        "Misleading file-name pattern",
        NormalizedSeverity.LOW,
    ),
}


def normalize_packer_signals(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """One finding per signal type per entry, keeping every one a heuristic."""
    document = _document(raw, PACKER_SIGNALS_FORMAT)
    result = _base_result(document, "entries")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise RawReportError("the packer-signal report has no entries list")
    result.engine_metadata["entries_scanned"] = len(entries)
    counts = {key: 0 for key in _PACKER_RULES}

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_name = entry.get("entry_name")
        signals = entry.get("signals")
        if not isinstance(entry_name, str) or not isinstance(signals, dict):
            continue
        for field, (rule_id, title, severity) in _PACKER_RULES.items():
            if signals.get(field) is not True:
                continue
            counts[field] += 1
            detail: dict[str, Any] = {"signal": field}
            if field == "is_packer":
                detail["packer_type"] = signals.get("packer_type")
            elif field == "is_obfuscated":
                detail["patterns"] = [
                    str(item)[:256]
                    for item in signals.get("obfuscation_types", [])
                    if isinstance(item, str)
                ][:16]
            elif field == "is_anti_analysis":
                detail["patterns"] = [
                    str(item)[:256]
                    for item in signals.get("anti_analysis_types", [])
                    if isinstance(item, str)
                ][:16]
            else:
                detail["masquerade_type"] = signals.get("masquerade_type")
            result.findings.append(
                build_finding(
                    context,
                    rule_id=rule_id,
                    title=f"{title}: {entry_name}",
                    issue_key=f"packer:{field}:{entry_name}",
                    category="concealment",
                    severity=severity,
                    classification=EvidenceClassification.HEURISTIC,
                    evidence_strength=EvidenceStrength.WEAK,
                    description=(
                        "A static naming or content signature matched. The signal "
                        "does not establish packing, obfuscation, anti-analysis "
                        "behaviour or malice, and no entry was executed."
                    ),
                    source_location=_member_location(entry_name),
                    evidence=(
                        EvidenceRef(
                            type=EvidenceType.OTHER,
                            identifier=entry_name,
                            description="static packer/obfuscation signal",
                            location=_member_location(entry_name),
                            data=detail,
                        ),
                    ),
                    tags=("zip", "concealment", "heuristic"),
                )
            )
    result.engine_metadata["signal_counts"] = counts
    return result


# ──────────────────────────────────────────────────────────────────────
# Native ELF/JNI metadata
# ──────────────────────────────────────────────────────────────────────


def normalize_elf_jni(raw: bytes, context: NormalizationContext) -> NormalizedResult:
    """One observation per native library, with its static ELF/JNI metadata."""
    document = _document(raw, ELF_JNI_FORMAT)
    result = _base_result(document, "entries")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise RawReportError("the ELF/JNI report has no entries list")
    native_count = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_name = entry.get("entry_name")
        elf = entry.get("elf")
        if not isinstance(entry_name, str) or not isinstance(elf, dict):
            continue
        is_native = entry.get("is_native_library") is True or elf.get("is_elf") is True
        if not is_native:
            continue
        native_count += 1
        functions = entry.get("jni_functions")
        function_names = [
            _clip(item.get("function"))
            for item in (functions if isinstance(functions, list) else [])
            if isinstance(item, dict) and item.get("function")
        ][:32]
        result.findings.append(
            build_finding(
                context,
                rule_id="elf_jni.native_library",
                title=f"Native library: {entry_name}",
                issue_key=f"native:{entry_name}",
                category="native",
                severity=NormalizedSeverity.INFO,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                description=(
                    "The archive contains a native library. The ELF header and JNI "
                    "function-name patterns are recorded from the entry's bytes; "
                    "the library was not loaded and the strings are not a resolved "
                    "symbol table or call graph."
                ),
                source_location=_member_location(entry_name),
                evidence=(
                    EvidenceRef(
                        type=EvidenceType.NATIVE,
                        identifier=entry_name,
                        description="static ELF/JNI metadata",
                        location=_member_location(entry_name),
                        data={
                            "architecture": elf.get("architecture"),
                            "elf_class": elf.get("class"),
                            "endianness": elf.get("endian"),
                            "soname": elf.get("soname"),
                            "jni_function_count": len(function_names),
                            "jni_functions": function_names,
                        },
                    ),
                ),
                tags=("native", "elf", "jni"),
            )
        )
    result.engine_metadata["native_libraries"] = native_count
    return result


__all__ = [
    "ELF_JNI_FORMAT",
    "ENTROPY_ANALYSIS_FORMAT",
    "NESTED_ARTIFACTS_FORMAT",
    "PACKER_SIGNALS_FORMAT",
    "ZIP_INVENTORY_FORMAT",
    "normalize_elf_jni",
    "normalize_entropy_analysis",
    "normalize_nested_artifacts",
    "normalize_packer_signals",
    "normalize_zip_inventory",
]
