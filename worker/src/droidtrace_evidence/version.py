"""The versions of the evidence contract.

Three different things are versioned, and they are versioned separately
because they change for different reasons:

``EVIDENCE_CONTRACT_VERSION``
    The *shape* of a normalized finding. ``MAJOR.MINOR`` where MAJOR is a
    breaking change (a migration is required) and MINOR only adds optional
    fields.

``NORMALIZER_VERSION``
    The *mapping* from a raw engine report to normalized findings. A change
    here produces a new normalized representation of the same raw report; it
    never overwrites an already issued representation.

``RAW_REPORT_FORMATS``
    The format identifier of each engine's raw report. It is part of the
    normalizer's input: a normalizer refuses a report whose format it does
    not know, instead of guessing.
"""

from __future__ import annotations

#: The version of the normalized finding shape.
EVIDENCE_CONTRACT_VERSION = "1.0"

#: The version of the raw-report to normalized-finding mapping.
NORMALIZER_VERSION = "1.0.0"

#: Every normalizer version this release can produce.
#:
#: ``1.0.0`` is the base mapping. ``1.1.0`` is a documented refinement of it:
#: the Quark mapping adds the report's own threat level as the native
#: severity of a finding, and the Androguard mapping reports the coverage of
#: the DEX methods separately from the coverage of the DEX classes.
SUPPORTED_NORMALIZER_VERSIONS: tuple[str, ...] = ("1.0.0", "1.1.0")

#: The format identifiers of the raw reports this release understands.
#:
#: * ``droidtrace.androguard.report/1.0`` — the JSON document the Androguard
#:   runner program writes (ADR-005: "JSON (custom serializer)").
#: * ``apkid.json/1.0`` — the native JSON of APKiD's ``-j`` mode.
#: * ``quark.json/1.0`` — the native JSON report of Quark Engine.
#: * ``droidtrace.dynamic-trace/1.0`` — the JSON document the dynamic-trace
#:   runner program writes: import statistics, replay manifest, and the
#:   replay findings with their evidence classification (Phase 08).
#: * ``droidtrace.yara/1.0`` — the bounded JSON document the YARA runner
#:   writes: the pack identity, input digest and the rule matches.
RAW_REPORT_FORMATS: dict[str, str] = {
    "androguard": "droidtrace.androguard.report/1.0",
    "apkid": "apkid.json/1.0",
    "quark": "quark.json/1.0",
    "harness": "droidtrace.generic.stdout/1.0",
    "dynamic-trace": "droidtrace.dynamic-trace/1.0",
    "yara": "droidtrace.yara/1.0",
    "droidtrace-static": "droidtrace.static.report/1.0",
    "certificates": "droidtrace.certificate.report/1.0",
    "sca": "droidtrace.sca.report/1.0",
    "zip_inventory": "droidtrace.zip_inventory.report/1.0",
    "nested_artifacts": "droidtrace.nested_artifacts.report/1.0",
    "entropy_analysis": "droidtrace.entropy_analysis.report/1.0",
    "packer_signals": "droidtrace.packer_signals.report/1.0",
    "elf_jni": "droidtrace.elf_jni.report/1.0",
}


def contract_version() -> str:
    """The current evidence contract version."""
    return EVIDENCE_CONTRACT_VERSION


def normalizer_version() -> str:
    """The current normalizer version."""
    return NORMALIZER_VERSION


__all__ = [
    "EVIDENCE_CONTRACT_VERSION",
    "NORMALIZER_VERSION",
    "RAW_REPORT_FORMATS",
    "SUPPORTED_NORMALIZER_VERSIONS",
    "contract_version",
    "normalizer_version",
]
