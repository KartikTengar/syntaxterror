"""The normalizers of the supported engines.

A normalizer is selected by the *format of the raw report* and by the
*normalizer version*. The format decides how the report is read; the version
decides how it is mapped. An unknown format or an unknown version is an
error — a normalizer never guesses what a report means.

The versions are kept side by side on purpose: a stored report can be
normalized again with another version, which is what makes the previous
representation preservable.
"""

from __future__ import annotations

from collections.abc import Callable

from droidtrace_evidence.normalizers import (
    androguard,
    apkid,
    certificate,
    dynamic_trace,
    generic,
    phase07,
    quark,
    sca,
    static,
    yara,
)
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    NormalizedResult,
    RawReportError,
)
from droidtrace_evidence.version import RAW_REPORT_FORMATS, SUPPORTED_NORMALIZER_VERSIONS

Normalizer = Callable[[bytes, NormalizationContext], NormalizedResult]

#: The raw report format of every supported engine.
SUPPORTED_FORMATS: dict[str, str] = dict(RAW_REPORT_FORMATS)

#: The normalizer of every supported raw report format, per normalizer
#: version. The first version is the base mapping; a later version is a
#: documented refinement of it.
NORMALIZERS_BY_VERSION: dict[str, dict[str, Normalizer]] = {
    "1.0.0": {
        "droidtrace.androguard.report/1.0": androguard.normalize,
        "apkid.json/1.0": apkid.normalize,
        "quark.json/1.0": quark.normalize,
        "droidtrace.generic.stdout/1.0": generic.normalize,
        "droidtrace.dynamic-trace/1.0": dynamic_trace.normalize,
        "droidtrace.yara/1.0": yara.normalize,
        "droidtrace.static.report/1.0": static.normalize,
        "droidtrace.certificate.report/1.0": certificate.normalize,
        "droidtrace.sca.report/1.0": sca.normalize,
        "droidtrace.zip_inventory.report/1.0": phase07.normalize_zip_inventory,
        "droidtrace.nested_artifacts.report/1.0": phase07.normalize_nested_artifacts,
        "droidtrace.entropy_analysis.report/1.0": phase07.normalize_entropy_analysis,
        "droidtrace.packer_signals.report/1.0": phase07.normalize_packer_signals,
        "droidtrace.elf_jni.report/1.0": phase07.normalize_elf_jni,
    },
    "1.1.0": {
        "droidtrace.androguard.report/1.0": androguard.normalize_v1_1_0,
        "apkid.json/1.0": apkid.normalize_v1_1_0,
        "quark.json/1.0": quark.normalize_v1_1_0,
        "droidtrace.generic.stdout/1.0": generic.normalize,
        "droidtrace.dynamic-trace/1.0": dynamic_trace.normalize_v1_1_0,
        "droidtrace.yara/1.0": yara.normalize,
        "droidtrace.static.report/1.0": static.normalize,
        "droidtrace.certificate.report/1.0": certificate.normalize,
        "droidtrace.sca.report/1.0": sca.normalize,
        "droidtrace.zip_inventory.report/1.0": phase07.normalize_zip_inventory,
        "droidtrace.nested_artifacts.report/1.0": phase07.normalize_nested_artifacts,
        "droidtrace.entropy_analysis.report/1.0": phase07.normalize_entropy_analysis,
        "droidtrace.packer_signals.report/1.0": phase07.normalize_packer_signals,
        "droidtrace.elf_jni.report/1.0": phase07.normalize_elf_jni,
    },
}

#: The normalizer of every supported engine, in the current version.
NORMALIZERS: dict[str, Normalizer] = {
    "androguard": androguard.normalize,
    "apkid": apkid.normalize,
    "quark": quark.normalize,
    "dynamic-trace": dynamic_trace.normalize,
    "yara": yara.normalize,
    "droidtrace-static": static.normalize,
    "certificates": certificate.normalize,
    "sca": sca.normalize,
    "zip_inventory": phase07.normalize_zip_inventory,
    "nested_artifacts": phase07.normalize_nested_artifacts,
    "entropy_analysis": phase07.normalize_entropy_analysis,
    "packer_signals": phase07.normalize_packer_signals,
    "elf_jni": phase07.normalize_elf_jni,
}


def supported_versions() -> tuple[str, ...]:
    """The normalizer versions this release can produce."""
    return SUPPORTED_NORMALIZER_VERSIONS


def format_for(engine: str) -> str:
    """The raw report format of an engine."""
    try:
        return SUPPORTED_FORMATS[engine]
    except KeyError:
        raise RawReportError(
            f"no raw report format is registered for the engine {engine!r}"
        ) from None


def normalizer_for(engine: str) -> Normalizer:
    """The normalizer of an engine."""
    try:
        return NORMALIZERS[engine]
    except KeyError:
        raise RawReportError(f"no normalizer is registered for the engine {engine!r}") from None


def normalizer_for_version(raw_output_format: str, version: str) -> Normalizer:
    """The normalizer of a format in a version."""
    versions = NORMALIZERS_BY_VERSION.get(version)
    if versions is None:
        raise RawReportError(f"the normalizer version {version!r} is not supported")
    try:
        return versions[raw_output_format]
    except KeyError:
        raise RawReportError(
            f"no normalizer is registered for the raw report format {raw_output_format!r}"
        ) from None


def normalize_by_format(
    raw_output_format: str,
    raw: bytes,
    context: NormalizationContext,
) -> NormalizedResult:
    """Normalize a raw report by the format it is in.

    The version is taken from the context, so the caller decides explicitly
    which normalizer version produces the representation.
    """
    version = context.normalizer_version or "1.0.0"
    normalizer = normalizer_for_version(raw_output_format, version)
    if context.raw_output_format and context.raw_output_format != raw_output_format:
        raise RawReportError(
            f"the raw report format {context.raw_output_format!r} does not match the "
            f"format {raw_output_format!r} of the report"
        )
    return normalizer(raw, context)


def normalize(
    engine: str,
    raw: bytes,
    context: NormalizationContext,
) -> NormalizedResult:
    """Normalize a raw report of a known engine."""
    return normalize_by_format(format_for(engine), raw, context)


__all__ = [
    "NORMALIZERS",
    "NORMALIZERS_BY_VERSION",
    "SUPPORTED_FORMATS",
    "format_for",
    "normalize",
    "normalize_by_format",
    "normalizer_for",
    "normalizer_for_version",
    "supported_versions",
]
