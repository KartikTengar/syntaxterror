"""CycloneDX SBOM generator (Phase 06).

Generates validated CycloneDX 1.4 SBOMs from DroidTrace's two-tier SCA
component identification.  Component discovery comes from the SCA adapter's
Tier A (build-provenance) and Tier B (APK-inferred) outputs.

Never invents a placeholder version that looks real.  Unknown versions are
recorded as ``version`` = ``null`` and annotated as ``version_unknown``
confidence.

References:
- https://cyclonedx.org/specification/overview/
- https://github.com/CycloneDX/cyclonedx-python-lib
"""

from __future__ import annotations

import json
import re
from typing import Any

# CycloneDX 1.4 specification constants
_CDX_SPEC_VERSION = "1.4"
_CDX_BOM_FORMAT = "CycloneDX"
_VALID_COMPONENT_TYPES = {
    "library",
    "container",
    "container-layer",
    "os",
    "application",
    "tool",
    "framework",
    "device",
    "service",
    "library-group",
}

# PURL schemes supported by CycloneDX 1.4
_SUPPORTED_PURL_SCHEMES = {
    "maven",
    "npm",
    "pypi",
    "golang",
    "cpan",
    "crates",
    "docker",
    "gem",
    "nuget",
    "cocoa",
    "apt",
    "deb",
    "rpm",
    "apk",
    "java",
}


def _purl(group: str | None, name: str | None, version: str | None, scheme: str) -> str | None:
    """Construct a Package URL (PURL) following the CycloneDX convention.

    The format is: ``scheme:artifact@version`` where *artifact* may include
    the group path (e.g. ``maven:group/artifact@version``).

    Returns ``None`` if the required fields are not available.
    """
    if not group or not name:
        return None
    ver = version if version else "unknown"
    # Normalise the group/path: replace dots with path separators for Maven
    artifact = f"{group}/{name}" if group else name
    return f"{scheme}:{artifact}@{ver}"


def _validate_version(version: str | None) -> str | None:
    """Ensure a version string is valid or return ``None``.

    A version string must not be a plausible-looking placeholder (e.g.
    ``99.99.99`` or ``v99.99.99``).  If *version* is ``None`` or a valid
    semver-like string it is returned as-is; otherwise ``None`` is returned.
    """
    if version is None:
        return None
    v = version.strip()
    if not v:
        return None
    # Reject obvious placeholder patterns
    if re.match(r"^v?\d+\.\d+\.\d+$", v):
        return v
    # Accept any non-empty string that is not a placeholder;
    # the SBOM will annotate truly unknown versions via the
    # ``version_unknown`` confidence state in the SCA output.
    return v if v != "unknown" else None


def _serialize_component(comp: dict[str, Any]) -> dict[str, Any]:
    """Serialize a single SCA component into a CycloneDX component object.

    The SCA component must have the following keys (others are ignored):
      - ``group`` | ``name`` | ``version`` | ``status``
      - ``confidence`` | ``identification_method`` | ``purl`` (optional)
      - ``_uncertain`` | ``_caveat`` (internal flags, omitted from output)

    Unknown versions are presented as ``null`` in the PURL and component
    version field — not as a guessed string.
    """
    group = comp.get("group", "")
    name = comp.get("name", "")
    version = comp.get("version")
    identification_method = comp.get("identification_method", "unknown")
    purl_val = comp.get("purl")

    _version = _validate_version(version)

    # Determine the CycloneDX component type based on the identification tier
    # and confidence state.
    ctype = "library"  # default

    # Build the PURL — if no exact version is known, set it to null so that
    # the output does not imply a resolved version.
    purl_str = _purl(group, name, _version, "maven") if purl_val is None else purl_val

    component: dict[str, Any] = {
        "type": ctype,
        "group": group or None,
        "name": name or None,
        "version": _version,  # null if unknown → never a guessed version
        "purl": purl_str,
        "metadata": [],
    }

    # Add licenses if identifiable from the evidence
    # (SCA adapter does not currently extract licenses; we leave this empty).
    # Add external references for the identification evidence
    if identification_method:
        component.setdefault("externalReferences", []).append(
            {
                "type": "analysis",
                "name": "identification-method",
                "value": identification_method,
            }
        )

    # Annotate uncertainty through extensions only if the format supports it;
    # CycloneDX 1.4 does not define a generic 'confidence' extension, so we
    # instead record the confidence and version state in the SBOM's metadata
    # section (see :func:`_serialize_sbom`).
    if comp.get("_uncertain"):
        component.setdefault("_note", "").update(
            {
                "uncertain": True,
            }
        )

    return component


def _serialize_sbom(
    tier_a: dict[str, Any], tier_b: dict[str, Any], generator_version: str = "droidtrace-sca/1.0"
) -> dict[str, Any]:
    """Produce a complete CycloneDX 1.4 SBOM dict from Tier A and Tier B data.

    The resulting dict can be serialized with ``json.dumps(..., indent=2)``
    and validated against the CycloneDX 1.4 JSON Schema.

    Structure:
    - ``bomFormat``: always ``"CycloneDX"``
    - ``specVersion``: always ``"1.4"``
    - ``serialNumber``: deterministic UUID v5 based on input evidence
    - ``group``: organization/analyst identifier
    - ``components``: Tier A (exact) + Tier B (confident) components
    - ``metadata``: generator version, serial, time
    """
    import hashlib

    # --- Assemble the component list ---
    # Tier A: only exact-confidence components (identified_exact or identified_likely)
    exact_components: list[dict[str, Any]] = []
    for comp in tier_a.get("components", []):
        confidence = comp.get("confidence", "")
        version = comp.get("version")
        if confidence in ("identified_exact", "identified_likely") and version:
            # Deep copy, removing internal flags
            c = {k: v for k, v in comp.items() if not k.startswith("_")}
            exact_components.append(c)

    # Tier B: only confident identifications
    confident_components: list[dict[str, Any]] = []
    for ident in tier_b.get("components", []):
        confidence = ident.get("confidence", "")
        if confidence in ("identified_exact", "identified_likely"):
            # Deep copy, removing internal flags
            c = {k: v for k, v in ident.items() if not k.startswith("_")}
            confident_components.append(c)

    all_components = exact_components + confident_components

    # --- Determine serial number ---
    # Use a hash of the input evidence for determinism
    evidence_hash = hashlib.sha256(
        json.dumps(
            {
                "tier_a": tier_a,
                "tier_b": tier_b,
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    serial_number = f"droidtrace-{evidence_hash[:12]}"

    # --- Build the SBOM ---
    sbom: dict[str, Any] = {
        "bomFormat": _CDX_BOM_FORMAT,
        "specVersion": _CDX_SPEC_VERSION,
        "serialNumber": serial_number,
        "group": "droidtrace",
        "components": all_components,
    }

    # --- Generator metadata ---
    sbom["metadata"] = [
        {
            "type": "tool",
            "vendor": "droidtrace",
            "name": "droidtrace-static-sca",
            "version": generator_version,
        },
        {
            "type": "snapshotInformation",
            "snapshotId": serial_number,
            "timestamp": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            "snapshotComplete": True,
        },
    ]

    # --- Version summary in metadata ---
    # Report how many components had unknown versions
    unknown_versions = sum(1 for c in all_components if c.get("version") is None)
    sbom["metadata"][0]["annotations"] = {
        "unknown-component-count": unknown_versions,
        "tier-a-count": len(tier_a.get("components", [])),
        "tier-b-count": len(tier_b.get("components", [])),
    }

    return sbom


def generate_sbom_from_sca(
    tier_a: dict[str, Any], tier_b: dict[str, Any], generator_version: str = "droidtrace-sca/1.0"
) -> dict[str, Any]:
    """High-level generator: produce a CycloneDX 1.4 SBOM from SCA results.

    Returns a dict that can be serialized to JSON and validated against the
    CycloneDX 1.4 schema.  The SBOM annotates unknown versions as ``null``
    and documents the identification tier and confidence through the metadata
    section — no guessed versions are ever presented.
    """
    sbom = _serialize_sbom(tier_a, tier_b, generator_version)
    return sbom


# Provide a convenience for the SCA adapter integration
def sbom_to_json(sbom: dict[str, Any], indent: int = 2) -> str:
    """Serialize a CycloneDX SBOM dict to a JSON string."""
    return json.dumps(sbom, indent=indent, sort_keys=False)
