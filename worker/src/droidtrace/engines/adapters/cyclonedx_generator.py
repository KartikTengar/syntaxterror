"""CycloneDX SBOM generation from the two-tier SCA result (Phase 06).

The SBOM is built from the component inventory the SCA engine already
produced: Tier A (build-provenance metadata) and Tier B (library families
inferred from DEX namespaces). It never invents a version. A component whose
version is not present in the evidence is emitted without a ``version`` and
with a ``droidtrace:version_state=version_unknown`` property, so a consumer
cannot mistake the absence for a resolved dependency.

The emitted document follows the CycloneDX 1.4 object shape for the fields it
uses (``bomFormat``, ``specVersion``, ``serialNumber``, ``version``,
``metadata`` and ``components``). It is a bounded inventory, not a full
build SBOM: the worker sees the APK, not the build's lockfiles.

References:
- https://cyclonedx.org/specification/overview/
- https://github.com/CycloneDX/specification/tree/master/schema
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime
from typing import Any

_CDX_SPEC_VERSION = "1.4"
_CDX_BOM_FORMAT = "CycloneDX"

#: The component types this inventory can legitimately emit.
_VALID_COMPONENT_TYPES = {"library", "framework"}

#: PURL schemes supported by CycloneDX 1.4 (kept for the PURL helper).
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


def _purl(
    group: str | None,
    name: str | None,
    version: str | None,
    scheme: str = "maven",
) -> str | None:
    """Build a Package URL, omitting the version when it is unknown.

    A missing version is not rendered as ``@unknown``: that would look like a
    resolved coordinate. The qualifier-free PURL is the honest form.
    """
    if not name or scheme not in _SUPPORTED_PURL_SCHEMES:
        return None
    # Maven groups are dot-separated namespaces; PURL uses path separators.
    artifact = f"{group.replace('.', '/')}/{name}" if group else name
    if version:
        return f"pkg:{scheme}/{artifact}@{version}"
    return f"pkg:{scheme}/{artifact}"


def _validate_version(version: str | None) -> str | None:
    """Return a version string only when it is evidence, never a placeholder.

    ``unknown`` is a state, not a version. Obvious placeholders such as
    ``99.99.99`` are rejected rather than rendered as a real coordinate.
    """
    if version is None:
        return None
    value = version.strip()
    if not value or value.lower() == "unknown":
        return None
    if re.match(r"^v?99\.99\.99$", value):
        return None
    return value


def _properties(component: dict[str, Any], version: str | None) -> list[dict[str, str]]:
    """The provenance properties carried on a component."""
    properties: list[dict[str, str]] = [
        {
            "name": "droidtrace:version_state",
            "value": "version_known" if version else "version_unknown",
        }
    ]
    identification_method = component.get("identification_method")
    if identification_method:
        properties.append(
            {
                "name": "droidtrace:identification_method",
                "value": str(identification_method),
            }
        )
    confidence = component.get("confidence")
    if confidence:
        properties.append({"name": "droidtrace:confidence", "value": str(confidence)})
    return properties


def _serialize_component(component: dict[str, Any]) -> dict[str, Any] | None:
    """Serialize one SCA component into a CycloneDX 1.4 component object."""
    name = component.get("name")
    if not isinstance(name, str) or not name:
        return None
    group = component.get("group")
    group = group if isinstance(group, str) and group else None
    version = _validate_version(
        component.get("version") if isinstance(component.get("version"), str) else None
    )

    # The SCA report's PURL may carry the literal "@unknown" placeholder from
    # an earlier representation; recompute rather than pass it through.
    purl_value = component.get("purl")
    if not isinstance(purl_value, str) or "@unknown" in purl_value:
        purl_value = _purl(group, name, version, "maven") or ""

    confidence = component.get("confidence")
    component_type = (
        "framework"
        if isinstance(confidence, str) and "framework" in confidence.lower()
        else "library"
    )
    if component_type not in _VALID_COMPONENT_TYPES:
        component_type = "library"

    serialized: dict[str, Any] = {"type": component_type, "name": name}
    if group:
        serialized["group"] = group
    if version:
        serialized["version"] = version
    if purl_value:
        serialized["purl"] = purl_value
    serialized["properties"] = _properties(component, version)
    return serialized


def _serialize_sbom(
    tier_a: dict[str, Any],
    tier_b: dict[str, Any],
    generator_version: str = "droidtrace-sca/1.0",
    *,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Produce a CycloneDX 1.4-shaped SBOM from Tier A and Tier B results.

    Only components with a confident identification are included. Tier A
    components are build-provenance evidence; Tier B components are APK-
    inferred families and normally carry no version.
    """
    components: list[dict[str, Any]] = []
    for source in (tier_a, tier_b):
        entries = source.get("components")
        if not isinstance(entries, list):
            continue
        for component in entries:
            if not isinstance(component, dict):
                continue
            confidence = component.get("confidence")
            if confidence not in ("identified_exact", "identified_likely"):
                continue
            serialized = _serialize_component(component)
            if serialized is not None:
                components.append(serialized)

    evidence_hash = hashlib.sha256(
        json.dumps(
            {"tier_a": tier_a, "tier_b": tier_b},
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()
    serial_number = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'droidtrace-sca:{evidence_hash}')}"

    unknown_versions = sum(1 for component in components if "version" not in component)
    metadata: dict[str, Any] = {
        "tools": [
            {
                "vendor": "droidtrace",
                "name": "droidtrace-sca",
                "version": generator_version,
            }
        ],
        "properties": [
            {
                "name": "droidtrace:tier_a_count",
                "value": str(len(tier_a.get("components", []))),
            },
            {
                "name": "droidtrace:tier_b_count",
                "value": str(len(tier_b.get("components", []))),
            },
            {
                "name": "droidtrace:unknown_version_count",
                "value": str(unknown_versions),
            },
        ],
    }
    if generated_at is not None:
        metadata["timestamp"] = generated_at.isoformat().replace("+00:00", "Z")

    return {
        "bomFormat": _CDX_BOM_FORMAT,
        "specVersion": _CDX_SPEC_VERSION,
        "serialNumber": serial_number,
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def generate_sbom_from_sca(
    tier_a: dict[str, Any],
    tier_b: dict[str, Any],
    generator_version: str = "droidtrace-sca/1.0",
    *,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """High-level generator used by the SCA runner and tests."""
    return _serialize_sbom(tier_a, tier_b, generator_version, generated_at=generated_at)


def sbom_to_json(sbom: dict[str, Any], indent: int = 2) -> str:
    """Serialize a CycloneDX SBOM dict to a JSON string."""
    return json.dumps(sbom, indent=indent, sort_keys=False)
