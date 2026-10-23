"""The rule engine (Phase 05).

The engine evaluates the versioned rule catalogue against the facts that
the extractors produced. It is a **pure function** of the catalogue and the
facts: the same catalogue and the same facts always produce the same
observations, in the same order, with the same fingerprints.

Each detector is a small function that answers one question about the
facts and returns zero or more observations. The catalogue says *which*
question is asked and *how* the answer is presented; the detector says
*how* the question is answered.

An observation carries:

* the rule that produced it and the version of that rule,
* the normalized severity, the evidence strength and the classification,
* the issue key, which is the engine-independent identity of what was
  observed,
* the source location, or an explicit reason why there is none,
* the evidence that supports it.

Nothing here writes to a database, starts a process or reads the artifact:
the engine only turns facts into observations.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from droidtrace_static_rules import Rule, RuleCatalogue

from droidtrace.static.facts import (
    ApiReferenceFact,
    ComponentFact,
    StaticFacts,
)
from droidtrace.static.platform import (
    API_LEVEL_NETWORK_SECURITY_CONFIG,
    effective_cleartext_default,
)

#: The cipher algorithms that are broken and must not be requested.
BROKEN_CIPHER_ALGORITHMS: frozenset[str] = frozenset(
    {
        "DES",
        "DESEDE",
        "RC2",
        "RC4",
        "BLOWFISH",
        "IDEA",
        "SEED",
    }
)

#: The message digests that are obsolete as a collision-resistant
#: primitive. They are still widely used for checksums, which is why the
#: rule that reports them has a severity of low.
OBSOLETE_DIGEST_ALGORITHMS: frozenset[str] = frozenset({"MD2", "MD4", "MD5", "SHA-1"})


@dataclass
class Observation:
    """One rule that matched the facts."""

    rule_id: str
    rule_version: str
    title: str
    category: str
    severity: str
    evidence_strength: str
    evidence_classification: str
    description: str
    remediation: str
    issue_key: str
    source_location: dict[str, Any] | None = None
    evidence: tuple[dict[str, Any], ...] = ()
    tags: tuple[str, ...] = ()
    confidence: float | None = None
    #: The facts the observation was derived from.
    facts: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """A JSON-serialisable representation."""
        return {
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "native_severity": None,
            "confidence": self.confidence,
            "evidence_strength": self.evidence_strength,
            "evidence_classification": self.evidence_classification,
            "description": self.description,
            "remediation": self.remediation,
            "issue_key": self.issue_key,
            "source_location": self.source_location,
            "evidence": list(self.evidence),
            "tags": list(self.tags),
            "facts": self.facts,
        }


#: A detector returns the observations of one rule.
Detector = Callable[[Rule, StaticFacts], list[Observation]]


def _manifest_location(path: str, attribute: str | None = None) -> dict[str, Any]:
    """A location inside the manifest."""
    location: dict[str, Any] = {
        "type": "manifest_element",
        "path": "AndroidManifest.xml",
        "element": path,
    }
    if attribute is not None:
        location["attribute"] = attribute
    return location


def _resource_location(member: str, element: str | None = None) -> dict[str, Any]:
    """A location inside a resource of the archive."""
    location: dict[str, Any] = {"type": "resource_path", "path": member}
    if element is not None:
        location["element"] = element
    return location


def _string_location(member: str, index: int | None) -> dict[str, Any]:
    """A location of a string."""
    location: dict[str, Any] = {"type": "string", "path": member}
    if index is not None:
        location["index"] = index
    return location


def _dex_location(reference: ApiReferenceFact) -> dict[str, Any]:
    """A location of an API reference."""
    return {
        "type": "dex_method",
        "path": reference.member,
        "class_name": reference.caller_class,
        "method_name": reference.caller_method,
    }


def _observation(
    rule: Rule,
    *,
    issue_key: str,
    source_location: dict[str, Any] | None,
    evidence: list[dict[str, Any]],
    facts: dict[str, Any] | None = None,
    confidence: float | None = None,
    description: str | None = None,
) -> Observation:
    """Build one observation from a rule."""
    tags = [f"category:{rule.category}"]
    for cwe in rule.references.cwe:
        tags.append(f"cwe:{cwe}")
    for masvs in rule.references.masvs:
        tags.append(f"masvs:{masvs}")
    for mastg in rule.references.mastg:
        tags.append(f"mastg:{mastg}")
    return Observation(
        rule_id=rule.id,
        rule_version=rule.version,
        title=rule.title,
        category=rule.category,
        severity=rule.severity.normalized,
        evidence_strength=rule.confidence.evidence_strength,
        evidence_classification=rule.evidence_classification,
        description=description or rule.rationale,
        remediation=rule.remediation,
        issue_key=issue_key,
        source_location=source_location,
        evidence=tuple(evidence),
        tags=tuple(tags),
        confidence=confidence,
        facts=facts or {},
    )


# --- the detectors -----------------------------------------------------------


def _detect_manifest_flag(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """An application attribute with a documented default."""
    manifest = facts.manifest
    if not manifest.parsed:
        return []
    attribute = str(rule.detection.parameters.get("attribute", ""))
    expected = bool(rule.detection.parameters.get("equals", True))
    value = manifest.flag(attribute)
    if value is None:
        return []
    if value is not expected:
        return []
    raw = manifest.raw_application_flags.get(attribute)
    detail = {
        "attribute": attribute,
        "value": value,
        "declared": raw,
        "effective_value_source": "declared" if raw is not None else "platform_default",
    }
    if attribute == "usesCleartextTraffic":
        detail["target_sdk"] = manifest.target_sdk
        detail["platform_default_for_target_sdk"] = effective_cleartext_default(manifest.target_sdk)
    return [
        _observation(
            rule,
            issue_key=f"manifest:application:{attribute}",
            source_location=_manifest_location("/manifest/application", attribute),
            evidence=[
                {
                    "type": "manifest",
                    "identifier": f"android:{attribute}",
                    "description": (
                        f"the effective value of android:{attribute} is {str(value).lower()}"
                    ),
                    "location": _manifest_location("/manifest/application", attribute),
                    "data": detail,
                }
            ],
            facts=detail,
        )
    ]


def _component_is_unprotected(component: ComponentFact) -> bool:
    """Whether a component is reachable without a permission."""
    return not component.is_protected


def _detect_manifest_component_exported(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A component that another application can reach."""
    manifest = facts.manifest
    if not manifest.parsed:
        return []
    kinds = set(rule.detection.parameters.get("component_types", []))
    require_absent_permission = bool(
        rule.detection.parameters.get("require_absent_permission", True)
    )
    observations: list[Observation] = []
    for component in manifest.components:
        if kinds and component.kind not in kinds:
            continue
        if component.exported_effective is not True:
            continue
        if require_absent_permission and not _component_is_unprotected(component):
            continue
        detail = {
            "component": component.name,
            "component_type": component.kind,
            "exported_declared": component.exported_declared,
            "exported_effective": component.exported_effective,
            "exported_reason": component.exported_reason,
            "has_intent_filter": component.has_intent_filter,
            "permission": component.permission,
            "target_sdk": manifest.target_sdk,
        }
        observations.append(
            _observation(
                rule,
                issue_key=f"manifest:component:{component.kind}:{component.name}",
                source_location=_manifest_location(component.path, "exported"),
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": f"{component.kind}:{component.name}",
                        "description": (
                            f"the {component.kind} {component.name} is exported to other "
                            f"applications; {component.exported_reason}"
                        ),
                        "location": _manifest_location(component.path, "exported"),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
    return observations


def _detect_manifest_provider_exported(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A content provider that another application can reach."""
    manifest = facts.manifest
    if not manifest.parsed:
        return []
    require_absent_permissions = bool(
        rule.detection.parameters.get("require_absent_permissions", True)
    )
    observations: list[Observation] = []
    for component in manifest.components:
        if component.kind != "provider":
            continue
        if component.exported_effective is not True:
            continue
        if require_absent_permissions and component.is_protected:
            continue
        detail = {
            "component": component.name,
            "authorities": list(component.authorities),
            "exported_declared": component.exported_declared,
            "exported_effective": component.exported_effective,
            "exported_reason": component.exported_reason,
            "grant_uri_permissions": component.grant_uri_permissions,
            "read_permission": component.read_permission,
            "write_permission": component.write_permission,
            "target_sdk": manifest.target_sdk,
        }
        observations.append(
            _observation(
                rule,
                issue_key=f"manifest:provider:{component.name}",
                source_location=_manifest_location(component.path, "exported"),
                evidence=[
                    {
                        "type": "manifest",
                        "identifier": f"provider:{component.name}",
                        "description": (
                            f"the content provider {component.name} is exported without a read "
                            "or a write permission"
                        ),
                        "location": _manifest_location(component.path, "exported"),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
    return observations


def _detect_manifest_permission_combination(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A set of permissions that is requested together."""
    manifest = facts.manifest
    if not manifest.parsed:
        return []
    required = [str(item) for item in rule.detection.parameters.get("permissions", [])]
    mode = str(rule.detection.parameters.get("mode", "all"))
    requested = set(manifest.permission_names())
    if mode == "all":
        if not all(item in requested for item in required):
            return []
        matched = list(required)
    elif mode == "any":
        matched = [item for item in required if item in requested]
        if not matched:
            return []
    else:
        return []
    detail = {
        "permissions": matched,
        "requested_permissions": sorted(requested),
        "mode": mode,
    }
    return [
        _observation(
            rule,
            issue_key="manifest:permissions:" + ",".join(sorted(matched)),
            source_location=_manifest_location("/manifest/uses-permission", "name"),
            evidence=[
                {
                    "type": "manifest",
                    "identifier": "permissions:" + ",".join(sorted(matched)),
                    "description": ("the application requests " + ", ".join(sorted(matched))),
                    "location": _manifest_location("/manifest/uses-permission", "name"),
                    "data": detail,
                }
            ],
            facts=detail,
        )
    ]


def _detect_manifest_target_sdk_below(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A target SDK level below a documented threshold."""
    manifest = facts.manifest
    if not manifest.parsed or manifest.target_sdk is None:
        return []
    threshold = int(rule.detection.parameters.get("threshold", 0))
    if manifest.target_sdk >= threshold:
        return []
    detail = {
        "target_sdk": manifest.target_sdk,
        "threshold": threshold,
        "network_security_config_available": manifest.target_sdk
        >= API_LEVEL_NETWORK_SECURITY_CONFIG,
    }
    return [
        _observation(
            rule,
            issue_key="manifest:target_sdk",
            source_location=_manifest_location("/manifest/uses-sdk", "targetSdkVersion"),
            evidence=[
                {
                    "type": "manifest",
                    "identifier": "targetSdkVersion",
                    "description": (
                        f"the application targets API level {manifest.target_sdk}, which is below "
                        f"the API level {threshold} that this rule uses"
                    ),
                    "location": _manifest_location("/manifest/uses-sdk", "targetSdkVersion"),
                    "data": detail,
                }
            ],
            facts=detail,
        )
    ]


def _detect_network_security_config(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A network security configuration that weakens the transport."""
    config = facts.resources.network_security_config
    if not config.parsed:
        return []
    condition = str(rule.detection.parameters.get("condition", ""))
    observations: list[Observation] = []

    if condition == "cleartext_permitted":
        cleartext = False
        domains: list[str] = []
        if config.base_cleartext_permitted is True:
            cleartext = True
        if config.cleartext_domains:
            cleartext = True
            domains = list(config.cleartext_domains)
        if not cleartext:
            return []
        detail = {
            "base_cleartext_permitted": config.base_cleartext_permitted,
            "cleartext_domains": domains,
            "member": config.member,
        }
        observations.append(
            _observation(
                rule,
                issue_key="resource:network_security_config:cleartext_permitted",
                source_location=_resource_location(config.member or "", "base-config"),
                evidence=[
                    {
                        "type": "resource",
                        "identifier": "network-security-config",
                        "description": (
                            "the network security configuration permits cleartext traffic"
                        ),
                        "location": _resource_location(config.member or "", "base-config"),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
        return observations

    if condition == "user_certificates_trusted":
        if not config.user_certificates_trusted:
            return []
        detail = {
            "trust_anchor_sources": list(config.trust_anchor_sources),
            "member": config.member,
        }
        observations.append(
            _observation(
                rule,
                issue_key="resource:network_security_config:user_certificates_trusted",
                source_location=_resource_location(config.member or "", "trust-anchors"),
                evidence=[
                    {
                        "type": "resource",
                        "identifier": "network-security-config",
                        "description": (
                            "the network security configuration trusts user-installed "
                            "certificate authorities"
                        ),
                        "location": _resource_location(config.member or "", "trust-anchors"),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
        return observations

    return observations


def _detect_indicator_present(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """An indicator of the given kind."""
    kind = str(rule.detection.parameters.get("kind", ""))
    observations: list[Observation] = []
    for indicator in facts.indicators:
        if indicator.kind != kind:
            continue
        detail = {
            "value": indicator.normalized,
            "member": indicator.member,
            "method": indicator.method,
            "routable": indicator.routable,
        }
        observations.append(
            _observation(
                rule,
                issue_key=f"indicator:{kind}:{indicator.normalized}",
                source_location=_string_location(indicator.member, indicator.index),
                evidence=[
                    {
                        "type": "string",
                        "identifier": f"{kind}:{indicator.normalized}",
                        "description": (f"a {kind} value was found in the strings of the artifact"),
                        "location": _string_location(indicator.member, indicator.index),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
    return observations


def _detect_secret_heuristic(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A string that looks like an embedded credential."""
    observations: list[Observation] = []
    for indicator in facts.indicators:
        if not indicator.credential:
            continue
        detail = {
            "pattern": indicator.normalized,
            "member": indicator.member,
            "method": indicator.method,
            "digest": indicator.digest,
        }
        observations.append(
            _observation(
                rule,
                issue_key=f"string:credential:{indicator.digest}",
                source_location=_string_location(indicator.member, indicator.index),
                evidence=[
                    {
                        "type": "string",
                        "identifier": f"credential:{indicator.digest}",
                        "description": (
                            "a string matches the credential pattern "
                            f"{indicator.normalized!r}; the value itself is not reproduced"
                        ),
                        "location": _string_location(indicator.member, indicator.index),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
    return observations


def _api_matches(reference: ApiReferenceFact, class_name: str, name: str) -> bool:
    """Whether an API reference matches a class and a method name."""
    return reference.class_name == class_name and reference.method_name == name


def normalise_algorithm(value: str) -> str:
    """The canonical form of an algorithm name.

    ``"AES/ECB/PKCS5Padding"`` becomes ``"AES"`` and ``"SHA-1"`` becomes
    ``"SHA1"``, so that the catalogue and the bytecode are compared by the
    algorithm and not by the spelling.
    """
    return value.upper().split("/", 1)[0].replace("-", "").replace("_", "").strip()


def _detect_api_reference(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """A method the bytecode invokes.

    When the rule names the constants it accepts, the reference must carry
    one of them. A reference whose argument the parser could not read does
    **not** match: the rule reports what the code asks for, and when the
    argument is unknown, what the code asks for is unknown.
    """
    class_name = str(rule.detection.parameters.get("class", ""))
    name = str(rule.detection.parameters.get("name", ""))
    constants = rule.detection.parameters.get("constants")
    accepted = {normalise_algorithm(str(item)) for item in constants} if constants else None
    observations: list[Observation] = []
    for reference in facts.api_references:
        if not _api_matches(reference, class_name, name):
            continue
        if accepted is not None:
            if reference.constant is None:
                continue
            if normalise_algorithm(reference.constant) not in accepted:
                continue
        detail = {
            "reference": reference.reference,
            "caller_class": reference.caller_class,
            "caller_method": reference.caller_method,
            "member": reference.member,
        }
        if reference.constant is not None:
            detail["constant"] = reference.constant
        observations.append(
            _observation(
                rule,
                issue_key=f"api:{class_name}->{name}",
                source_location=_dex_location(reference),
                evidence=[
                    {
                        "type": "dex",
                        "identifier": reference.reference,
                        "description": (
                            f"the method {reference.reference} is invoked by "
                            f"{reference.caller_class}->{reference.caller_method}"
                        ),
                        "location": _dex_location(reference),
                        "data": detail,
                    }
                ],
                facts=detail,
            )
        )
    return observations


def _detect_api_reference_combination(rule: Rule, facts: StaticFacts) -> list[Observation]:
    """Several methods that the bytecode invokes together."""
    references = rule.detection.parameters.get("references", [])
    wanted: list[tuple[str, str]] = []
    for item in references:
        wanted.append((str(item.get("class", "")), str(item.get("name", ""))))
    if not wanted:
        return []
    found: list[tuple[str, str]] = []
    for class_name, name in wanted:
        if any(_api_matches(reference, class_name, name) for reference in facts.api_references):
            found.append((class_name, name))
    if len(found) != len(wanted):
        return []
    detail = {
        "references": [f"{class_name}->{name}" for class_name, name in found],
        "scope": str(rule.detection.parameters.get("scope", "artifact")),
    }
    first = next(
        reference
        for reference in facts.api_references
        if any(_api_matches(reference, class_name, name) for class_name, name in found)
    )
    return [
        _observation(
            rule,
            issue_key="api:combination:" + ",".join(sorted(f"{c}->{n}" for c, n in found)),
            source_location=_dex_location(first),
            evidence=[
                {
                    "type": "dex",
                    "identifier": "combination:" + ",".join(sorted(detail["references"])),
                    "description": (
                        "the artifact invokes " + ", ".join(sorted(detail["references"]))
                    ),
                    "location": _dex_location(first),
                    "data": detail,
                }
            ],
            facts=detail,
        )
    ]


#: The detectors of this release, by name.
DETECTORS: dict[str, Detector] = {
    "manifest_flag": _detect_manifest_flag,
    "manifest_component_exported": _detect_manifest_component_exported,
    "manifest_provider_exported": _detect_manifest_provider_exported,
    "manifest_permission_combination": _detect_manifest_permission_combination,
    "manifest_target_sdk_below": _detect_manifest_target_sdk_below,
    "network_security_config": _detect_network_security_config,
    "indicator_present": _detect_indicator_present,
    "secret_heuristic": _detect_secret_heuristic,
    "api_reference": _detect_api_reference,
    "api_reference_combination": _detect_api_reference_combination,
}


def evaluate(catalogue: RuleCatalogue, facts: StaticFacts) -> list[Observation]:
    """Evaluate the catalogue against the facts.

    A rule whose detector is not implemented is a **startup error**: the
    catalogue is validated when it is loaded, so a rule that names an
    unknown detector never reaches this point.
    """
    observations: list[Observation] = []
    for rule in catalogue.rules:
        if rule.review_status == "deprecated":
            continue
        detector = DETECTORS.get(rule.detection.detector)
        if detector is None:
            raise ValueError(
                f"the rule {rule.id!r} names the detector {rule.detection.detector!r}, which "
                "this release does not implement"
            )
        observations.extend(detector(rule, facts))
    return observations


def rules_that_apply(facts: StaticFacts) -> tuple[str, ...]:
    """The names of the surfaces that the facts cover."""
    return tuple(sorted(facts.coverage))


__all__ = [
    "BROKEN_CIPHER_ALGORITHMS",
    "DETECTORS",
    "OBSOLETE_DIGEST_ALGORITHMS",
    "Detector",
    "Observation",
    "evaluate",
]
