"""The manifest analyzer (Phase 05).

The analyzer reads the manifest that the verified Androguard toolchain
parsed and turns it into the :class:`~droidtrace.static.facts.ManifestFacts`
the rule detectors evaluate.

Two things are done with care:

* **The exported state is modelled, not guessed.** The effective exported
  state of a component depends on three things: the explicit
  ``android:exported`` attribute, the presence of an intent filter, and the
  target SDK level of the manifest. The reason that produced the state is
  carried with the fact, so a finding can explain *why* a component is
  considered exported.
* **A value that is not there is not there.** An attribute that the manifest
  does not declare keeps its documented platform default, and the default is
  recorded in the platform reference table. When the target SDK level is
  unknown, the default cannot be computed and the fact says so instead of
  assuming one.
"""

from __future__ import annotations

import hashlib
from typing import Any
from xml.etree import ElementTree

from droidtrace.static.facts import (
    APPLICATION_FLAGS,
    ComponentFact,
    IntentFilterFact,
    ManifestFacts,
    PermissionFact,
)
from droidtrace.static.platform import (
    ANDROID_NAMESPACE,
    API_LEVEL_CLEARTEXT_ATTRIBUTE_IGNORED,
    API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT,
    API_LEVEL_EXPLICIT_EXPORTED_REQUIRED,
    DEFAULT_ALLOW_BACKUP,
    DEFAULT_DEBUGGABLE,
    effective_cleartext_default,
)

#: The element that holds a component.
COMPONENT_ELEMENTS: tuple[str, ...] = (
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
)

#: The attributes of the ``application`` element that are read.
_APPLICATION_ATTRIBUTE_NAMES: tuple[str, ...] = (
    *APPLICATION_FLAGS,
    "networkSecurityConfig",
    "fullBackupContent",
    "dataExtractionRules",
)


def _android(attribute: str) -> str:
    """The namespaced name of an Android attribute."""
    return f"{{{ANDROID_NAMESPACE}}}{attribute}"


def attribute_of(element: ElementTree.Element, name: str) -> str | None:
    """Read an attribute, with or without the Android namespace."""
    value = element.get(_android(name))
    if value is None:
        value = element.get(name)
    if value is None:
        return None
    return str(value)


def _as_bool(value: str | None) -> bool | None:
    """Read a boolean attribute value."""
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in ("true", "1"):
        return True
    if lowered in ("false", "0"):
        return False
    return None


def _as_int(value: str | None) -> int | None:
    """Read an integer attribute value."""
    if value is None:
        return None
    try:
        return int(value.strip(), 0)
    except ValueError:
        return None


def _manifest_path(*parts: str) -> str:
    """The path of an element inside the manifest."""
    return "/manifest" + "".join(f"/{part}" for part in parts)


def _read_intent_filter(element: ElementTree.Element, path: str) -> IntentFilterFact:
    """Read one intent filter."""
    actions: list[str] = []
    categories: list[str] = []
    data: list[str] = []
    for child in element:
        tag = child.tag
        if tag == "action":
            name = attribute_of(child, "name")
            if name:
                actions.append(name)
        elif tag == "category":
            name = attribute_of(child, "name")
            if name:
                categories.append(name)
        elif tag == "data":
            parts = [
                attribute_of(child, "scheme"),
                attribute_of(child, "host"),
                attribute_of(child, "port"),
                attribute_of(child, "path"),
            ]
            data.append("/".join(part for part in parts if part))
    return IntentFilterFact(
        actions=tuple(actions),
        categories=tuple(categories),
        data=tuple(data),
        path=path,
    )


def _read_component(
    element: ElementTree.Element,
    kind: str,
    path: str,
    target_sdk: int | None,
) -> ComponentFact | None:
    """Read one component of the application."""
    name = attribute_of(element, "name")
    if not name:
        return None

    intent_filters = tuple(
        _read_intent_filter(child, f"{path}/intent-filter[{index}]")
        for index, child in enumerate(element)
        if child.tag == "intent-filter"
    )

    exported_declared = _as_bool(attribute_of(element, "exported"))
    exported_effective, exported_reason = _effective_exported(
        kind=kind,
        declared=exported_declared,
        has_intent_filter=bool(intent_filters),
        target_sdk=target_sdk,
    )

    authorities_raw = attribute_of(element, "authorities") or ""
    authorities = tuple(part for part in authorities_raw.split(";") if part)

    return ComponentFact(
        kind=kind,
        name=name,
        exported_declared=exported_declared,
        exported_effective=exported_effective,
        exported_reason=exported_reason,
        permission=attribute_of(element, "permission"),
        read_permission=attribute_of(element, "readPermission"),
        write_permission=attribute_of(element, "writePermission"),
        grant_uri_permissions=_as_bool(attribute_of(element, "grantUriPermissions")),
        authorities=authorities,
        intent_filters=intent_filters,
        path=path,
        enabled=_as_bool(attribute_of(element, "enabled")),
    )


def _effective_exported(
    *,
    kind: str,
    declared: bool | None,
    has_intent_filter: bool,
    target_sdk: int | None,
) -> tuple[bool | None, str]:
    """The exported state the platform would use, and the reason for it.

    The rules that are applied:

    * an explicit ``android:exported`` always wins,
    * a component without an intent filter is not exported,
    * a component with an intent filter is exported unless it says
      otherwise,
    * for an application that targets API level 31 or higher, a component
      with an intent filter and no explicit attribute is an install-time
      error on the platform; the analysis reports the state the attribute
      would have had and names the problem in the reason.
    """
    if declared is not None:
        return declared, "the android:exported attribute is declared"
    if kind == "provider":
        # The documented default of a provider is false for applications
        # that target API level 17 or higher.
        if target_sdk is not None and target_sdk >= 17:
            return False, "the platform default for a provider is false"
        return None, "the platform default of a provider depends on the target SDK level"
    if not has_intent_filter:
        return False, "the platform default without an intent filter is false"
    if target_sdk is not None and target_sdk >= API_LEVEL_EXPLICIT_EXPORTED_REQUIRED:
        return (
            True,
            "the component has an intent filter and no explicit android:exported, which "
            f"an application that targets API level {API_LEVEL_EXPLICIT_EXPORTED_REQUIRED} "
            "or higher must declare",
        )
    return True, "the platform default with an intent filter is exported"


def _application_flags(
    application: ElementTree.Element | None,
) -> dict[str, str | None]:
    """The declared values of the application attributes, exactly as written.

    The effective (platform-defaulted) flags are computed separately by
    :func:`_effective_flags`; this function returns only what the manifest
    actually says, so ``ManifestFacts.raw_application_flags`` can carry the
    raw values (for example the ``@xml/...`` resource reference strings).
    """
    raw: dict[str, str | None] = {name: None for name in _APPLICATION_ATTRIBUTE_NAMES}
    if application is None:
        return raw
    for name in _APPLICATION_ATTRIBUTE_NAMES:
        raw[name] = attribute_of(application, name)
    return raw


def _effective_flags(
    raw: dict[str, str | None],
    target_sdk: int | None,
) -> dict[str, bool | None]:
    """The effective value of every application flag.

    Only the flags whose default is documented by the platform get a
    default; the others stay ``None``, which means "the manifest does not
    say".
    """
    effective: dict[str, bool | None] = {}
    for name, value in raw.items():
        parsed = _as_bool(value)
        if name == "debuggable":
            effective[name] = DEFAULT_DEBUGGABLE if parsed is None else parsed
        elif name == "allowBackup":
            effective[name] = DEFAULT_ALLOW_BACKUP if parsed is None else parsed
        elif name == "usesCleartextTraffic":
            if parsed is not None:
                effective[name] = parsed
            else:
                effective[name] = effective_cleartext_default(target_sdk)
        else:
            effective[name] = parsed
    return effective


def analyse_manifest(
    root: ElementTree.Element | None,
    *,
    manifest_bytes: bytes | None = None,
    error: str | None = None,
) -> ManifestFacts:
    """Analyse a parsed manifest.

    ``root`` is the manifest tree that the parser produced, or ``None`` when
    the manifest could not be parsed.
    """
    if root is None:
        return ManifestFacts(parsed=False, error=error)

    package = root.get("package")
    version_code = root.get("versionCode")
    version_name = root.get("versionName")

    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    permissions: list[PermissionFact] = []
    declared_permissions: list[str] = []
    application: ElementTree.Element | None = None

    for child in root:
        tag = child.tag
        if tag == "uses-sdk":
            min_sdk = _as_int(attribute_of(child, "minSdkVersion"))
            target_sdk = _as_int(attribute_of(child, "targetSdkVersion"))
            max_sdk = _as_int(attribute_of(child, "maxSdkVersion"))
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            name = attribute_of(child, "name")
            if name:
                permissions.append(
                    PermissionFact(
                        name=name,
                        max_sdk_version=_as_int(attribute_of(child, "maxSdkVersion")),
                        path=_manifest_path(f"{tag}[{len(permissions)}]"),
                    )
                )
        elif tag == "permission":
            name = attribute_of(child, "name")
            if name:
                declared_permissions.append(name)
        elif tag == "application":
            application = child

    raw_flags = _application_flags(application)
    effective_flags = _effective_flags(raw_flags, target_sdk)

    components: list[ComponentFact] = []
    if application is not None:
        index = 0
        for child in application:
            if child.tag not in COMPONENT_ELEMENTS:
                continue
            path = _manifest_path("application", f"{child.tag}[{index}]")
            index += 1
            component = _read_component(child, child.tag, path, target_sdk)
            if component is not None:
                components.append(component)

    return ManifestFacts(
        parsed=True,
        error=None,
        sha256=hashlib.sha256(manifest_bytes).hexdigest() if manifest_bytes else None,
        package=package,
        version_code=version_code,
        version_name=version_name,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        max_sdk=max_sdk,
        permissions=tuple(permissions),
        declared_permissions=tuple(declared_permissions),
        application_flags=effective_flags,
        components=tuple(components),
        raw_application_flags=raw_flags,
        network_security_config=raw_flags.get("networkSecurityConfig"),
        full_backup_content=raw_flags.get("fullBackupContent"),
        data_extraction_rules=raw_flags.get("dataExtractionRules"),
    )


def cleartext_attribute_is_ignored(target_sdk: int | None) -> bool:
    """Whether the target SDK level ignores ``android:usesCleartextTraffic``."""
    if target_sdk is None:
        return False
    return target_sdk >= API_LEVEL_CLEARTEXT_ATTRIBUTE_IGNORED


def cleartext_is_denied_by_default(target_sdk: int | None) -> bool:
    """Whether the target SDK level denies cleartext traffic by default."""
    if target_sdk is None:
        return False
    return target_sdk >= API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT


def as_dict(facts: ManifestFacts) -> dict[str, Any]:
    """A JSON-serialisable representation of the manifest facts."""
    return {
        "parsed": facts.parsed,
        "error": facts.error,
        "sha256": facts.sha256,
        "package": facts.package,
        "version_code": facts.version_code,
        "version_name": facts.version_name,
        "min_sdk": facts.min_sdk,
        "target_sdk": facts.target_sdk,
        "max_sdk": facts.max_sdk,
        "permissions": [
            {
                "name": item.name,
                "max_sdk_version": item.max_sdk_version,
                "path": item.path,
            }
            for item in facts.permissions
        ],
        "declared_permissions": list(facts.declared_permissions),
        "application_flags": dict(facts.application_flags),
        "raw_application_flags": dict(facts.raw_application_flags),
        "network_security_config": facts.network_security_config,
        "full_backup_content": facts.full_backup_content,
        "data_extraction_rules": facts.data_extraction_rules,
        "components": [
            {
                "kind": item.kind,
                "name": item.name,
                "exported_declared": item.exported_declared,
                "exported_effective": item.exported_effective,
                "exported_reason": item.exported_reason,
                "permission": item.permission,
                "read_permission": item.read_permission,
                "write_permission": item.write_permission,
                "grant_uri_permissions": item.grant_uri_permissions,
                "authorities": list(item.authorities),
                "has_intent_filter": item.has_intent_filter,
                "intent_filters": [
                    {
                        "actions": list(filter_.actions),
                        "categories": list(filter_.categories),
                        "data": list(filter_.data),
                        "path": filter_.path,
                    }
                    for filter_ in item.intent_filters
                ],
                "path": item.path,
                "enabled": item.enabled,
            }
            for item in facts.components
        ],
    }


__all__ = [
    "COMPONENT_ELEMENTS",
    "analyse_manifest",
    "as_dict",
    "attribute_of",
    "cleartext_attribute_is_ignored",
    "cleartext_is_denied_by_default",
]
