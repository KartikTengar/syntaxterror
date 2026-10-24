"""The static facts the rule detectors evaluate.

The extraction and the detection are strictly separated:

* the **extractors** turn the analysed artifact into *facts* — the manifest
  as it was parsed, the resources that could be read, the indicators that were
  found, the API references that the bytecode contains,
* the **detectors** evaluate the rule catalogue against those facts and
  produce *observations*.

A fact never carries a verdict, and an observation never carries an
inference that the facts do not support. That separation is what makes the
rule catalogue testable: a detector can be exercised against a hand-written
set of facts, without an APK.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: The component kinds the manifest analyzer knows.
COMPONENT_KINDS: tuple[str, ...] = (
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
)

#: The application attributes the manifest analyzer reads.
APPLICATION_FLAGS: tuple[str, ...] = (
    "debuggable",
    "allowBackup",
    "usesCleartextTraffic",
    "allowClearUserData",
    "hasCode",
    "persistent",
    "testOnly",
)


@dataclass(frozen=True)
class PermissionFact:
    """One requested permission."""

    name: str
    #: ``maxSdkVersion`` of the ``uses-permission`` element, when it has one.
    max_sdk_version: int | None = None
    #: The path of the element in the manifest, for the location of a finding.
    path: str = "/manifest/uses-permission"


@dataclass(frozen=True)
class IntentFilterFact:
    """One intent filter of a component."""

    actions: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    data: tuple[str, ...] = ()
    #: The path of the element in the manifest.
    path: str = ""


@dataclass(frozen=True)
class ComponentFact:
    """One component of the application.

    ``exported_effective`` is the state the platform would use, and
    ``exported_reason`` says *why*: the attribute was declared, the platform
    default applies, or the attribute is missing and the platform default for
    a component with an intent filter applies.
    """

    kind: str
    name: str
    #: The value of ``android:exported`` as it was written, or ``None``.
    exported_declared: bool | None
    #: The exported state the platform uses.
    exported_effective: bool | None
    #: Why that state applies.
    exported_reason: str
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    grant_uri_permissions: bool | None = None
    authorities: tuple[str, ...] = ()
    intent_filters: tuple[IntentFilterFact, ...] = ()
    #: The path of the element in the manifest, for the location of a finding.
    path: str = ""
    enabled: bool | None = None

    @property
    def has_intent_filter(self) -> bool:
        """Whether the component declares at least one intent filter."""
        return bool(self.intent_filters)

    @property
    def is_protected(self) -> bool:
        """Whether a permission restricts access to the component."""
        return any(
            value is not None
            for value in (self.permission, self.read_permission, self.write_permission)
        )


@dataclass(frozen=True)
class ManifestFacts:
    """What the manifest of the analysed artifact says."""

    parsed: bool = False
    error: str | None = None
    #: The SHA-256 of the manifest bytes, for the provenance of a finding.
    sha256: str | None = None
    package: str | None = None
    version_code: str | None = None
    version_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    permissions: tuple[PermissionFact, ...] = ()
    declared_permissions: tuple[str, ...] = ()
    application_flags: dict[str, bool | None] = field(default_factory=dict)
    components: tuple[ComponentFact, ...] = ()
    #: The raw values of the application attributes, as they were written.
    raw_application_flags: dict[str, str | None] = field(default_factory=dict)
    #: The value of ``android:networkSecurityConfig``, when it is declared.
    network_security_config: str | None = None
    #: The value of ``android:fullBackupContent``, when it is declared.
    full_backup_content: str | None = None
    #: The value of ``android:dataExtractionRules``, when it is declared.
    data_extraction_rules: str | None = None

    def permission_names(self) -> tuple[str, ...]:
        """The names of every requested permission."""
        return tuple(item.name for item in self.permissions)

    def flag(self, name: str) -> bool | None:
        """The effective value of an application flag."""
        return self.application_flags.get(name)


@dataclass(frozen=True)
class NetworkSecurityConfigFacts:
    """What the network security configuration says."""

    parsed: bool = False
    error: str | None = None
    #: The archive member the configuration was read from.
    member: str | None = None
    #: Whether the base configuration permits cleartext traffic.
    base_cleartext_permitted: bool | None = None
    #: The domain configurations that permit cleartext traffic.
    cleartext_domains: tuple[str, ...] = ()
    #: Whether user-installed certificate authorities are trusted.
    user_certificates_trusted: bool = False
    #: The trust anchor sources that were declared.
    trust_anchor_sources: tuple[str, ...] = ()
    #: The elements of the configuration that could not be read.
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResourceFacts:
    """What could be read from the resources of the artefact."""

    #: Whether the resource table (``resources.arsc``) is present.
    resource_table_present: bool = False
    #: Whether the resource table could be parsed.
    resource_table_parsed: bool = False
    resource_table_error: str | None = None
    #: The number of string resources that were read.
    string_resource_count: int = 0
    #: The XML members that were read.
    xml_members: tuple[str, ...] = ()
    #: The members that were read but could not be parsed.
    xml_errors: tuple[str, ...] = ()
    network_security_config: NetworkSecurityConfigFacts = field(
        default_factory=NetworkSecurityConfigFacts
    )


@dataclass(frozen=True)
class IndicatorFact:
    """One indicator that was extracted from a string of the artifact."""

    kind: str
    #: The value exactly as it was observed.
    original: str
    #: The normalised value that the value is compared by.
    normalized: str
    #: The member of the archive the string was found in.
    member: str
    #: How the value was extracted.
    method: str
    #: The index of the string in the pool it was found in.
    index: int | None = None
    #: Whether the value is routable on the public internet.
    routable: bool | None = None
    #: Whether the value looks like a credential.
    credential: bool = False
    #: The digest of the value, so that two occurrences can be correlated
    #: without the value itself being reproduced.
    digest: str | None = None


@dataclass(frozen=True)
class ApiReferenceFact:
    """One method that the bytecode of the artifact invokes."""

    class_name: str
    method_name: str
    descriptor: str
    #: The class the invocation was found in.
    caller_class: str
    #: The method the invocation was found in.
    caller_method: str
    #: The archive member the DEX file was read from.
    member: str
    #: The constant that was passed as the first argument, when the
    #: instruction stream carried one.
    constant: str | None = None

    @property
    def reference(self) -> str:
        """The readable form of the reference."""
        return f"{self.class_name}->{self.method_name}{self.descriptor}"


@dataclass(frozen=True)
class DexFacts:
    """What could be read from the DEX files of the artifact."""

    member: str
    parsed: bool = False
    error: str | None = None
    class_count: int = 0
    method_count: int = 0
    string_count: int = 0
    #: The number of instructions that were decoded.
    instruction_count: int = 0
    #: Whether the API-reference extraction was complete.
    api_references_complete: bool = False


@dataclass
class StaticFacts:
    """Everything the detectors may look at."""

    manifest: ManifestFacts = field(default_factory=ManifestFacts)
    resources: ResourceFacts = field(default_factory=ResourceFacts)
    indicators: tuple[IndicatorFact, ...] = ()
    api_references: tuple[ApiReferenceFact, ...] = ()
    dex_files: tuple[DexFacts, ...] = ()
    #: The coverage of every surface the engine looked at.
    coverage: dict[str, float] = field(default_factory=dict)
    #: The reasons a surface could not be analysed.
    skipped_reasons: list[str] = field(default_factory=list)
    #: The errors that were met while extracting the facts.
    errors: list[str] = field(default_factory=list)
    #: The archive members that were read.
    members_read: list[str] = field(default_factory=list)
    #: Nested archives that were found but are outside this engine's scope.
    nested_archive_candidates: tuple[str, ...] = ()
    #: Extra facts that a detector may want to carry.
    extra: dict[str, Any] = field(default_factory=dict)


__all__ = [
    "APPLICATION_FLAGS",
    "COMPONENT_KINDS",
    "ApiReferenceFact",
    "ComponentFact",
    "DexFacts",
    "IndicatorFact",
    "IntentFilterFact",
    "ManifestFacts",
    "NetworkSecurityConfigFacts",
    "PermissionFact",
    "ResourceFacts",
    "StaticFacts",
]
