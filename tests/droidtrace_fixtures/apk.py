"""Synthetic, deterministic APK fixtures.

The repository must not commit binary samples (AGENTS.md 2.2) and the CI must
not download them either (AGENTS.md 3.3), so the test corpus is generated from
the encoders in this package.

Every generated APK is byte-deterministic: the ZIP entries use a fixed
timestamp and are written in a fixed order, so the SHA-256 of a fixture is
stable across runs and machines.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from dataclasses import dataclass, field

from droidtrace_fixtures.axml import Attribute, Element, build_axml
from droidtrace_fixtures.dex import DexCall, DexClass, DexMethod, build_dex

#: The timestamp of every ZIP entry. A fixed value keeps the digests stable.
FIXED_ZIP_DATE = (1980, 1, 1, 0, 0, 0)

ANDROID_NS = "http://schemas.android.com/apk/res/android"


@dataclass
class ComponentSpec:
    """One component of a synthetic application."""

    kind: str
    name: str
    #: The value of ``android:exported``. ``None`` leaves the attribute out.
    exported: bool | None = None
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    grant_uri_permissions: bool | None = None
    authorities: tuple[str, ...] = ()
    #: The actions of the intent filter of the component.
    actions: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    enabled: bool | None = None


@dataclass
class ApkSpec:
    """What a synthetic APK contains."""

    package: str = "org.example.synthetic"
    version_code: int = 1
    version_name: str = "1.0"
    min_sdk: int = 21
    target_sdk: int = 33
    max_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    #: The permissions that are declared with ``<permission>``.
    declared_permissions: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    components: list[ComponentSpec] = field(default_factory=list)
    application_flags: list[str] = field(default_factory=list)
    debuggable: bool = False
    uses_cleartext_traffic: bool = False
    allow_backup: bool | None = None
    network_security_config: str | None = None
    full_backup_content: str | None = None
    data_extraction_rules: str | None = None
    dex_classes: list[DexClass] = field(default_factory=list)
    dex_strings: list[str] = field(default_factory=list)
    extra_entries: dict[str, bytes] = field(default_factory=dict)
    native_libraries: list[str] = field(default_factory=list)


def _application(spec: ApkSpec) -> Element:
    """The ``application`` element of a specification."""
    application_attributes: list[Attribute] = []
    if spec.debuggable:
        application_attributes.append(Attribute("debuggable", True, "bool"))
    if spec.uses_cleartext_traffic:
        application_attributes.append(Attribute("usesCleartextTraffic", True, "bool"))
    if spec.allow_backup is not None:
        application_attributes.append(Attribute("allowBackup", spec.allow_backup, "bool"))
    for flag in spec.application_flags:
        application_attributes.append(Attribute(flag, True, "bool"))
    if spec.network_security_config is not None:
        application_attributes.append(
            Attribute("networkSecurityConfig", spec.network_security_config, "string")
        )
    if spec.full_backup_content is not None:
        application_attributes.append(
            Attribute("fullBackupContent", spec.full_backup_content, "string")
        )
    if spec.data_extraction_rules is not None:
        application_attributes.append(
            Attribute("dataExtractionRules", spec.data_extraction_rules, "string")
        )
    application = Element("application", attributes=application_attributes)

    for activity in spec.activities:
        application.children.append(
            Element(
                "activity",
                attributes=[
                    Attribute("name", activity, "string"),
                    Attribute("exported", True, "bool"),
                ],
            )
        )
    for service in spec.services:
        application.children.append(
            Element(
                "service",
                attributes=[
                    Attribute("name", service, "string"),
                    Attribute("exported", True, "bool"),
                ],
            )
        )
    for receiver in spec.receivers:
        application.children.append(
            Element(
                "receiver",
                attributes=[
                    Attribute("name", receiver, "string"),
                    Attribute("exported", True, "bool"),
                ],
            )
        )
    for provider in spec.providers:
        application.children.append(
            Element(
                "provider",
                attributes=[
                    Attribute("name", provider, "string"),
                    Attribute("exported", True, "bool"),
                ],
            )
        )
    for component in spec.components:
        attributes = [Attribute("name", component.name, "string")]
        if component.exported is not None:
            attributes.append(Attribute("exported", component.exported, "bool"))
        if component.permission is not None:
            attributes.append(Attribute("permission", component.permission, "string"))
        if component.read_permission is not None:
            attributes.append(Attribute("readPermission", component.read_permission, "string"))
        if component.write_permission is not None:
            attributes.append(Attribute("writePermission", component.write_permission, "string"))
        if component.grant_uri_permissions is not None:
            attributes.append(
                Attribute("grantUriPermissions", component.grant_uri_permissions, "bool")
            )
        if component.authorities:
            attributes.append(
                Attribute("authorities", ";".join(component.authorities), "string")
            )
        if component.enabled is not None:
            attributes.append(Attribute("enabled", component.enabled, "bool"))
        element = Element(component.kind, attributes=attributes)
        if component.actions or component.categories:
            intent_filter = Element("intent-filter")
            for action in component.actions:
                intent_filter.children.append(
                    Element("action", attributes=[Attribute("name", action, "string")])
                )
            for category in component.categories:
                intent_filter.children.append(
                    Element("category", attributes=[Attribute("name", category, "string")])
                )
            element.children.append(intent_filter)
        application.children.append(element)
    return application


def _manifest(spec: ApkSpec) -> bytes:
    """The binary ``AndroidManifest.xml`` of a specification."""
    attributes = [
        Attribute("package", spec.package, "string", namespace=None),
        Attribute("versionCode", spec.version_code, "int", namespace=None),
        Attribute("versionName", spec.version_name, "string", namespace=None),
    ]
    root = Element("manifest", attributes=attributes)

    sdk_attributes = [
        Attribute("minSdkVersion", spec.min_sdk, "int"),
        Attribute("targetSdkVersion", spec.target_sdk, "int"),
    ]
    if spec.max_sdk is not None:
        sdk_attributes.append(Attribute("maxSdkVersion", spec.max_sdk, "int"))
    root.children.append(Element("uses-sdk", attributes=sdk_attributes))

    for permission in spec.permissions:
        root.children.append(
            Element("uses-permission", attributes=[Attribute("name", permission, "string")])
        )
    for permission in spec.declared_permissions:
        root.children.append(
            Element("permission", attributes=[Attribute("name", permission, "string")])
        )

    root.children.append(_application(spec))
    return build_axml(root)


def _dex(spec: ApkSpec) -> bytes:
    """The ``classes.dex`` of a specification."""
    return build_dex(spec.dex_classes, extra_strings=spec.dex_strings)


def build_apk(spec: ApkSpec) -> bytes:
    """Build a deterministic APK from a specification."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        entries: list[tuple[str, bytes]] = [
            ("AndroidManifest.xml", _manifest(spec)),
            ("classes.dex", _dex(spec)),
        ]
        for library in spec.native_libraries:
            entries.append((f"lib/arm64-v8a/{library}", b"\x7fELF" + b"\x00" * 60))
        for name, content in spec.extra_entries.items():
            entries.append((name, content))
        for name, content in entries:
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def benign_apk() -> bytes:
    """A benign synthetic application."""
    spec = ApkSpec(
        package="org.example.benign",
        permissions=["android.permission.INTERNET"],
        activities=["org.example.benign.MainActivity"],
        dex_classes=[
            DexClass(
                descriptor="Lorg/example/benign/MainActivity;",
                source_file="MainActivity.java",
                methods=[
                    DexMethod("<init>", access_flags=0x10001),
                    DexMethod("onCreate", access_flags=0x1),
                ],
            )
        ],
        dex_strings=["https://example.org/", "Ljava/lang/String;"],
    )
    return build_apk(spec)


def insecure_test_apk() -> bytes:
    """A purpose-built insecure application.

    It asks for dangerous permissions, exports its components, allows
    cleartext traffic and is debuggable. It is *synthetic*: it contains no
    malicious code, it only exercises the detectors.
    """
    spec = ApkSpec(
        package="org.example.insecure",
        version_code=7,
        version_name="0.7.0",
        min_sdk=19,
        target_sdk=30,
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.INTERNET",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ],
        activities=["org.example.insecure.MainActivity"],
        services=["org.example.insecure.SyncService"],
        receivers=["org.example.insecure.BootReceiver"],
        application_flags=["allowBackup"],
        debuggable=True,
        uses_cleartext_traffic=True,
        dex_classes=[
            DexClass(
                descriptor="Lorg/example/insecure/MainActivity;",
                source_file="MainActivity.java",
                methods=[
                    DexMethod("<init>", access_flags=0x10001),
                    DexMethod("onCreate", access_flags=0x1),
                    DexMethod("sendTextMessage", access_flags=0x9),
                ],
            ),
            DexClass(
                descriptor="Lorg/example/insecure/SyncService;",
                source_file="SyncService.java",
                methods=[DexMethod("onStartCommand", access_flags=0x1)],
            ),
        ],
        dex_strings=[
            "http://synthetic.example/upload",
            "https://synthetic.example/collect",
            "content://sms/inbox",
            "AES/ECB/PKCS5Padding",
            "Ljava/lang/String;",
        ],
        native_libraries=["libnative.so"],
    )
    return build_apk(spec)


def empty_apk() -> bytes:
    """An APK with a manifest and nothing else."""
    return build_apk(ApkSpec(package="org.example.empty"))


def network_security_config_xml(
    *,
    cleartext_permitted: bool = False,
    trust_user_certificates: bool = False,
    cleartext_domain: str | None = None,
) -> bytes:
    """A compiled network security configuration.

    The document is encoded in the binary Android XML format, exactly as it
    is stored in the ``res/xml`` directory of a real application. The
    attributes of the configuration are unprefixed, as they are in the
    schema of the platform.
    """
    base_attributes: list[Attribute] = []
    if cleartext_permitted:
        base_attributes.append(
            Attribute("cleartextTrafficPermitted", True, "bool", namespace=None)
        )
    base = Element("base-config", attributes=base_attributes)
    if trust_user_certificates:
        trust_anchors = Element("trust-anchors")
        trust_anchors.children.append(
            Element("certificates", attributes=[Attribute("src", "user", "string", namespace=None)])
        )
        trust_anchors.children.append(
            Element("certificates", attributes=[Attribute("src", "system", "string", namespace=None)])
        )
        base.children.append(trust_anchors)
    root = Element("network-security-config")
    root.children.append(base)
    if cleartext_domain is not None:
        domain_config = Element(
            "domain-config",
            attributes=[
                Attribute("cleartextTrafficPermitted", True, "bool", namespace=None)
            ],
        )
        domain = Element(
            "domain", attributes=[Attribute("includeSubdomains", True, "bool", namespace=None)]
        )
        domain.text = cleartext_domain
        domain_config.children.append(domain)
        root.children.append(domain_config)
    return build_axml(root)


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of some bytes, as lower-case hex."""
    return hashlib.sha256(data).hexdigest()


__all__ = [
    "ApkSpec",
    "ComponentSpec",
    "DexCall",
    "DexClass",
    "DexMethod",
    "benign_apk",
    "build_apk",
    "empty_apk",
    "insecure_test_apk",
    "network_security_config_xml",
    "sha256_hex",
]
