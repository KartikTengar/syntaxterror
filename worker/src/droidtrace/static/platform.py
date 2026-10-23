"""The Android platform semantics the static rules depend on.

Every threshold and every default in this module is a **claim about the
Android platform**. A claim that is not written down with its source becomes
a rule that silently becomes wrong, so each one carries:

* the API level or the value,
* the sentence it is based on,
* the URL of the authoritative documentation,
* the date that documentation was last updated (as published by the
  documentation itself), and
* the date this project last verified the claim against that documentation.

The dates matter. When the documentation changes, the verification date stops
being current and the constant has to be reviewed again; the test suite
checks that every constant still carries its sources, so a constant cannot
lose its provenance without the build noticing.

Sources (all verified on the dates recorded below):

``application-element``
    https://developer.android.com/guide/topics/manifest/application-element
``activity-element``
    https://developer.android.com/guide/topics/manifest/activity-element
``provider-element``
    https://developer.android.com/guide/topics/manifest/provider-element
``behavior-changes-12``
    https://developer.android.com/about/versions/12/behavior-changes-12
``security-config``
    https://developer.android.com/privacy-and-security/security-config
"""

from __future__ import annotations

from dataclasses import dataclass

#: The namespace of the Android attributes in a manifest.
ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"

#: The date this project last verified the platform claims below against the
#: documentation that is cited next to them.
PLATFORM_REFERENCE_VERIFIED_ON = "2026-10-20"


@dataclass(frozen=True)
class PlatformClaim:
    """One documented claim about the Android platform."""

    name: str
    value: object
    statement: str
    source: str
    source_last_updated: str

    def as_dict(self) -> dict[str, object]:
        """A JSON-serialisable representation."""
        return {
            "name": self.name,
            "value": self.value,
            "statement": self.statement,
            "source": self.source,
            "source_last_updated": self.source_last_updated,
            "verified_on": PLATFORM_REFERENCE_VERIFIED_ON,
        }


#: The API level at which the network security configuration exists.
#:
#: ``android:networkSecurityConfig`` was added in API level 24, and the
#: platform documentation states that a network security configuration is
#: the way to control cleartext traffic for API levels 24 and above.
API_LEVEL_NETWORK_SECURITY_CONFIG = 24

#: The API level from which cleartext traffic is denied by default.
#:
#: "The default value for apps that target API level 27 or lower is 'true'.
#: Apps that target API level 28 or higher default to 'false'."
API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT = 28

#: The API level from which ``android:usesCleartextTraffic`` is ignored.
#:
#: "This attribute is getting deprecated and will be ignored for apps
#: targeting API levels 38 and above."
API_LEVEL_CLEARTEXT_ATTRIBUTE_IGNORED = 38

#: The API level from which an explicit ``android:exported`` is required.
#:
#: "If your app targets Android 12 or higher and contains activities,
#: services, or broadcast receivers that use intent filters, you must
#: explicitly declare the android:exported attribute for these app
#: components."
API_LEVEL_EXPLICIT_EXPORTED_REQUIRED = 31

#: The API level from which the default of ``android:exported`` for a
#: content provider is false.
#:
#: "If you set android:targetSdkVersion to 17 or higher, then the default
#: value is 'false' for devices running API level 17 and higher."
API_LEVEL_PROVIDER_EXPORTED_DEFAULT_FALSE = 17

#: The documented default of ``android:debuggable``.
DEFAULT_DEBUGGABLE = False

#: The documented default of ``android:allowBackup``.
DEFAULT_ALLOW_BACKUP = True


#: Every documented claim, with its source. The report and the raw report
#: carry this table, so a reader can see exactly which platform semantics a
#: finding was based on.
PLATFORM_CLAIMS: tuple[PlatformClaim, ...] = (
    PlatformClaim(
        name="api_level_network_security_config",
        value=API_LEVEL_NETWORK_SECURITY_CONFIG,
        statement=(
            "android:networkSecurityConfig specifies the name of the XML file that contains "
            "the application's network security configuration. This attribute was added in API "
            "level 24. Specify a Network Security Configuration to control cleartext traffic "
            "for API levels 24 and above."
        ),
        source="https://developer.android.com/guide/topics/manifest/application-element",
        source_last_updated="2026-08-21",
    ),
    PlatformClaim(
        name="api_level_cleartext_denied_by_default",
        value=API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT,
        statement=(
            "android:usesCleartextTraffic indicates whether the app intends to use cleartext "
            "network traffic, such as cleartext HTTP. The default value for apps that target "
            "API level 27 or lower is 'true'. Apps that target API level 28 or higher default "
            "to 'false'."
        ),
        source="https://developer.android.com/guide/topics/manifest/application-element",
        source_last_updated="2026-08-21",
    ),
    PlatformClaim(
        name="api_level_cleartext_attribute_ignored",
        value=API_LEVEL_CLEARTEXT_ATTRIBUTE_IGNORED,
        statement=(
            "This attribute is getting deprecated and will be ignored for apps targeting API "
            "levels 38 and above. Specify a Network Security Configuration to control "
            "cleartext traffic for API levels 24 and above."
        ),
        source="https://developer.android.com/guide/topics/manifest/application-element",
        source_last_updated="2026-08-21",
    ),
    PlatformClaim(
        name="api_level_explicit_exported_required",
        value=API_LEVEL_EXPLICIT_EXPORTED_REQUIRED,
        statement=(
            "If your app targets Android 12 or higher and contains activities, services, or "
            "broadcast receivers that use intent filters, you must explicitly declare the "
            "android:exported attribute for these app components. If the app component "
            "includes the LAUNCHER category, set android:exported to true. In most other "
            "cases, set android:exported to false."
        ),
        source="https://developer.android.com/about/versions/12/behavior-changes-12",
        source_last_updated="2026-10-16",
    ),
    PlatformClaim(
        name="api_level_provider_exported_default_false",
        value=API_LEVEL_PROVIDER_EXPORTED_DEFAULT_FALSE,
        statement=(
            "Because this attribute was introduced in API level 17, all devices running API "
            "level 16 and lower behave as though this attribute is set 'true'. If you set "
            "android:targetSdkVersion to 17 or higher, then the default value is 'false' for "
            "devices running API level 17 and higher."
        ),
        source="https://developer.android.com/guide/topics/manifest/provider-element",
        source_last_updated="2026-07-01",
    ),
    PlatformClaim(
        name="default_debuggable",
        value=DEFAULT_DEBUGGABLE,
        statement=(
            "android:debuggable states whether the application can be debugged, even when "
            "running on a device in user mode. The default value is 'false'."
        ),
        source="https://developer.android.com/guide/topics/manifest/application-element",
        source_last_updated="2026-08-21",
    ),
    PlatformClaim(
        name="default_allow_backup",
        value=DEFAULT_ALLOW_BACKUP,
        statement=(
            "android:allowBackup states whether to let the application participate in the "
            "backup and restore infrastructure. The default value of this attribute is 'true'."
        ),
        source="https://developer.android.com/guide/topics/manifest/application-element",
        source_last_updated="2026-08-21",
    ),
    PlatformClaim(
        name="default_exported_without_intent_filter",
        value=False,
        statement=(
            "android:exported states whether the activity can be launched by components of "
            "other applications. If 'false', the activity can be launched only by components "
            "of the same application, applications with the same user ID, or privileged system "
            "components. This is the default value when there are no intent filters."
        ),
        source="https://developer.android.com/guide/topics/manifest/activity-element",
        source_last_updated="2026-07-06",
    ),
    PlatformClaim(
        name="default_network_security_config_cleartext",
        value={"api_28_and_above": False, "api_24_to_27": True, "api_23_and_below": True},
        statement=(
            "The default configuration for apps targeting Android 9 (API level 28) and higher "
            "is <base-config cleartextTrafficPermitted='false'> with <certificates "
            "src='system'/>. The default for apps targeting API levels 24 to 27 is "
            "cleartextTrafficPermitted='true' with the system certificates only. The default "
            "for apps targeting API level 23 and lower also trusts the user-added "
            "certificates."
        ),
        source="https://developer.android.com/privacy-and-security/security-config",
        source_last_updated="2026-08-28",
    ),
)


def effective_cleartext_default(target_sdk: int | None) -> bool | None:
    """The documented default of ``android:usesCleartextTraffic``.

    ``None`` when the target SDK level is unknown: an unknown target level
    means the default cannot be computed, and the rule must say so instead
    of guessing.
    """
    if target_sdk is None:
        return None
    return target_sdk < API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT


def default_user_certificates_trusted(target_sdk: int | None) -> bool | None:
    """Whether the platform trusts user-installed certificate authorities.

    Only applications that target API level 23 or lower trust them by
    default.
    """
    if target_sdk is None:
        return None
    return target_sdk <= 23


def claims_as_dicts() -> list[dict[str, object]]:
    """Every documented claim, in a JSON-serialisable form."""
    return [claim.as_dict() for claim in PLATFORM_CLAIMS]


__all__ = [
    "ANDROID_NAMESPACE",
    "API_LEVEL_CLEARTEXT_ATTRIBUTE_IGNORED",
    "API_LEVEL_CLEARTEXT_DENIED_BY_DEFAULT",
    "API_LEVEL_EXPLICIT_EXPORTED_REQUIRED",
    "API_LEVEL_NETWORK_SECURITY_CONFIG",
    "API_LEVEL_PROVIDER_EXPORTED_DEFAULT_FALSE",
    "DEFAULT_ALLOW_BACKUP",
    "DEFAULT_DEBUGGABLE",
    "PLATFORM_CLAIMS",
    "PLATFORM_REFERENCE_VERIFIED_ON",
    "PlatformClaim",
    "claims_as_dicts",
    "default_user_certificates_trusted",
    "effective_cleartext_default",
]
