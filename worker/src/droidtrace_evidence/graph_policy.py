"""The common-indicator policy (Phase 09 Slice C).

Some indicators are so widely shared that a relationship through them is
nearly meaningless on its own: a CDN hostname, an analytics endpoint, an
Android/Google namespace, a debug signing certificate, a popular SDK.

This module is **not** a threat-intelligence feed and it does not decide
whether an indicator is malicious or common *in the wild*. It is a small,
locally defined, versioned annotation list with three jobs:

1. label an indicator or an edge as low-discrimination, so a graph can show
   the relationship without implying it means much,
2. record *why* it was labelled — the policy ID, the rationale and the source
   the entry was taken from,
3. never remove the observation. Suppression here means *de-emphasis*, and the
   raw evidence, the finding and every edge to them stay available.

Because it is versioned, the effect is reproducible: a graph built under one
policy revision is never silently re-read as another, and re-running a graph
with a changed policy produces a new snapshot rather than an edit of the old
one.

The entries below are drawn from this repository's own analysis sources — the
platform host list the static engine already maintains, the library
fingerprint catalogue, and the certificate report's own trust-anchor hints —
rather than from an external feed that would be silently downloaded during
offline analysis.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum

#: The version of this policy. It is recorded on every annotated edge.
COMMON_INDICATOR_POLICY_VERSION = "1.0"

#: Where this policy came from. Every entry cites it.
POLICY_SOURCE = "droidtrace.repository.sources/1.0"


class PolicyScope(str, Enum):
    """What a policy entry annotates."""

    DOMAIN = "domain"
    CERTIFICATE_SUBJECT = "certificate_subject"
    LIBRARY = "library"
    PACKAGE_NAMESPACE = "package_namespace"


class Deemphasis(str, Enum):
    """How strongly the relationship is de-emphasised.

    ``LOW_DISCRIMINATION`` means the indicator is so widely shared that a
    relationship through it is close to meaningless on its own.
    ``CONTEXTUAL`` means it is worth showing but not worth weighting.
    """

    LOW_DISCRIMINATION = "low_discrimination"
    CONTEXTUAL = "contextual"


@dataclass(frozen=True)
class CommonIndicatorEntry:
    """One entry of the local policy."""

    policy_id: str
    pattern: str
    scope: PolicyScope
    deemphasis: Deemphasis
    #: Why this is annotated, and what the annotation does *not* claim.
    rationale: str
    #: The in-repository source the entry came from.
    source: str


#: The policy itself. Each pattern is matched against an indicator's canonical
#: value with the notes below; a match never deletes or hides anything.
COMMON_INDICATOR_ENTRIES: tuple[CommonIndicatorEntry, ...] = (
    CommonIndicatorEntry(
        policy_id="android-platform-namespace",
        pattern="android.com",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "the Android platform namespace appears in every application and "
            "is not evidence of shared authorship or behaviour"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="google-platform-namespace",
        pattern="google.com",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "Google's own infrastructure is shared by essentially every Android "
            "application; a relationship through it carries no attribution"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="google-apis-subdomain",
        pattern="googleapis.com",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "the shared Google API endpoint is common infrastructure and is "
            "not evidence of common control"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="w3c-namespaces",
        pattern="w3.org",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "W3C schema namespaces appear in resource declarations of every "
            "application and are not application behaviour"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="apache-xml-namespace",
        pattern="apache.org",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "the Apache XML namespace is a schema reference, not an endpoint "
            "the application contacts"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="xmlpull-namespace",
        pattern="xmlpull.org",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=("an XML parser namespace reference, not a network endpoint"),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="advertising-schema",
        pattern="schemas.android.com",
        scope=PolicyScope.DOMAIN,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "an advertising identifier schema namespace; it is not an endpoint "
            "and does not indicate advertising activity"
        ),
        source="worker/src/droidtrace/static/indicators.py _PLATFORM_HOSTS",
    ),
    CommonIndicatorEntry(
        policy_id="android-debug-certificate",
        pattern="cn=android debug",
        scope=PolicyScope.CERTIFICATE_SUBJECT,
        deemphasis=Deemphasis.LOW_DISCRIMINATION,
        rationale=(
            "the Android debug key is generated locally for every debug build "
            "and is a weak, shared signal; two applications signing with it are "
            "not thereby the same author"
        ),
        source="worker/src/droidtrace/engines/adapters/certificate.py trust-anchor hints",
    ),
    CommonIndicatorEntry(
        policy_id="popular-sdk-google-play-services",
        pattern="com.google.android.gms",
        scope=PolicyScope.LIBRARY,
        deemphasis=Deemphasis.CONTEXTUAL,
        rationale=(
            "Google Play services is present in a large share of applications; "
            "its presence is a development choice, not evidence of behaviour"
        ),
        source="worker/src/droidtrace/engines/adapters/library_fingerprint.py KNOWN_LIBRARY_FINGERPRINTS",
    ),
    CommonIndicatorEntry(
        policy_id="popular-sdk-androidx",
        pattern="androidx",
        scope=PolicyScope.LIBRARY,
        deemphasis=Deemphasis.CONTEXTUAL,
        rationale=(
            "the AndroidX support libraries are the default UI and lifecycle "
            "components of a modern application"
        ),
        source="worker/src/droidtrace/engines/adapters/sca_adapter.py known framework prefixes",
    ),
    CommonIndicatorEntry(
        policy_id="popular-network-stack",
        pattern="okhttp",
        scope=PolicyScope.LIBRARY,
        deemphasis=Deemphasis.CONTEXTUAL,
        rationale=(
            "OkHttp is the most widely used HTTP client on Android; sharing it "
            "is not evidence of shared behaviour"
        ),
        source="worker/src/droidtrace/engines/adapters/sca_adapter.py known framework prefixes",
    ),
    CommonIndicatorEntry(
        policy_id="known-tracker-signature",
        pattern="exodus",
        scope=PolicyScope.LIBRARY,
        deemphasis=Deemphasis.CONTEXTUAL,
        rationale=(
            "a tracker signature supports the *presence* of a library in the "
            "application; it does not show that the tracker ran, contacted the "
            "network, or exfiltrated data"
        ),
        source="worker/src/droidtrace/engines/adapters/library_fingerprint.py exodus-tracker-indicator",
    ),
)


def policy_digest() -> str:
    """The digest of the policy's content, so its version can be verified.

    A changed entry changes the digest, and the digest is recorded beside the
    policy version, so a reader can tell a relabelled entry from a stable one.
    """
    material = "\n".join(
        f"{entry.policy_id}|{entry.scope.value}|{entry.pattern}|{entry.deemphasis.value}"
        for entry in sorted(COMMON_INDICATOR_ENTRIES, key=lambda item: item.policy_id)
    )
    return hashlib.sha256(
        f"{COMMON_INDICATOR_POLICY_VERSION}|{POLICY_SOURCE}|{material}".encode()
    ).hexdigest()


@dataclass(frozen=True)
class PolicyMatch:
    """What a policy entry said about one indicator."""

    entry: CommonIndicatorEntry
    #: A stable digest of the policy content that produced this annotation.
    policy_digest: str


def _matches(
    entry: CommonIndicatorEntry,
    canonical: str,
    *,
    indicator_type: str = "",
    attributes: dict | None = None,
) -> bool:
    """Whether an entry annotates a canonical value.

    A domain entry matches the domain itself or a subdomain of it, because
    ``a.googleapis.com`` is nonetheless Google infrastructure. It never matches
    a *different* registrable domain that merely contains the same string.

    A URL is matched by its *host*, never by its whole text. The URL
    ``https://a.googleapis.com/x`` is Google infrastructure for exactly the
    reason that ``a.googleapis.com`` is; matching the whole string would
    silently fail to annotate the most common indicator the analysis
    produces.
    """
    if not canonical:
        return False
    if entry.scope is PolicyScope.CERTIFICATE_SUBJECT:
        return entry.pattern in canonical.lower()
    if entry.scope in (PolicyScope.LIBRARY, PolicyScope.PACKAGE_NAMESPACE):
        return entry.pattern in canonical.lower()
    host = canonical.lower()
    if indicator_type == "url":
        host = _host_of(canonical, attributes) or host
    return host == entry.pattern or host.endswith(f".{entry.pattern}")


def _host_of(canonical: str, attributes: dict | None) -> str | None:
    """The host of a URL indicator.

    The normalizer records the host beside the canonical URL. When it does
    not, the host is read from the URL itself; the path, the query and the
    fragment are never part of the comparison.
    """
    recorded = (attributes or {}).get("host")
    if isinstance(recorded, str) and recorded:
        return recorded.lower()
    without_scheme = canonical.split("://", 1)[-1]
    authority = without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        return authority.split("]", 1)[0] + "]"
    return authority.split(":", 1)[0].lower() or None


def annotate_indicator(
    indicator_type: str,
    canonical: str,
    *,
    attributes: dict | None = None,
) -> PolicyMatch | None:
    """The policy entry that annotates this indicator, when one does.

    ``None`` means the policy says nothing, which is the common case. An
    annotation is information about *discrimination*, never a verdict about
    the indicator's meaning.
    """
    for entry in COMMON_INDICATOR_ENTRIES:
        if not _scope_applies(entry, indicator_type, attributes):
            continue
        if _matches(
            entry,
            canonical,
            indicator_type=indicator_type,
            attributes=attributes,
        ):
            return PolicyMatch(entry=entry, policy_digest=policy_digest())
    return None


def _scope_applies(
    entry: CommonIndicatorEntry,
    indicator_type: str,
    attributes: dict | None,
) -> bool:
    """Whether an entry's scope covers an indicator of this type."""
    if entry.scope is PolicyScope.DOMAIN:
        return indicator_type in {"domain", "subdomain", "url"}
    if entry.scope is PolicyScope.CERTIFICATE_SUBJECT:
        return indicator_type == "certificate_fingerprint" and bool(
            (attributes or {}).get("subject_kind") == "textual_subject"
        )
    if entry.scope is PolicyScope.LIBRARY:
        return indicator_type == "library_coordinate"
    return indicator_type == "package_id"


__all__ = [
    "COMMON_INDICATOR_ENTRIES",
    "COMMON_INDICATOR_POLICY_VERSION",
    "CommonIndicatorEntry",
    "Deemphasis",
    "POLICY_SOURCE",
    "PolicyMatch",
    "PolicyScope",
    "annotate_indicator",
    "policy_digest",
]
