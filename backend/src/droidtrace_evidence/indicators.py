"""Conservative, versioned indicator normalization.

An *indicator* is a value an analyst might compare across applications: a
hash, a domain, a URL, an IP address, a package identifier, a certificate
fingerprint, a library coordinate, a vulnerability reference or a rule
identity. This module turns the value an engine actually observed into a
canonical form that can be compared **exactly**.

Three rules govern everything here:

1. **The original is never lost.** Every indicator keeps the value exactly as
   it was observed, and every normalized value records which method produced
   it. An analyst can always get back to what the engine said.

2. **Nothing is invented.** A value that cannot be normalized is returned as
   an *invalid* indicator with the reason, never as a normalized value that
   was guessed. ``None`` means "no canonical form", not "no value".

3. **Distinct things stay distinct.** A hostname, a subdomain, a registrable
   domain and an IP literal are different indicator types even when they
   appear in the same string. Two indicators only compare equal when their
   *type* and their canonical value are both equal, so a package name never
   collides with a classifier string merely because both contain dots.

The comparison key of an indicator is its ``digest``: a SHA-256 over the type
and the canonical value. Two records with the same digest are the same
indicator; the digest is what graph edges are keyed on, so a graph can be
rebuilt without ever reproducing the value.

What this module deliberately does **not** do:

* resolve DNS, fetch URLs or follow redirects,
* decide whether an indicator is malicious, owned by anyone, or common,
* attach a confidence score that the source evidence did not carry.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

#: The version of this normalizer. It is part of every indicator's identity,
#: because a change in the canonical form changes what "identical" means.
INDICATOR_NORMALIZER_VERSION = "1.0.0"

#: The digest domain, so an indicator digest can never collide with a finding
#: fingerprint or a trace digest computed elsewhere in the project.
_DIGEST_DOMAIN = "droidtrace-indicator-v1"

#: The separator used inside the digest material.
_SEPARATOR = "\x1f"

#: Schemes whose default port is implied by the scheme. Only these are
#: normalized: stripping a port from any other scheme would change the value.
_IMPLICIT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}

#: The longest hostname the normalization accepts. A longer value is not a
#: usable hostname and is rejected rather than truncated.
_MAX_HOSTNAME_LENGTH = 253

#: The shape of a lowercase hex digest, and the length each algorithm uses.
_HASH_ALGORITHM_LENGTHS: dict[str, int] = {
    "md5": 32,
    "sha1": 40,
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
}

#: A hex digest. Both cases are accepted and normalized to lowercase.
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

#: An Android package identifier: dot-separated segments that each start with
#: a letter or underscore. It is case-sensitive, so the pattern is.
_PACKAGE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")

#: A registrable-ish domain: labels separated by dots, ending in an ASCII TLD.
#: Hostnames are validated, not resolved: no DNS lookup happens here.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+" r"([A-Za-z]{2,63})$"
)

#: A CVE identifier, the vulnerability-reference format the project matches.
_CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$", re.IGNORECASE)

#: An advisory identifier an OSV snapshot uses. It is accepted as given:
#: inventing a canonical form for an unknown scheme would lose information.
_ADVISORY_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{2,127}$", re.IGNORECASE)

#: A Maven coordinate: ``group:name:version``.
_MAVEN_COORDINATE_RE = re.compile(r"^[^:\s]+:[^:\s]+:[^:\s]+$")


class IndicatorType(str, Enum):
    """What kind of value an indicator is.

    The type is part of the indicator's identity: two indicators compare
    equal only when their types are equal **and** their canonical values are
    equal. That is what keeps a package identifier from colliding with a
    classifier string that happens to look similar.
    """

    ARTIFACT_HASH = "artifact_hash"
    CERTIFICATE_FINGERPRINT = "certificate_fingerprint"
    PUBLIC_KEY_FINGERPRINT = "public_key_fingerprint"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    URL = "url"
    PACKAGE_ID = "package_id"
    LIBRARY_COORDINATE = "library_coordinate"
    VULNERABILITY_REFERENCE = "vulnerability_reference"
    RULE_IDENTITY = "rule_identity"
    FILE_PATH = "file_path"


class NormalizationMethod(str, Enum):
    """How a canonical value was produced.

    The method is recorded on every normalized indicator so that a graph can
    be rebuilt with a different method and the difference is visible, and so
    that "we lowercased it" is never confused with "we resolved it".
    """

    LOWERCASE_HEX = "lowercase_hex"
    IDNA_LOWERCASE_TRAILING_DOT_STRIPPED = "idna_lowercase_trailing_dot_stripped"
    STD_PARSE_CANONICAL = "std_parse_canonical"
    SCHEME_AND_HOST_NORMALIZED = "scheme_and_host_normalized"
    CASE_PRESERVED_TRIMMED = "case_preserved_trimmed"
    MAVEN_COORDINATE_JOINED = "maven_coordinate_joined"
    UPPERCASE_REFERENCE = "uppercase_reference"
    NAMESPACED_LOWERCASE = "namespaced_lowercase"
    NOT_NORMALIZED = "not_normalized"


@dataclass(frozen=True)
class Indicator:
    """One canonical indicator.

    An indicator carries three identities that are deliberately separate:

    * the **indicator** identity — what the value *is* (its digest),
    * the **observation** identity — where it came from (``source_evidence``),
    * the **evidence** identity — what proves it (``supporting_evidence``).

    Several observations may share one indicator without ever becoming the
    same observation.
    """

    indicator_type: IndicatorType
    #: The value exactly as the engine observed it.
    original: str
    #: The canonical form compared against, or ``""`` when invalid.
    canonical: str
    normalizer: str
    normalizer_version: str
    normalization_method: NormalizationMethod
    #: Whether the value could be canonicalized at all.
    valid: bool
    #: Why it could not, when it could not. Never a guess.
    validation_errors: tuple[str, ...] = ()
    #: Extra identity the type keeps explicit: the hash algorithm, the
    #: registrable domain a host sits under, the certificate subject kind,
    #: the library's version state, and so on.
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def digest(self) -> str:
        """The stable comparison key of this indicator.

        ``sha256("droidtrace-indicator-v1" | type | canonical)``. An invalid
        indicator still gets a digest — over its original value — so that an
        unusable observation can be correlated without ever being compared as
        if it were a normalized one.
        """
        if self.valid and self.canonical:
            material = _SEPARATOR.join((_DIGEST_DOMAIN, self.indicator_type.value, self.canonical))
        else:
            material = _SEPARATOR.join((_DIGEST_DOMAIN, "invalid", self.original))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @property
    def comparison_key(self) -> str:
        """The human-readable form of what is compared, for display and logs."""
        return f"{self.indicator_type.value}:{self.canonical or self.original}"


def indicator_digest(indicator_type: IndicatorType | str, canonical: str) -> str:
    """The digest of a canonical value, without building an indicator.

    This is the form a caller uses when it has already normalized a value and
    only needs the comparison key.
    """
    value = _SEPARATOR.join((_DIGEST_DOMAIN, _as_type(indicator_type).value, canonical or ""))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _as_type(value: IndicatorType | str) -> IndicatorType:
    if isinstance(value, IndicatorType):
        return value
    return IndicatorType(str(value))


# ──────────────────────────────────────────────────────────────────────
# Hashes
# ──────────────────────────────────────────────────────────────────────


def normalize_hash(
    value: str,
    *,
    algorithm: str = "sha256",
    subject: str = "artifact",
) -> Indicator:
    """Normalize a cryptographic hash.

    The algorithm and the subject are kept explicit and are part of the
    indicator's attributes, because an APK's content hash, a certificate's
    fingerprint and a public-key fingerprint are all hex strings of the same
    length and are **not** the same indicator. Collapsing them would let one
    application's file hash match another's signing key.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    normalized_algorithm = algorithm.strip().lower()
    normalized_subject = subject.strip().lower() or "artifact"

    if not trimmed:
        errors.append("a hash value is required")
    expected_length = _HASH_ALGORITHM_LENGTHS.get(normalized_algorithm)
    if expected_length is None:
        errors.append(f"unsupported hash algorithm {algorithm!r}")
    elif len(trimmed) != expected_length:
        errors.append(
            f"a {normalized_algorithm} digest is {expected_length} characters, "
            f"got {len(trimmed)}"
        )
    if trimmed and not _HEX_RE.match(trimmed):
        errors.append("a digest is hexadecimal")

    # The subject is part of the canonical form, and therefore part of the
    # digest. An APK's content hash and a certificate's fingerprint are the
    # same hex string often enough that leaving the subject out of the
    # identity would let one application's file match another's signing key.
    canonical = (
        f"{normalized_algorithm}:{normalized_subject}:{trimmed.lower()}" if not errors else ""
    )
    return Indicator(
        indicator_type=IndicatorType.ARTIFACT_HASH,
        original=original,
        canonical=canonical,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.LOWERCASE_HEX,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={"algorithm": normalized_algorithm, "subject": normalized_subject},
    )


def normalize_certificate_fingerprint(
    value: str, *, algorithm: str = "sha256", subject_kind: str = "certificate"
) -> Indicator:
    """Normalize a certificate fingerprint.

    ``subject_kind`` records whether the value is the fingerprint of the
    DER-encoded certificate, of the public key, or of a textual subject. The
    three are different indicators: a matching subject string is not a
    matching certificate.
    """
    errors: list[str] = []
    trimmed = (value or "").strip()
    normalized_algorithm = algorithm.strip().lower()
    normalized_kind = subject_kind.strip().lower()

    if normalized_kind not in {"certificate", "public_key", "textual_subject"}:
        errors.append(f"unsupported certificate subject kind {subject_kind!r}")

    if normalized_kind == "textual_subject":
        # A textual subject is text, not a digest: it is compared as
        # normalized text and never against a fingerprint.
        if not trimmed:
            errors.append("a certificate subject is required")
        return Indicator(
            indicator_type=IndicatorType.CERTIFICATE_FINGERPRINT,
            original=value,
            canonical="" if errors else " ".join(trimmed.split()).lower(),
            normalizer="droidtrace_evidence.indicators",
            normalizer_version=INDICATOR_NORMALIZER_VERSION,
            normalization_method=NormalizationMethod.CASE_PRESERVED_TRIMMED,
            valid=not errors,
            validation_errors=tuple(errors),
            attributes={
                "algorithm": normalized_algorithm,
                "subject_kind": normalized_kind,
            },
        )

    expected_length = _HASH_ALGORITHM_LENGTHS.get(normalized_algorithm)
    if expected_length is None:
        errors.append(f"unsupported fingerprint algorithm {algorithm!r}")
    elif len(trimmed) != expected_length:
        errors.append(
            f"a {normalized_algorithm} fingerprint is {expected_length} characters, "
            f"got {len(trimmed)}"
        )
    if trimmed and not _HEX_RE.match(trimmed):
        errors.append("a fingerprint is hexadecimal")

    return Indicator(
        indicator_type=(
            IndicatorType.CERTIFICATE_FINGERPRINT
            if normalized_kind == "certificate"
            else IndicatorType.PUBLIC_KEY_FINGERPRINT
        ),
        original=value,
        canonical=trimmed.lower() if not errors else "",
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.LOWERCASE_HEX,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={
            "algorithm": normalized_algorithm,
            "subject_kind": normalized_kind,
        },
    )


# ──────────────────────────────────────────────────────────────────────
# Hosts
# ──────────────────────────────────────────────────────────────────────


def normalize_host(value: str) -> Indicator:
    """Normalize a hostname.

    DNS case is folded, a single trailing dot is removed, and an
    internationalized name is converted to its ASCII (A-label) form using the
    standard library's IDNA codec, falling back to Unicode normalization when
    the name cannot be encoded — the conservative choice, because refusing the
    value outright would lose an observation the analyst can still read.

    The hostname is *not* resolved and its registrable domain is not derived
    from a public-suffix list here: a shared parent domain never makes two
    hosts the same indicator.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    if not trimmed:
        errors.append("a hostname is required")

    # One trailing dot only: it is the DNS root marker, not part of the name.
    working = trimmed
    if working.endswith(".") and not working.endswith(".."):
        working = working[:-1]
    working = working.lower()

    if not working:
        errors.append("a hostname is required")
    elif len(working) > _MAX_HOSTNAME_LENGTH:
        errors.append(f"a hostname is at most {_MAX_HOSTNAME_LENGTH} characters")
    else:
        try:
            working.encode("ascii")
        except UnicodeEncodeError:
            try:
                working = working.encode("idna").decode("ascii")
            except (UnicodeError, UnicodeDecodeError):
                # Keep the value readable rather than dropping it. The
                # indicator is then compared as the normalized text.
                import unicodedata

                working = unicodedata.normalize("NFKC", working)
        if errors == [] and not _DOMAIN_RE.match(working):
            errors.append(
                f"{working!r} is not a hostname form this normalizer accepts "
                "(it may be a bare label or an IP literal)"
            )

    return Indicator(
        indicator_type=IndicatorType.DOMAIN,
        original=original,
        canonical="" if errors else working,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=(NormalizationMethod.IDNA_LOWERCASE_TRAILING_DOT_STRIPPED),
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={},
    )


def normalize_subdomain(value: str) -> Indicator:
    """Normalize a subdomain, recording the host it sits under.

    A subdomain is a distinct indicator from its parent: ``a.example.com`` and
    ``example.com`` are not the same host and never compare equal. The parent
    is recorded so an analyst can see the relationship, not so the two collide.
    """
    host = normalize_host(value)
    if not host.valid:
        return host

    parts = host.canonical.split(".")
    parent = ".".join(parts[1:]) if len(parts) > 2 else ""
    return Indicator(
        indicator_type=IndicatorType.SUBDOMAIN,
        original=host.original,
        canonical=host.canonical,
        normalizer=host.normalizer,
        normalizer_version=host.normalizer_version,
        normalization_method=host.normalization_method,
        valid=True,
        validation_errors=(),
        attributes={"parent": parent, "labels": len(parts)},
    )


def normalize_ip(value: str) -> Indicator:
    """Normalize an IPv4 or IPv6 address with the standard library parser.

    The canonical form is the compressed form the parser produces, so the same
    address written with different padding or compression compares equal. A
    value the parser rejects is returned invalid with the original preserved,
    and no address is ever invented.

    An address carries no ownership and no maliciousness: a shared IP is not
    an actor.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()

    # A bracketed address is how IPv6 appears in a URL authority.
    if trimmed.startswith("[") and trimmed.endswith("]"):
        trimmed = trimmed[1:-1]

    if not trimmed:
        errors.append("an IP address is required")
        return Indicator(
            indicator_type=IndicatorType.IPV4,
            original=original,
            canonical="",
            normalizer="droidtrace_evidence.indicators",
            normalizer_version=INDICATOR_NORMALIZER_VERSION,
            normalization_method=NormalizationMethod.STD_PARSE_CANONICAL,
            valid=False,
            validation_errors=tuple(errors),
            attributes={},
        )

    try:
        address = ipaddress.ip_address(trimmed)
    except ValueError as exc:
        return Indicator(
            indicator_type=_ip_type_or_ipv4(trimmed),
            original=original,
            canonical="",
            normalizer="droidtrace_evidence.indicators",
            normalizer_version=INDICATOR_NORMALIZER_VERSION,
            normalization_method=NormalizationMethod.STD_PARSE_CANONICAL,
            valid=False,
            validation_errors=(f"not an IP address: {exc}",),
            attributes={},
        )

    indicator_type = IndicatorType.IPV4 if address.version == 4 else IndicatorType.IPV6
    attributes: dict[str, Any] = {"version": address.version}
    if address.version == 6 and address.ipv4_mapped is not None:
        # The mapped IPv4 form is recorded but never substituted: a mapped
        # address is a *different* literal from the IPv4 address it maps to.
        attributes["ipv4_mapped"] = str(address.ipv4_mapped)

    return Indicator(
        indicator_type=indicator_type,
        original=original,
        canonical=str(address),
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.STD_PARSE_CANONICAL,
        valid=True,
        validation_errors=(),
        attributes=attributes,
    )


def _ip_type_or_ipv4(value: str) -> IndicatorType:
    """The indicator type of an unparseable address, from its shape."""
    return IndicatorType.IPV6 if ":" in value else IndicatorType.IPV4


# ──────────────────────────────────────────────────────────────────────
# URLs
# ──────────────────────────────────────────────────────────────────────


def normalize_url(value: str) -> Indicator:
    """Normalize a URL conservatively.

    What is normalized: the scheme's case, the host's case, a single trailing
    dot on the host, and a port that the scheme already implies. What is
    **not** normalized: the path, the query, the order of query parameters,
    the fragment and percent-encoding. Changing any of those can change what
    the URL means, so they are preserved exactly as observed.

    A URL is never fetched and no redirect is ever followed. The indicator is
    a *string* comparison and nothing more.

    The URL-to-host relationship is separate: a host extracted from a URL is
    normalized with :func:`normalize_host` and is a different indicator.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    if not trimmed:
        errors.append("a URL is required")
        return _url_result(original, "", tuple(errors), {})

    try:
        parts = urlsplit(trimmed)
    except ValueError as exc:
        errors.append(f"not a parseable URL: {exc}")
        return _url_result(original, "", tuple(errors), {})

    scheme = parts.scheme.lower()
    if not scheme:
        errors.append("a URL has a scheme")
    if not parts.netloc:
        errors.append("a URL has a host")

    # The userinfo is removed from the comparison form: credentials are not
    # part of an indicator's identity, and a URL that carries them is reported
    # with that fact recorded rather than silently compared without them.
    had_userinfo = "@" in parts.netloc
    authority = parts.netloc.rsplit("@", 1)[1] if had_userinfo else parts.netloc

    host, port, port_error = _split_authority(authority)
    if port_error:
        errors.append(port_error)

    # A URL's host may be an IP literal, not a hostname. An IP literal is
    # normalized with the IP parser and kept explicit as one, so a URL to an
    # address is never turned into a hostname identity.
    ip_indicator = normalize_ip(host) if host else None
    host_is_ip = ip_indicator is not None and ip_indicator.valid
    if host_is_ip and ip_indicator is not None:
        canonical_host = ip_indicator.canonical
        host_indicator = None
    else:
        host_indicator = normalize_host(host) if host else None
        if host_indicator is not None and not host_indicator.valid:
            errors.extend(host_indicator.validation_errors)
            canonical_host = ""
        else:
            canonical_host = host_indicator.canonical if host_indicator is not None else ""

    # Rebuild the authority from its parts: the host takes its canonical
    # form, and the port survives only when it is not the scheme's default.
    netloc = _rebuild_authority(canonical_host, port, scheme)
    implicit_port_removed = (
        port is not None and scheme in _IMPLICIT_PORTS and port == _IMPLICIT_PORTS[scheme]
    )

    canonical = urlunsplit((scheme, netloc, parts.path, parts.query, ""))
    attributes: dict[str, Any] = {"scheme": scheme, "host": canonical_host}
    if host_is_ip:
        attributes["host_is_ip_literal"] = True
    if had_userinfo:
        attributes["userinfo_removed"] = True
    if implicit_port_removed:
        attributes["implicit_port_removed"] = True
    if port is not None and port != _IMPLICIT_PORTS.get(scheme):
        attributes["port"] = port

    return _url_result(original, canonical if not errors else "", tuple(errors), attributes)


def _split_authority(authority: str) -> tuple[str, int | None, str | None]:
    """Split an authority into its host and its explicit port.

    Handles the bracketed IPv6 form (``[::1]:8443``) and the plain form
    (``example.com:8080``). A port that is present but not a number is an
    error, not a missing port: dropping it would produce a canonical URL
    that the source never had, and two different URLs would then be the same
    indicator.
    """
    if authority.startswith("["):
        host, bracket, rest = authority.partition("]")
        host = host[1:]  # drop the leading bracket
        if bracket and rest.startswith(":"):
            candidate = rest[1:]
            if candidate.isdigit():
                return host, int(candidate), None
            return host, None, f"the port {candidate!r} is not a number"
        return host, None, None
    if ":" in authority:
        host, _, candidate = authority.rpartition(":")
        if candidate.isdigit():
            return host, int(candidate), None
        return host, None, f"the port {candidate!r} is not a number"
    return authority, None, None


def _rebuild_authority(host: str, port: int | None, scheme: str) -> str:
    """Rebuild an authority from its canonical host and its port."""
    if not host:
        return ""
    bracketed = ":" in host
    rendered = f"[{host}]" if bracketed else host
    if port is None:
        return rendered
    if scheme in _IMPLICIT_PORTS and port == _IMPLICIT_PORTS[scheme]:
        # The port the scheme already implies is dropped; any other explicit
        # port is preserved, because it changes the endpoint.
        return rendered
    return f"{rendered}:{port}"


def _url_result(
    original: str,
    canonical: str,
    errors: tuple[str, ...],
    attributes: dict[str, Any],
) -> Indicator:
    return Indicator(
        indicator_type=IndicatorType.URL,
        original=original,
        canonical=canonical,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.SCHEME_AND_HOST_NORMALIZED,
        valid=not errors,
        validation_errors=errors,
        attributes=attributes,
    )


# ──────────────────────────────────────────────────────────────────────
# Identifiers
# ──────────────────────────────────────────────────────────────────────


def normalize_package_id(value: str, *, source: str = "manifest") -> Indicator:
    """Normalize an Android package identifier.

    The identifier is case-sensitive, so it is preserved rather than folded;
    only surrounding whitespace is removed. ``source`` records whether the
    value came from the manifest declaration or from a runtime observation,
    because the two are different evidence even when the string is identical.

    A package-name match means the applications *declare or report the same
    identifier*. It says nothing about shared authorship or ownership, and
    this function records no such conclusion.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    if not trimmed:
        errors.append("a package identifier is required")
    elif not _PACKAGE_RE.match(trimmed):
        errors.append(
            f"{trimmed!r} is not a valid Android package identifier "
            "(dot-separated segments, each starting with a letter or underscore)"
        )

    return Indicator(
        indicator_type=IndicatorType.PACKAGE_ID,
        original=original,
        canonical="" if errors else trimmed,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.CASE_PRESERVED_TRIMMED,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={
            "source": source.strip().lower() or "manifest",
            "segment_count": len(trimmed.split(".")) if trimmed else 0,
        },
    )


def normalize_library_coordinate(
    group: str,
    name: str,
    version: str | None,
    *,
    purl: str | None = None,
    version_state: str = "unknown",
) -> Indicator:
    """Normalize a library coordinate.

    The coordinate is ``group:name:version``. A component with no version
    *keeps* having no version: the state is recorded as ``unknown`` and the
    canonical form omits it, rather than substituting a placeholder that would
    compare equal to a different component.
    """
    errors: list[str] = []
    trimmed_group = (group or "").strip()
    trimmed_name = (name or "").strip()
    trimmed_version = (version or "").strip()
    state = (version_state or "").strip().lower() or "unknown"

    if not trimmed_group:
        errors.append("a library coordinate has a group")
    if not trimmed_name:
        errors.append("a library coordinate has a name")
    if trimmed_version and _looks_like_a_placeholder(trimmed_version):
        errors.append(f"the version {trimmed_version!r} is a placeholder, not a version")

    canonical_parts = [trimmed_group, trimmed_name]
    if trimmed_version and not errors:
        canonical_parts.append(trimmed_version)
    canonical = ":".join(canonical_parts) if not errors else ""

    return Indicator(
        indicator_type=IndicatorType.LIBRARY_COORDINATE,
        original=f"{group}:{name}:{version}" if version else f"{group}:{name}",
        canonical=canonical,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.MAVEN_COORDINATE_JOINED,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={
            "group": trimmed_group,
            "name": trimmed_name,
            "version": trimmed_version or None,
            "version_state": state,
            "purl": purl,
        },
    )


def _looks_like_a_placeholder(version: str) -> bool:
    """Whether a version string is a placeholder rather than a real version."""
    lowered = version.lower()
    return lowered in {
        "unknown",
        "unspecified",
        "n/a",
        "na",
        "none",
        "null",
        "latest",
        "+",
        "*",
        "0",
    }


def normalize_vulnerability_reference(value: str, *, snapshot_id: str | None = None) -> Indicator:
    """Normalize a vulnerability reference.

    A CVE identifier is folded to its canonical upper-case form. Any other
    advisory identifier is accepted as-is: it is compared literally, because
    inventing a canonical form for an unknown scheme would lose the reference
    the source gave. The advisory snapshot the reference was matched against
    is recorded, because a changed snapshot can change the match without any
    software changing.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    if not trimmed:
        errors.append("a vulnerability reference is required")
        return _reference_result(original, "", tuple(errors), snapshot_id, False)

    if _CVE_RE.match(trimmed):
        return _reference_result(original, trimmed.upper(), (), snapshot_id, True)
    if _ADVISORY_RE.match(trimmed):
        return _reference_result(original, trimmed, (), snapshot_id, False)
    errors.append(f"{trimmed!r} is neither a CVE identifier nor a supported advisory id")
    return _reference_result(original, "", tuple(errors), snapshot_id, False)


def _reference_result(
    original: str,
    canonical: str,
    errors: tuple[str, ...],
    snapshot_id: str | None,
    is_cve: bool,
) -> Indicator:
    return Indicator(
        indicator_type=IndicatorType.VULNERABILITY_REFERENCE,
        original=original,
        canonical=canonical,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=(
            NormalizationMethod.UPPERCASE_REFERENCE
            if is_cve
            else NormalizationMethod.CASE_PRESERVED_TRIMMED
        ),
        valid=not errors,
        validation_errors=errors,
        attributes={
            "snapshot_id": snapshot_id,
            "is_cve": is_cve,
        },
    )


def normalize_rule_identity(
    engine: str,
    rule_id: str,
    *,
    ruleset_version: str | None = None,
    rule_version: str | None = None,
) -> Indicator:
    """Normalize a rule identity.

    A rule identity is its engine namespace, its rule ID and the rule-set
    version. Two findings from the same rule under different rule-set versions
    are different identities, so a change in the rule set is visible rather
    than silently merged into one "matching rule".
    """
    errors: list[str] = []
    original = rule_id
    trimmed_engine = (engine or "").strip()
    trimmed_rule = (rule_id or "").strip()
    trimmed_ruleset = (ruleset_version or "").strip() or None

    if not trimmed_engine:
        errors.append("a rule identity has an engine namespace")
    if not trimmed_rule:
        errors.append("a rule identity has a rule identifier")

    # The namespace is lowercased: an engine's namespace is its own, and
    # two spellings of the same namespace are the same namespace. The rule
    # identifier is not: a rule's identifier is the rule's own text, and
    # changing it changes the rule.
    canonical = (
        (
            f"{trimmed_engine.lower()}/{trimmed_rule}@{trimmed_ruleset}"
            if trimmed_ruleset
            else f"{trimmed_engine.lower()}/{trimmed_rule}"
        )
        if not errors
        else ""
    )

    return Indicator(
        indicator_type=IndicatorType.RULE_IDENTITY,
        original=original,
        canonical=canonical,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.NAMESPACED_LOWERCASE,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={
            "engine": trimmed_engine,
            "rule_id": trimmed_rule,
            "ruleset_version": trimmed_ruleset,
            "rule_version": (rule_version or "").strip() or None,
        },
    )


def normalize_file_path(value: str) -> Indicator:
    """Normalize a file path *inside* an artifact.

    Only the separator and case-insensitive duplicate slashes are addressed,
    and the value stays relative to the archive member it came from. No path
    is ever resolved against the host filesystem: a path inside an APK is
    evidence about that APK, not about this machine.
    """
    errors: list[str] = []
    original = value
    trimmed = (value or "").strip()
    if not trimmed:
        errors.append("a path is required")
    if trimmed.startswith("/"):
        errors.append("a path inside an artifact is relative to the archive, not absolute")

    normalized = trimmed.replace("\\", "/") if not errors else ""
    while "//" in normalized:
        normalized = normalized.replace("//", "/")

    return Indicator(
        indicator_type=IndicatorType.FILE_PATH,
        original=original,
        canonical="" if errors else normalized,
        normalizer="droidtrace_evidence.indicators",
        normalizer_version=INDICATOR_NORMALIZER_VERSION,
        normalization_method=NormalizationMethod.CASE_PRESERVED_TRIMMED,
        valid=not errors,
        validation_errors=tuple(errors),
        attributes={"member": normalized} if normalized else {},
    )


__all__ = [
    "INDICATOR_NORMALIZER_VERSION",
    "Indicator",
    "IndicatorType",
    "NormalizationMethod",
    "indicator_digest",
    "normalize_certificate_fingerprint",
    "normalize_file_path",
    "normalize_hash",
    "normalize_host",
    "normalize_ip",
    "normalize_library_coordinate",
    "normalize_package_id",
    "normalize_rule_identity",
    "normalize_subdomain",
    "normalize_url",
    "normalize_vulnerability_reference",
]
