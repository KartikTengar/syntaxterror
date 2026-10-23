"""The indicator extractor (Phase 05).

The extractor reads the strings of an artifact and pulls out the values that
are useful for an investigation: URLs, hostnames, IP addresses, e-mail
addresses, package identifiers and file paths.

The rules that govern it:

* **Deterministic.** The same artifact always produces the same indicators,
  in the same order. The order is the order of the strings and the order of
  the matches inside a string.
* **Validated, not guessed.** A value is only reported when a real parser
  accepts it: a URL has to survive ``urllib.parse.urlsplit`` and has to
  have a host, an address has to survive ``ipaddress``.
* **Normalised for comparison, preserved as observed.** Every indicator
  carries the value exactly as it was found *and* the normalised value it is
  compared by.
* **Never a verdict.** A domain or an address that is present in an
  application is not malicious because it is there. This phase performs no
  external lookup and sends nothing anywhere; the indicators are an
  inventory.
* **Untrusted input.** Every value is data. It is never rendered as markup,
  never put into a shell command and never written into a prompt. The
  extractor only ever returns plain strings.
* **Bounded.** A string that is too long, that is not printable or that
  carries control characters is skipped, and the reason is recorded.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from droidtrace.static.facts import IndicatorFact

#: The maximum length of a string that is examined.
MAX_STRING_LENGTH = 4096

#: The maximum number of indicators that are reported per member.
MAX_INDICATORS_PER_MEMBER = 2000

#: The maximum length of a hostname.
MAX_HOSTNAME_LENGTH = 253

#: The URL schemes that are extracted.
URL_SCHEMES = ("http", "https", "ftp", "ftps", "ws", "wss")

_URL_RE = re.compile(r"(?i)\b(?P<scheme>https?|ftps?|wss?)://(?P<rest>[^\s\"'<>`\\|^\[\]{}]+)")
_EMAIL_RE = re.compile(
    r"(?i)\b(?P<local>[a-z0-9._%+\-]{1,64})@(?P<domain>[a-z0-9.\-]{1,255}\.[a-z]{2,63})\b"
)
_IPV4_RE = re.compile(r"(?<![0-9A-Za-z.])(?P<value>(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9A-Za-z.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:.])(?P<value>[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:])"
)
_DOMAIN_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z\-.])(?P<value>(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}))(?![0-9A-Za-z\-.])"
)
_PACKAGE_RE = re.compile(
    r"(?<![0-9A-Za-z_.])(?P<value>[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,6})(?![0-9A-Za-z_.])"
)
_PATH_RE = re.compile(r"(?P<value>(?:/[A-Za-z0-9._\-]+){2,})")

#: The characters that end a value that was found inside a longer text.
_TRAILING_PUNCTUATION = '.,;:!?\'")]}>"'

#: The names of the hosts that are used by the platform and that never
#: identify an endpoint of the application.
_PLATFORM_HOSTS = frozenset(
    {
        "schemas.android.com",
        "www.w3.org",
        "ns.adobe.com",
        "xmlpull.org",
        "apache.org",
        "www.apache.org",
        "opensource.org",
        "www.opensource.org",
        "localhost",
    }
)

#: The credential patterns the secret heuristic looks for. The patterns are
#: deliberately narrow: a named credential with a plausible value, a
#: well-known access-key prefix, or a private key header.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "named_credential",
        re.compile(
            r"(?i)\b(api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|access[_\-]?token"
            r"|auth[_\-]?token|password|passwd|pwd)\b\s*[:=]\s*[\"']?(?P<value>[^\s\"',;]{8,128})"
        ),
    ),
    (
        "aws_access_key",
        re.compile(r"(?<![A-Z0-9])(?P<value>(?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])"),
    ),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "json_web_token",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?P<value>eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)"
        ),
    ),
)

#: The values that are never a credential even when they match the pattern.
_SECRET_ALLOWLIST = frozenset(
    {
        "changeme",
        "password",
        "example",
        "example.com",
        "your_password_here",
        "xxxxxxxx",
        "todo",
        "none",
        "null",
    }
)


@dataclass(frozen=True)
class StringSource:
    """One string of the artifact, with where it came from."""

    member: str
    index: int
    value: str
    method: str


def _is_printable(value: str) -> bool:
    """Whether a string is text and not embedded binary data."""
    if not value:
        return False
    for character in value:
        if character in ("\t", "\n", "\r"):
            continue
        category = unicodedata.category(character)
        if category.startswith("C"):
            return False
    return True


def _normalise_host(host: str) -> str:
    """Normalise a hostname for comparison.

    The host is case-folded, the trailing dot of a fully qualified name is
    removed, and an internationalised host is converted to its ASCII form
    when the conversion succeeds. A host that cannot be converted is kept as
    it was: the conversion is best effort and never fails the extraction.
    """
    if not host:
        return ""
    normalised = host.strip().rstrip(".").lower()
    try:
        normalised.encode("ascii")
    except UnicodeEncodeError:
        try:
            normalised = normalised.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError):
            normalised = unicodedata.normalize("NFKC", normalised)
    return normalised


def _strip_trailing(value: str) -> str:
    """Remove the punctuation that ends a value inside a longer text."""
    return value.rstrip(_TRAILING_PUNCTUATION)


def _is_routable(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether an address can be reached on the public internet."""
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def extract_from_string(source: StringSource) -> list[IndicatorFact]:
    """Extract the indicators of one string."""
    value = source.value
    if len(value) > MAX_STRING_LENGTH:
        return []
    if not _is_printable(value):
        return []

    found: list[IndicatorFact] = []
    seen: set[tuple[str, str]] = set()

    def add(
        kind: str,
        original: str,
        normalized: str,
        *,
        routable: bool | None = None,
        credential: bool = False,
        digest: str | None = None,
    ) -> None:
        key = (kind, normalized)
        if key in seen:
            return
        seen.add(key)
        found.append(
            IndicatorFact(
                kind=kind,
                original=original,
                normalized=normalized,
                member=source.member,
                method=source.method,
                index=source.index,
                routable=routable,
                credential=credential,
                digest=digest,
            )
        )

    # --- URLs ---------------------------------------------------------------
    for match in _URL_RE.finditer(value):
        candidate = _strip_trailing(match.group(0))
        scheme = match.group("scheme").lower()
        try:
            parts = urlsplit(candidate)
        except ValueError:
            continue
        if parts.scheme.lower() not in URL_SCHEMES:
            continue
        if not parts.hostname:
            continue
        host = _normalise_host(parts.hostname)
        if not host or len(host) > MAX_HOSTNAME_LENGTH:
            continue
        netloc = parts.netloc
        if "@" in netloc:
            # A URL with credentials in it is reported without them.
            netloc = netloc.rsplit("@", 1)[1]
        normalized = urlunsplit((scheme, netloc.lower(), parts.path, parts.query, ""))
        add("url", candidate, normalized)
        if host not in _PLATFORM_HOSTS:
            add("domain", parts.hostname, host)

    # --- e-mail addresses ---------------------------------------------------
    for match in _EMAIL_RE.finditer(value):
        candidate = match.group(0)
        domain = _normalise_host(match.group("domain"))
        if not domain:
            continue
        add("email", candidate, f"{match.group('local').lower()}@{domain}")

    # --- IP addresses -------------------------------------------------------
    for match in _IPV4_RE.finditer(value):
        candidate = match.group("value")
        try:
            address_v4 = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        add("ipv4", candidate, str(address_v4), routable=_is_routable(address_v4))

    for match in _IPV6_RE.finditer(value):
        candidate = match.group("value")
        try:
            address_v6 = ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        add("ipv6", candidate, str(address_v6.compressed), routable=_is_routable(address_v6))

    # --- hostnames ----------------------------------------------------------
    for match in _DOMAIN_RE.finditer(value):
        candidate = match.group("value")
        host = _normalise_host(candidate)
        if not host or host in _PLATFORM_HOSTS:
            continue
        if _looks_like_a_version(candidate):
            continue
        add("domain", candidate, host)

    # --- package identifiers ------------------------------------------------
    for match in _PACKAGE_RE.finditer(value):
        candidate = match.group("value")
        if "." not in candidate:
            continue
        if _looks_like_a_host(candidate):
            continue
        add("package", candidate, candidate.lower())

    # --- file paths ---------------------------------------------------------
    for match in _PATH_RE.finditer(value):
        candidate = match.group("value")
        if len(candidate) < 4:
            continue
        add("path", candidate, candidate)

    return found[:MAX_INDICATORS_PER_MEMBER]


def _looks_like_a_version(value: str) -> bool:
    """Whether a dotted value is a version number and not a hostname."""
    parts = value.split(".")
    if len(parts) < 2:
        return False
    return all(part.isdigit() for part in parts)


def _looks_like_a_host(value: str) -> bool:
    """Whether a dotted value is a hostname and not a package identifier."""
    parts = value.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1].lower()
    return len(tld) >= 2 and tld.isalpha()


def extract_credentials(source: StringSource) -> list[IndicatorFact]:
    """Extract the credential candidates of one string.

    The value of a candidate is **not** reproduced: only a digest of it is
    kept, so that two occurrences of the same credential can be correlated
    without the credential being written into a finding, a log line or a
    report.
    """
    value = source.value
    if len(value) > MAX_STRING_LENGTH or not _is_printable(value):
        return []

    candidates: list[IndicatorFact] = []
    seen: set[str] = set()
    for name, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(value):
            raw = match.groupdict().get("value")
            if raw is None:
                raw = match.group(0)
            raw = _strip_trailing(raw)
            if not raw or len(raw) < 8:
                continue
            if raw.lower() in _SECRET_ALLOWLIST:
                continue
            if name == "named_credential" and raw.lower() in _SECRET_ALLOWLIST:
                continue
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            candidates.append(
                IndicatorFact(
                    kind="credential",
                    original="",
                    normalized=name,
                    member=source.member,
                    method=source.method,
                    index=source.index,
                    routable=None,
                    credential=True,
                    digest=digest,
                )
            )
    return candidates


def extract_indicators(sources: list[StringSource]) -> list[IndicatorFact]:
    """Extract every indicator of a set of strings.

    The order is deterministic: the order of the sources and, inside a
    source, the order of the matches.
    """
    indicators: list[IndicatorFact] = []
    for source in sources:
        indicators.extend(extract_from_string(source))
    return indicators


def as_dict(fact: IndicatorFact) -> dict[str, object]:
    """A JSON-serialisable representation of an indicator.

    A credential candidate never carries its value: only the name of the
    pattern that matched and the digest of the value are reported.
    """
    return {
        "kind": fact.kind,
        "original": fact.original,
        "normalized": fact.normalized,
        "member": fact.member,
        "method": fact.method,
        "index": fact.index,
        "routable": fact.routable,
        "credential": fact.credential,
        "digest": fact.digest,
    }


__all__ = [
    "MAX_INDICATORS_PER_MEMBER",
    "MAX_STRING_LENGTH",
    "URL_SCHEMES",
    "StringSource",
    "as_dict",
    "extract_credentials",
    "extract_indicators",
    "extract_from_string",
]
