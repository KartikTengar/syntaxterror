"""A bounded, deterministic STIX 2.1 snapshot parser.

DroidTrace imports a deliberately small subset of STIX 2.1 over JSON. It is
not a general STIX engine: only simple equality indicator patterns for the
indicator classes the analyst workbench can match are accepted, and every
object or pattern outside that subset is counted and reported as a warning
rather than guessed at.

The parser is pure: it reads bytes, never the network, never a clock, and
never the file system. The same bundle therefore produces the same snapshot
identity on every machine.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from droidtrace_evidence.indicators import (
    IndicatorType,
    normalize_host,
    normalize_ip,
    normalize_url,
)

SUPPORTED_SCHEMA_VERSION = "stix-2.1-subset/1.0"

#: The same digest domain and separator as the shared indicator normalizer.
#: A value imported here must compare equal to a graph node built by the
#: worker, or the match would be a coincidence rather than an identity.
_INDICATOR_DIGEST_DOMAIN = "droidtrace-indicator-v1"
_INDICATOR_SEPARATOR = "\x1f"

_HASH_ALGORITHMS = {
    "md5": "md5",
    "sha-1": "sha1",
    "sha1": "sha1",
    "sha-256": "sha256",
    "sha256": "sha256",
    "sha-512": "sha512",
    "sha512": "sha512",
}
_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,254}@[^@\s]{1,255}$")
#: A single comparison inside brackets. Anything more expressive (OR, AND,
#: FOLLOWEDBY, parentheses, object paths) is outside the supported subset.
_PATTERN_RE = re.compile(
    r"^\s*\[\s*(?P<kind>[a-z0-9-]+)\s*:\s*(?P<property>"
    r"hashes\s*\.\s*(?:'[^']+'|[A-Za-z0-9-]+)|value)\s*=\s*'(?P<value>(?:\\.|[^'])*)'"
    r"\s*\]\s*$",
    re.IGNORECASE,
)


class StixImportError(ValueError):
    """The bundle is not a STIX document this release can import."""


class StixPatternError(ValueError):
    """One indicator pattern is outside the supported subset."""


@dataclass(frozen=True)
class ParsedIndicator:
    stix_id: str
    indicator_type: str
    indicator_subtype: str | None
    value: str
    value_digest: str
    pattern: str
    name: str | None
    description: str | None
    confidence: int | None
    labels: tuple[str, ...]
    valid_from: datetime | None
    valid_until: datetime | None
    revoked: bool
    external_references: tuple[dict[str, Any], ...]
    details: dict[str, Any]


@dataclass(frozen=True)
class ParsedBundle:
    bundle_id: str | None
    object_count: int
    indicators: tuple[ParsedIndicator, ...]
    skipped_count: int
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def indicator_count(self) -> int:
        return len(self.indicators)


def indicator_digest(indicator_type: str, canonical: str) -> str:
    """The comparison key shared with the graph's indicator normalizer."""
    material = _INDICATOR_SEPARATOR.join(
        (_INDICATOR_DIGEST_DOMAIN, indicator_type, canonical or "")
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def canonical_value(indicator_type: str, value: str) -> tuple[str, str | None]:
    """Return ``(canonical, subtype)`` or raise :class:`StixPatternError`."""
    if not isinstance(value, str):
        raise StixPatternError("the pattern value is not a string")
    if len(value) > 2048:
        raise StixPatternError("the pattern value is too long")
    if "\x00" in value:
        raise StixPatternError("the pattern value contains a NUL byte")

    if indicator_type == "artifact_hash":
        # The caller passes the algorithm as a suffix; handled below.
        raise StixPatternError("a hash indicator must name its algorithm")

    # Hosts, URLs and IP literals use the same normalizer as the case graph.
    # Keeping one implementation is the only way an imported indicator digest
    # and a worker-observed digest can be trusted to mean the same value.
    if indicator_type == "domain":
        normalized = normalize_host(value)
        if not normalized.valid:
            raise StixPatternError(
                "the domain is not a valid hostname: " + "; ".join(normalized.validation_errors)
            )
        return normalized.canonical, None

    if indicator_type == "url":
        # The shared normalizer preserves an explicit port, including one a
        # URL parser cannot represent. Reject that form here rather than
        # storing a value no browser could have used.
        try:
            _port = urlsplit(value.strip()).port
        except ValueError as exc:
            raise StixPatternError("the URL has an invalid port") from exc
        normalized = normalize_url(value)
        if not normalized.valid:
            raise StixPatternError(
                "the URL is not valid: " + "; ".join(normalized.validation_errors)
            )
        scheme = str(normalized.attributes.get("scheme") or "")
        if scheme not in {"http", "https"}:
            raise StixPatternError("the URL must be an absolute HTTP(S) URL")
        return normalized.canonical, None

    if indicator_type in {"ipv4", "ipv6"}:
        normalized = normalize_ip(value)
        expected = IndicatorType.IPV4 if indicator_type == "ipv4" else IndicatorType.IPV6
        if not normalized.valid:
            raise StixPatternError("the value is not a valid IP address")
        if normalized.indicator_type is not expected:
            raise StixPatternError(f"the value is not an {indicator_type} address")
        return normalized.canonical, None

    if indicator_type == "email":
        email = value.strip().lower()
        if not _EMAIL_RE.match(email):
            raise StixPatternError("the value is not a valid email address")
        return email, None

    raise StixPatternError(f"indicator type {indicator_type!r} is not supported")


def _hash_canonical(algorithm: str, value: str) -> tuple[str, str]:
    algorithm_key = algorithm.strip().strip("'\"").lower()
    subtype = _HASH_ALGORITHMS.get(algorithm_key)
    if subtype is None:
        raise StixPatternError(f"hash algorithm {algorithm!r} is not supported")
    digest = value.strip().lower()
    if len(digest) != _HASH_LENGTHS[subtype] or not _HEX_RE.match(digest):
        raise StixPatternError(f"the value is not a valid {subtype} digest")
    return digest, subtype


def parse_pattern(pattern: str) -> tuple[str, str | None, str, str]:
    """Parse one supported STIX pattern.

    Returns ``(indicator_type, subtype, canonical, digest)``. No nested or
    compound expression is accepted: a pattern this parser does not
    understand must be reported, not approximated.
    """
    if not isinstance(pattern, str):
        raise StixPatternError("the pattern is not a string")
    if len(pattern) > 4096:
        raise StixPatternError("the pattern is too long")
    match = _PATTERN_RE.match(pattern)
    if match is None:
        raise StixPatternError("the pattern is outside the supported equality subset")

    kind = match.group("kind").strip().lower()
    property_name = re.sub(r"\s+", "", match.group("property")).lower()
    raw_value = match.group("value").replace("\\'", "'").replace("\\\\", "\\")

    if property_name.startswith("hashes."):
        if kind != "file":
            raise StixPatternError("a hash property is only supported on file objects")
        algorithm = property_name.split(".", 1)[1]
        digest_value, subtype = _hash_canonical(algorithm, raw_value)
        return (
            "artifact_hash",
            subtype,
            digest_value,
            indicator_digest("artifact_hash", digest_value),
        )

    mapping = {
        ("url", "value"): "url",
        ("domain-name", "value"): "domain",
        ("ipv4-addr", "value"): "ipv4",
        ("ipv6-addr", "value"): "ipv6",
        ("email-addr", "value"): "email",
    }
    indicator_type = mapping.get((kind, property_name))
    if indicator_type is None:
        raise StixPatternError(f"the object/property pair {kind}:{property_name} is not supported")
    canonical, canonical_subtype = canonical_value(indicator_type, raw_value)
    return (
        indicator_type,
        canonical_subtype,
        canonical,
        indicator_digest(indicator_type, canonical),
    )


def _parse_datetime(value: Any, field_name: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise StixImportError(f"indicator {field_name} is not a timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise StixImportError(f"indicator {field_name} is not a valid timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _external_references(value: Any) -> tuple[dict[str, Any], ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise StixImportError("indicator external_references is not a list")
    references: list[dict[str, Any]] = []
    for item in value[:20]:
        if not isinstance(item, dict):
            continue
        reference = {
            key: str(item[key])[:512]
            for key in ("source_name", "description", "url", "external_id")
            if item.get(key) is not None
        }
        if reference:
            references.append(reference)
    return tuple(references)


def _parse_indicator(obj: dict[str, Any]) -> ParsedIndicator:
    stix_id = obj.get("id")
    if not isinstance(stix_id, str) or not stix_id.startswith("indicator--"):
        raise StixImportError("an indicator has no valid STIX id")
    if len(stix_id) > 128:
        raise StixImportError("an indicator id is too long")
    pattern = obj.get("pattern")
    pattern_type = obj.get("pattern_type")
    if not isinstance(pattern, str):
        raise StixPatternError("the indicator has no pattern string")
    if pattern_type not in (None, "stix"):
        raise StixPatternError(f"pattern_type {pattern_type!r} is not supported")
    indicator_type, subtype, canonical, digest = parse_pattern(pattern)
    confidence = obj.get("confidence")
    if confidence is not None and (
        not isinstance(confidence, int)
        or isinstance(confidence, bool)
        or not 0 <= confidence <= 100
    ):
        raise StixImportError("indicator confidence is not an integer in 0..100")
    labels = obj.get("labels")
    if labels is not None and not isinstance(labels, list):
        raise StixImportError("indicator labels is not a list")
    details = {
        "confidence": confidence,
        "pattern_type": pattern_type or "stix",
        "indicator_normalizer": "droidtrace-intel-stix-subset/1.0",
    }
    return ParsedIndicator(
        stix_id=stix_id,
        indicator_type=indicator_type,
        indicator_subtype=subtype,
        value=canonical,
        value_digest=digest,
        pattern=pattern,
        name=str(obj["name"])[:512] if obj.get("name") is not None else None,
        description=str(obj["description"])[:4096] if obj.get("description") is not None else None,
        confidence=confidence,
        labels=tuple(str(label)[:128] for label in (labels or [])[:50]),
        valid_from=_parse_datetime(obj.get("valid_from"), "valid_from"),
        valid_until=_parse_datetime(obj.get("valid_until"), "valid_until"),
        revoked=bool(obj.get("revoked", False)),
        external_references=_external_references(obj.get("external_references")),
        details=details,
    )


def parse_bundle(raw: bytes, *, max_bytes: int, max_objects: int) -> ParsedBundle:
    """Parse a STIX 2.1 JSON bundle over the supported subset."""
    if not raw:
        raise StixImportError("the snapshot bundle is empty")
    if len(raw) > max_bytes:
        raise StixImportError(f"the snapshot bundle exceeds the {max_bytes} byte limit")
    try:
        document = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise StixImportError(
            "the snapshot bundle is not valid JSON or exceeds the nesting limit"
        ) from exc
    if not isinstance(document, dict):
        raise StixImportError("the snapshot bundle is not a JSON object")
    if document.get("type") != "bundle":
        raise StixImportError("the snapshot is not a STIX bundle")
    objects = document.get("objects")
    if not isinstance(objects, list):
        raise StixImportError("the STIX bundle has no objects array")
    if len(objects) > max_objects:
        raise StixImportError(
            f"the STIX bundle has {len(objects)} objects, beyond the {max_objects} limit"
        )

    indicators: list[ParsedIndicator] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()
    skipped = 0
    for index, obj in enumerate(objects):
        if not isinstance(obj, dict):
            skipped += 1
            warnings.append(f"object {index} is not a JSON object and was skipped")
            continue
        if obj.get("type") != "indicator":
            skipped += 1
            warnings.append(
                f"object {index} of type {str(obj.get('type'))[:32]!r} is not an indicator "
                "and was not imported"
            )
            continue
        try:
            indicator = _parse_indicator(obj)
        except StixPatternError as exc:
            skipped += 1
            warnings.append(f"indicator {str(obj.get('id'))[:64]!r} was skipped: {exc}")
            continue
        except StixImportError as exc:
            skipped += 1
            warnings.append(f"indicator {str(obj.get('id'))[:64]!r} was skipped: {exc}")
            continue
        if indicator.stix_id in seen_ids:
            skipped += 1
            warnings.append(
                f"indicator {indicator.stix_id[:64]!r} appears more than once and was skipped"
            )
            continue
        seen_ids.add(indicator.stix_id)
        indicators.append(indicator)

    bundle_id = document.get("id")
    return ParsedBundle(
        bundle_id=str(bundle_id)[:128] if bundle_id is not None else None,
        object_count=len(objects),
        indicators=tuple(indicators),
        skipped_count=skipped,
        warnings=tuple(warnings[:200]),
    )


__all__ = [
    "ParsedBundle",
    "ParsedIndicator",
    "SUPPORTED_SCHEMA_VERSION",
    "StixImportError",
    "StixPatternError",
    "canonical_value",
    "indicator_digest",
    "parse_bundle",
    "parse_pattern",
]
