"""Stable finding identity.

A fingerprint must be *stable* (the same observation always gets the same
fingerprint) and *discriminating* (two materially different observations must
not share one). It is therefore computed from the identity of the issue, not
from the circumstances of the run.

What goes in:

* the **normalized rule or detector identity** — the rule that fired,
* the **subject artifact digest** — the APK the observation was made in,
* the **stable source location**, when the engine reported one,
* the **canonical issue identity** — what the observation is about.

What stays out, on purpose:

* the execution duration, the temporary directory, the wall clock and every
  other nondeterministic value,
* the absolute scratch path,
* the engine name — two engines that observe the same issue must be able to
  land in the same group, so the engine is part of the *group* logic and not
  of the fingerprint.

The fingerprint is a SHA-256 over a canonical, unambiguous serialisation: the
fields are joined with a separator that cannot occur in a field, so two
different field tuples can never produce the same string.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

#: The separator between the fingerprint components. It is a control
#: character that cannot appear in an identifier, so the serialisation is
#: unambiguous.
SEPARATOR = "\x1f"

#: The prefix of the fingerprint input, so that a fingerprint can never
#: collide with a digest of something else.
DOMAIN = "droidtrace-finding-v1"

_WHITESPACE = re.compile(r"\s+")


def normalize_rule_id(rule_id: str) -> str:
    """Normalize a rule identifier for the fingerprint.

    The normalization is deliberately conservative: case and surrounding
    whitespace are removed and internal whitespace is collapsed, but nothing
    else is changed. Two rules that differ in any remaining character are
    different rules.
    """
    return _WHITESPACE.sub(" ", rule_id.strip().lower())


def normalize_issue_key(issue_key: str) -> str:
    """Normalize a canonical issue identity.

    The issue key is the engine-independent identity of *what* was observed
    (a permission, a URL, an API call, a packer name). It is lower-cased and
    whitespace-collapsed, and nothing else.
    """
    return _WHITESPACE.sub(" ", issue_key.strip().lower())


@dataclass(frozen=True)
class FingerprintInput:
    """The inputs of one fingerprint."""

    rule_id: str
    subject_sha256: str
    issue_key: str
    location_key: str | None = None


def fingerprint_material(value: FingerprintInput) -> str:
    """The canonical string the fingerprint is computed over.

    It is exposed so that it can be shown in a report and re-computed by a
    third party.
    """
    parts = [
        DOMAIN,
        normalize_rule_id(value.rule_id),
        value.subject_sha256.lower(),
        normalize_issue_key(value.issue_key),
        value.location_key or "",
    ]
    return SEPARATOR.join(parts)


def compute_fingerprint(value: FingerprintInput) -> str:
    """The stable identity of one observation."""
    material = fingerprint_material(value)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def group_key(subject_sha256: str, issue_key: str) -> str:
    """The stable identity of a group of observations.

    A group is keyed by the subject artifact and the engine-independent
    issue identity, so observations of the same issue in the same artifact
    end up together whatever engine produced them.
    """
    material = SEPARATOR.join(
        [
            "droidtrace-group-v1",
            subject_sha256.lower(),
            normalize_issue_key(issue_key),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


__all__ = [
    "DOMAIN",
    "FingerprintInput",
    "SEPARATOR",
    "compute_fingerprint",
    "fingerprint_material",
    "group_key",
    "normalize_issue_key",
    "normalize_rule_id",
]
