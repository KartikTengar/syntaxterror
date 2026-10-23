"""The DroidTrace static-rule catalogue (Phase 05).

The catalogue is a **versioned, validated artefact**, not a constant inside
the code. Every rule declares:

* a stable identifier and its own version,
* the *detection* it performs (which detector, with which parameters),
* the facts the detection **requires**,
* the normalized severity **and the reasoning behind it**,
* the confidence semantics (how well the evidence supports the observation),
* the technical rationale,
* the evidence the rule expects,
* the known false-positive conditions,
* the remediation,
* optional CWE and OWASP MASVS/MASTG references — only when they are
  justified,
* its review status, its source and the tests that exercise it.

Two properties matter and are enforced by the loader:

1. **A malformed rule fails validation.** A rule that does not satisfy the
   schema is an error; it never silently disappears from the scan.
2. **Detection is separate from presentation.** The ``detection`` block says
   *what is tested*; everything else says *how it is presented*. The API, the
   reports and the UI read the presentation, the engine reads the detection.

The catalogue is the source of truth in ``shared/static-rules``. It is
published into the backend and the worker by
``scripts/generate_static_rules.py``; the copies are generated and never
hand-edited.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: The name of the catalogue file inside the package.
CATALOGUE_FILE_NAME = "droidtrace-static-rules.json"

#: The detectors this release knows. A rule that names another detector is
#: refused at validation time: the catalogue may not describe a detection
#: that the engine cannot perform.
SUPPORTED_DETECTORS: tuple[str, ...] = (
    "manifest_flag",
    "manifest_component_exported",
    "manifest_provider_exported",
    "manifest_permission_combination",
    "manifest_target_sdk_below",
    "network_security_config",
    "indicator_present",
    "secret_heuristic",
    "api_reference",
    "api_reference_combination",
)

#: The severities a rule may declare. They are the severities of the
#: evidence contract; a rule may not invent one.
SUPPORTED_SEVERITIES: tuple[str, ...] = (
    "info",
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
)

#: The evidence strengths a rule may declare.
SUPPORTED_EVIDENCE_STRENGTHS: tuple[str, ...] = (
    "confirmed",
    "corroborated",
    "single_source",
    "weak",
    "unknown",
)

#: The evidence classifications a rule may declare.
SUPPORTED_EVIDENCE_CLASSIFICATIONS: tuple[str, ...] = (
    "observed",
    "inferred",
    "heuristic",
    "ai_interpretation",
)

#: The review states a rule may be in.
SUPPORTED_REVIEW_STATUSES: tuple[str, ...] = ("stable", "experimental", "deprecated")


class RuleCatalogueError(ValueError):
    """The catalogue is not valid.

    A catalogue that does not validate is a **startup error**, never a
    silently smaller rule set.
    """


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RuleDetection(_Model):
    """How the rule is detected.

    The ``detector`` names a detector the engine implements; the
    ``parameters`` are its arguments. The detector is *logic*, the rest of the
    rule is *presentation*.
    """

    detector: str = Field(min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("detector")
    @classmethod
    def _known_detector(cls, value: str) -> str:
        if value not in SUPPORTED_DETECTORS:
            raise ValueError(
                f"unknown detector {value!r}; the supported detectors are: "
                f"{', '.join(SUPPORTED_DETECTORS)}"
            )
        return value


class RuleSeverity(_Model):
    """The normalized severity of a rule and the reasoning behind it."""

    normalized: str = Field(min_length=1, max_length=16)
    rationale: str = Field(min_length=1, max_length=2048)

    @field_validator("normalized")
    @classmethod
    def _known_severity(cls, value: str) -> str:
        if value not in SUPPORTED_SEVERITIES:
            raise ValueError(
                f"unknown severity {value!r}; the supported severities are: "
                f"{', '.join(SUPPORTED_SEVERITIES)}"
            )
        return value


class RuleConfidence(_Model):
    """How well the evidence supports the observation."""

    evidence_strength: str = Field(min_length=1, max_length=32)
    rationale: str = Field(min_length=1, max_length=2048)

    @field_validator("evidence_strength")
    @classmethod
    def _known_strength(cls, value: str) -> str:
        if value not in SUPPORTED_EVIDENCE_STRENGTHS:
            raise ValueError(
                f"unknown evidence strength {value!r}; the supported strengths are: "
                f"{', '.join(SUPPORTED_EVIDENCE_STRENGTHS)}"
            )
        return value


class RuleReferences(_Model):
    """The optional references of a rule.

    A reference is only present when it is *justified*. The catalogue does
    not map a rule to a CWE or to a MASVS control because it looks
    relevant.
    """

    cwe: tuple[str, ...] = ()
    masvs: tuple[str, ...] = ()
    mastg: tuple[str, ...] = ()

    @field_validator("cwe")
    @classmethod
    def _cwe_shape(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            if not item.startswith("CWE-"):
                raise ValueError(f"a CWE reference must look like 'CWE-123', got {item!r}")
        return value


class RuleEvidence(_Model):
    """What the rule expects to be able to point at."""

    types: tuple[str, ...] = Field(default_factory=tuple)
    location: str | None = Field(default=None, max_length=64)
    requires_location: bool = True


class Rule(_Model):
    """One rule of the catalogue."""

    id: str = Field(min_length=3, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=512)
    category: str = Field(min_length=1, max_length=64)
    review_status: str = Field(min_length=1, max_length=32)
    source: str = Field(min_length=1, max_length=128)

    detection: RuleDetection
    required_facts: tuple[str, ...] = Field(default_factory=tuple)

    severity: RuleSeverity
    confidence: RuleConfidence
    evidence_classification: str = Field(default="observed", max_length=32)

    rationale: str = Field(min_length=1, max_length=8192)
    false_positives: tuple[str, ...] = Field(default_factory=tuple)
    remediation: str = Field(min_length=1, max_length=8192)
    references: RuleReferences = Field(default_factory=RuleReferences)
    evidence: RuleEvidence = Field(default_factory=RuleEvidence)
    tests: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("review_status")
    @classmethod
    def _known_status(cls, value: str) -> str:
        if value not in SUPPORTED_REVIEW_STATUSES:
            raise ValueError(
                f"unknown review status {value!r}; the supported statuses are: "
                f"{', '.join(SUPPORTED_REVIEW_STATUSES)}"
            )
        return value

    @field_validator("evidence_classification")
    @classmethod
    def _known_classification(cls, value: str) -> str:
        if value not in SUPPORTED_EVIDENCE_CLASSIFICATIONS:
            raise ValueError(
                f"unknown evidence classification {value!r}; the supported ones are: "
                f"{', '.join(SUPPORTED_EVIDENCE_CLASSIFICATIONS)}"
            )
        return value

    @field_validator("id")
    @classmethod
    def _rule_id_shape(cls, value: str) -> str:
        if not value.startswith("DT-"):
            raise ValueError(f"a rule identifier must start with 'DT-', got {value!r}")
        return value


class RuleCatalogue(_Model):
    """The whole catalogue."""

    catalogue_id: str = Field(min_length=1, max_length=64)
    catalogue_version: str = Field(min_length=1, max_length=32)
    engine: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=4096)
    rules: tuple[Rule, ...] = Field(min_length=1)

    def rule(self, rule_id: str) -> Rule:
        """The rule with this identifier."""
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise KeyError(rule_id)

    def rules_by_category(self, category: str) -> tuple[Rule, ...]:
        """The rules of one category."""
        return tuple(rule for rule in self.rules if rule.category == category)

    def categories(self) -> tuple[str, ...]:
        """Every category the catalogue covers."""
        return tuple(sorted({rule.category for rule in self.rules}))


def parse_catalogue(document: dict[str, Any]) -> RuleCatalogue:
    """Validate a catalogue document.

    Raises :class:`RuleCatalogueError` when the document is not valid. The
    error names the problem; it is never swallowed.
    """
    try:
        catalogue = RuleCatalogue.model_validate(document)
    except Exception as exc:  # noqa: BLE001 - the problem is reported verbatim
        raise RuleCatalogueError(f"the rule catalogue is not valid: {exc}") from None

    seen: dict[str, str] = {}
    for rule in catalogue.rules:
        if rule.id in seen:
            raise RuleCatalogueError(
                f"the rule {rule.id!r} is declared twice; a rule identifier is unique"
            )
        seen[rule.id] = rule.version
        if rule.review_status == "deprecated":
            continue
        if not rule.tests:
            raise RuleCatalogueError(
                f"the rule {rule.id!r} declares no test; a detector without a test is "
                "not a detector (AGENTS.md 3.2)"
            )
    return catalogue


def load_catalogue(path: Path) -> RuleCatalogue:
    """Load and validate the catalogue in a file."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RuleCatalogueError(f"the rule catalogue could not be read: {exc}") from None
    try:
        document = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise RuleCatalogueError(f"the rule catalogue is not valid UTF-8: {exc}") from None
    except json.JSONDecodeError as exc:
        raise RuleCatalogueError(f"the rule catalogue is not valid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise RuleCatalogueError("the rule catalogue is not a JSON object")
    return parse_catalogue(document)


def catalogue_digest(path: Path) -> str:
    """The SHA-256 of the catalogue file.

    The digest identifies the rule set that produced a report, exactly like
    the digest of the Quark rule set identifies Quark's rules.
    """
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError as exc:
        raise RuleCatalogueError(f"the rule catalogue could not be read: {exc}") from None
    return digest.hexdigest()


__all__ = [
    "CATALOGUE_FILE_NAME",
    "SUPPORTED_DETECTORS",
    "SUPPORTED_EVIDENCE_CLASSIFICATIONS",
    "SUPPORTED_EVIDENCE_STRENGTHS",
    "SUPPORTED_REVIEW_STATUSES",
    "SUPPORTED_SEVERITIES",
    "Rule",
    "RuleCatalogue",
    "RuleCatalogueError",
    "RuleConfidence",
    "RuleDetection",
    "RuleEvidence",
    "RuleReferences",
    "RuleSeverity",
    "catalogue_digest",
    "load_catalogue",
    "parse_catalogue",
]
