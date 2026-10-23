"""The DroidTrace static-rule catalogue.

This package is the **shared, validated** representation of the rule
catalogue that the first-party static engine evaluates. It lives in
``shared/static-rules/python`` and is published into the backend and the
worker by ``scripts/generate_static_rules.py``; the copies are generated and
never hand-edited (ADR-001).

The catalogue itself is a JSON document. Its digest is recorded in every raw
report, so a finding can always be traced back to the exact rule set that
produced it.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from droidtrace_static_rules.catalogue import (
    CATALOGUE_FILE_NAME,
    SUPPORTED_DETECTORS,
    SUPPORTED_EVIDENCE_CLASSIFICATIONS,
    SUPPORTED_EVIDENCE_STRENGTHS,
    SUPPORTED_REVIEW_STATUSES,
    SUPPORTED_SEVERITIES,
    Rule,
    RuleCatalogue,
    RuleCatalogueError,
    RuleConfidence,
    RuleDetection,
    RuleEvidence,
    RuleReferences,
    RuleSeverity,
    catalogue_digest,
    load_catalogue,
    parse_catalogue,
)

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
    "default_catalogue_path",
    "load_catalogue",
    "load_default_catalogue",
    "parse_catalogue",
]


def default_catalogue_path() -> Path:
    """The path of the catalogue that ships with this package."""
    resource = resources.files("droidtrace_static_rules").joinpath(CATALOGUE_FILE_NAME)
    return Path(str(resource))


def load_default_catalogue() -> RuleCatalogue:
    """The catalogue that ships with this package, validated."""
    return load_catalogue(default_catalogue_path())
