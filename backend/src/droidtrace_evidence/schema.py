"""Publish the JSON Schema of the evidence contract.

Run it as a program to write the schema to standard output::

    python -m droidtrace_evidence.schema > evidence-contract-v1.schema.json

The schema is the machine-readable contract that other components (and other
tools) validate against. It is generated from the Pydantic models, so it can
never describe a different shape than the code.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from droidtrace_evidence.capabilities import AdapterCapabilities
from droidtrace_evidence.coverage import CoverageResult
from droidtrace_evidence.models import (
    EngineRunRecord,
    Finding,
    FindingGroup,
)
from droidtrace_evidence.opacity import OpacityResult
from droidtrace_evidence.scoring import ScoreResult
from droidtrace_evidence.scoring_policy import ScoringPolicy
from droidtrace_evidence.version import EVIDENCE_CONTRACT_VERSION, NORMALIZER_VERSION

#: The models the schema describes.
SCHEMA_MODELS: dict[str, Any] = {
    "Finding": Finding,
    "FindingGroup": FindingGroup,
    "EngineRunRecord": EngineRunRecord,
    "AdapterCapabilities": AdapterCapabilities,
    "ScoringPolicy": ScoringPolicy,
    "ScoreResult": ScoreResult,
    "CoverageResult": CoverageResult,
    "OpacityResult": OpacityResult,
}


def build_schema() -> dict[str, Any]:
    """The JSON Schema of the evidence contract."""
    definitions: dict[str, Any] = {}
    for name, model in SCHEMA_MODELS.items():
        definitions[name] = model.model_json_schema(ref_template="#/$defs/{model}")

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": (
            "https://droidtrace.local/evidence-contracts/"
            f"evidence-contract-v{EVIDENCE_CONTRACT_VERSION}.schema.json"
        ),
        "title": f"DroidTrace evidence contract v{EVIDENCE_CONTRACT_VERSION}",
        "description": (
            "The normalized evidence contract of DroidTrace. A finding always points "
            "at the artifact it was observed in, at the engine run that produced it "
            "and at the raw report the observation was derived from. Missing "
            "information is absent, never invented."
        ),
        "x-contract-version": EVIDENCE_CONTRACT_VERSION,
        "x-normalizer-version": NORMALIZER_VERSION,
        "type": "object",
        "properties": definitions,
        "$defs": {
            name: model.model_json_schema(ref_template="#/$defs/{model}")
            for name, model in SCHEMA_MODELS.items()
        },
        "required": ["Finding", "FindingGroup", "EngineRunRecord"],
    }


def main(argv: list[str]) -> int:
    """Write the schema to standard output."""
    if len(argv) > 1:
        print("usage: python -m droidtrace_evidence.schema", file=sys.stderr)
        return 2
    json.dump(build_schema(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
