"""A controlled regression in a test-only copy must be caught, not excused.

The mutation is applied to a copy of a production parser in ``tmp_path``. The
production source is never changed. This is the Phase 15 sensitivity probe: it
shows that the corpus expectation and the benchmark reporter notice a semantic
change instead of only checking that a process exited zero.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from tests.quality.benchmark import _subset_matches
from tests.quality.corpus import MANIFEST_PATH, REPOSITORY_ROOT, load_manifest

STIX_SOURCE = REPOSITORY_ROOT / "backend" / "src" / "droidtrace" / "services" / "intel_stix.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _details(parsed) -> dict:
    return {
        "status": "completed",
        "indicator_count": parsed.indicator_count,
        "skipped_count": parsed.skipped_count,
        "warning_count": len(parsed.warnings),
        "canonical_values": [item.value for item in parsed.indicators],
    }


def test_a_controlled_domain_normalization_regression_is_detected(tmp_path: Path) -> None:
    manifest = load_manifest(MANIFEST_PATH)
    fixture = next(item for item in manifest["fixtures"] if item["fixture_id"] == "F-011")
    expected = fixture["expected"]["stix"]
    raw = (REPOSITORY_ROOT / fixture["path"]).read_bytes()

    baseline = _load("phase15_baseline_stix", STIX_SOURCE)
    baseline_details = _details(baseline.parse_bundle(raw, max_bytes=1_048_576, max_objects=200))
    matched, reason = _subset_matches(baseline_details, expected)
    assert matched is True, reason

    source = STIX_SOURCE.read_text(encoding="utf-8")
    # Phase 14 moved domain canonicalization to the shared indicator
    # normalizer. The mutation must therefore target the current call site:
    # bypassing it keeps the trailing dot, which is exactly the semantic
    # regression this test proved before the refactor.
    mutation = '''    if indicator_type == "domain":
        normalized = normalize_host(value)
        if not normalized.valid:
            raise StixPatternError(
                "the domain is not a valid hostname: " + "; ".join(normalized.validation_errors)
            )
        return normalized.canonical, None'''
    replacement = '''    if indicator_type == "domain":
        return value.strip().lower(), None'''
    assert source.count(mutation) == 1
    mutant_path = tmp_path / "intel_stix_regressed.py"
    mutant_path.write_text(
        source.replace(mutation, replacement),
        encoding="utf-8",
    )
    mutant = _load("phase15_regressed_stix", mutant_path)
    mutant_details = _details(mutant.parse_bundle(raw, max_bytes=1_048_576, max_objects=200))

    assert mutant_details != baseline_details
    matched, reason = _subset_matches(mutant_details, expected)
    assert matched is False
    assert "indicator_count" in reason or "canonical_values" in reason


def test_the_manifest_would_reject_a_regressed_expectation() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    fixture = next(item for item in manifest["fixtures"] if item["fixture_id"] == "F-011")
    expected = fixture["expected"]["stix"]
    adopted = {
        "status": "completed",
        "indicator_count": 3,
        "skipped_count": 4,
        "warning_count": 3,
        "canonical_values": ["https://synthetic.example/upload"],
    }
    matched, reason = _subset_matches(adopted, expected)
    assert matched is False
    assert "canonical_values" in reason or "indicator_count" in reason
