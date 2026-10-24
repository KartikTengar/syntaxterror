"""The Phase 15 benchmark must be repeatable and sensitive to a real regression."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.quality.benchmark import (
    PROBES,
    REPOSITORY_ROOT,
    _subset_matches,
    run_benchmark,
)
from tests.quality.corpus import load_manifest


def test_the_benchmark_repeats_the_same_answers(tmp_path: Path) -> None:
    output = tmp_path / "benchmark"
    summary = run_benchmark(output=output, iterations=2, timeout=60)

    assert summary["counts"]["fixtures_available"] == 16
    assert summary["counts"]["fixtures_unresolved"] == 2
    assert summary["counts"]["probe_runs"] == 32
    assert summary["counts"]["expected_checks"] == 32
    assert summary["counts"]["expected_checks_failed"] == 0
    assert summary["counts"]["failed"] == 0
    assert summary["counts"]["deterministic_failures"] == 0
    assert summary["counts"]["rejected"] == 6
    assert summary["expected_checks_pass_fraction"] == 1.0

    records = [
        json.loads(line)
        for line in (output / "raw.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(records) == 32
    assert all(record["raw_output"] is None for record in records)
    for record in records:
        raw_path = output / record["raw_output_path"]
        assert raw_path.is_file()
        assert record["duration_ms"] >= 0
        assert record["expected_match"] is True

    for probe in PROBES:
        assert probe in summary["duration_by_probe"]
        assert summary["duration_by_probe"][probe]["count"] >= 1

    assert (output / "environment.json").is_file()
    environment = json.loads((output / "environment.json").read_text(encoding="utf-8"))
    assert environment["hostname_recorded"] is False
    assert environment["network_egress_attempted"] is False
    expected_repository_state = (
        "git-repository" if (REPOSITORY_ROOT / ".git").exists() else "not-a-git-repository"
    )
    assert environment["repository_state"] == expected_repository_state

    manifest = load_manifest()
    assert summary["corpus_digest"] == manifest["corpus_digest"]
    assert summary["protocol"]["accuracy_claimed"] is False
    assert summary["protocol"]["real_malware_claimed"] is False
    assert len(summary["unresolved_external"]) == 2


def test_the_reporter_does_not_hide_a_missing_finding() -> None:
    expected = {"status": "completed", "rule_ids": ["DT-MANIFEST-001"]}
    actual = {"status": "completed", "rule_ids": []}
    matched, reason = _subset_matches(actual, expected)
    assert matched is False
    assert "rule_ids" in reason


def test_the_reporter_checks_bounded_resource_coverage() -> None:
    expected = {
        "status": "completed",
        "bounded_resource_read": True,
        "skipped_reason_contains": "bomb.xml",
        "coverage_min": {"xml_resources": 0.5},
    }
    matched, _ = _subset_matches(
        {
            "status": "completed",
            "skipped_reasons": ["the resource res/xml/bomb.xml was not read"],
            "coverage": {"xml_resources": 0.8},
        },
        expected,
    )
    assert matched is True
    matched, reason = _subset_matches(
        {
            "status": "completed",
            "skipped_reasons": [],
            "coverage": {"xml_resources": 1.0},
        },
        expected,
    )
    assert matched is False
    assert "bomb.xml" in reason


def test_the_benchmark_refuses_unvalidated_corpus_bytes(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_benchmark(output=tmp_path / "benchmark", iterations=0)
