"""The Phase 15 corpus is versioned, reproducible and honest about gaps."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from tests.quality.corpus import (
    GENERATED_ROOT,
    build_fixture_bytes,
    build_manifest,
    corpus_digest,
    load_manifest,
    materialize_corpus,
    validate_manifest,
)


def test_manifest_and_fixture_bytes_are_reproducible() -> None:
    first = build_manifest()
    second = build_manifest()
    assert first == second
    assert first["corpus_digest"] == corpus_digest(first)
    assert validate_manifest(first) == []
    assert build_fixture_bytes() == build_fixture_bytes()


def test_materialization_is_byte_deterministic(tmp_path: Path) -> None:
    written = materialize_corpus(tmp_path)
    manifest = build_manifest()
    by_path = {
        fixture["path"].rsplit("/", 1)[-1]: fixture
        for fixture in manifest["fixtures"]
        if fixture["path"] is not None
    }
    assert len(written) == 16
    for name, path in written.items():
        fixture = by_path[name]
        content = path.read_bytes()
        assert hashlib.sha256(content).hexdigest() == fixture["sha256"]
        assert len(content) == fixture["size_bytes"]
    second_root = tmp_path / "second"
    materialize_corpus(second_root)
    for name, path in written.items():
        assert path.read_bytes() == (second_root / name).read_bytes()


def test_a_changed_expectation_changes_the_corpus_digest() -> None:
    manifest = build_manifest()
    altered = copy.deepcopy(manifest)
    altered["fixtures"][0]["expected"]["static"]["complete"] = "maybe"
    assert corpus_digest(altered) != manifest["corpus_digest"]
    errors = validate_manifest(altered)
    assert any("corpus_digest" in error for error in errors)


def test_manifest_rejects_a_tampered_hash() -> None:
    manifest = copy.deepcopy(build_manifest())
    manifest["fixtures"][0]["sha256"] = "0" * 64
    manifest["corpus_digest"] = corpus_digest(manifest)
    errors = validate_manifest(manifest)
    assert any("SHA-256 does not match" in error for error in errors)


def test_manifest_rejects_unsafe_paths() -> None:
    manifest = copy.deepcopy(build_manifest())
    manifest["fixtures"][0]["path"] = "../../etc/passwd"
    manifest["corpus_digest"] = corpus_digest(manifest)
    errors = validate_manifest(manifest)
    assert any("safe repository-relative path" in error for error in errors)


def test_unresolved_entries_are_visible_and_contribute_no_bytes() -> None:
    manifest = load_manifest()
    unresolved = [
        fixture
        for fixture in manifest["fixtures"]
        if fixture["availability"] == "unresolved_external"
    ]
    assert len(unresolved) == 2
    assert {fixture["source"]["license"] for fixture in unresolved} == {"not verified"}
    for fixture in unresolved:
        assert fixture["path"] is None
        assert fixture["sha256"] is None
        assert fixture["label"]["ground_truth"] == "unresolved"
        assert fixture["source"]["redistributable"] is False


def test_synthetic_labels_never_claim_human_review() -> None:
    manifest = load_manifest()
    for fixture in manifest["fixtures"]:
        label = fixture["label"]
        if fixture["availability"] == "generated":
            assert label["source"] == "synthetic_expectation"
            assert label["human_reviewed"] is False
            assert label["confidence"] == 1.0
        safety = fixture["safety"]
        assert safety == {
            "execute_as_application": False,
            "network_egress": False,
            "extract_archive_to_host": False,
            "contains_real_credentials": False,
        }


def test_generated_fixtures_are_bounded_and_gitignored() -> None:
    generated_root = GENERATED_ROOT
    assert generated_root == Path(__file__).resolve().parents[1] / "fixtures" / "phase15"
    gitignore = (Path(__file__).resolve().parents[2] / ".gitignore").read_text(encoding="utf-8")
    assert "tests/fixtures/phase15/" in gitignore
    for fixture in load_manifest()["fixtures"]:
        if fixture["availability"] == "generated":
            assert fixture["size_bytes"] is not None
            assert fixture["size_bytes"] <= 8 * 1024 * 1024


def test_benchmark_probe_versions_cover_every_expected_probe() -> None:
    manifest = load_manifest()
    for fixture in manifest["fixtures"]:
        for expected_key in fixture.get("expected", {}):
            assert expected_key in {"static", "zip", "stix", "yara", "trace", "indicators"}


def test_corpus_manifest_is_valid_json_and_contains_no_absolute_paths() -> None:
    raw = (Path(__file__).resolve().parent / "corpus-manifest.json").read_text(encoding="utf-8")
    document = json.loads(raw)
    assert "/run/media/" not in raw
    assert "/home/" not in raw
    assert document["corpus_id"] == "droidtrace-phase15-corpus"


@pytest.mark.parametrize(
    "fixture_id",
    ["F-011", "F-013", "F-015"],
)
def test_hostile_text_is_present_but_inert(fixture_id: str) -> None:
    manifest = load_manifest()
    fixture = next(item for item in manifest["fixtures"] if item["fixture_id"] == fixture_id)
    assert fixture["availability"] == "generated"
    assert fixture["safety"]["network_egress"] is False
    assert fixture["safety"]["execute_as_application"] is False
