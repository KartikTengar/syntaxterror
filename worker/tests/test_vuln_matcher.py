"""The vulnerability snapshot matcher (Phase 06 Tier C).

These tests pin the behavior that made the matcher trustworthy again: the
importer writes a *parseable* timestamp (a timezone object has no ``.now()``
method, so the previous code crashed the moment a snapshot was imported),
refuses a document that is not a JSON object instead of storing something it
cannot match against, and reports its advisories honestly.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest
from droidtrace.engines.adapters.vuln_matcher import VulnerabilityMatcher, import_snapshot


def test_a_snapshot_import_records_its_digest_and_a_valid_timestamp(tmp_path: Path) -> None:
    source = tmp_path / "snapshot.json"
    advisory = {
        "advisory-1": {
            "ecosystem": "pip",
            "name": "requests",
            "range": ">=2.0,<2.3",
            "modified": "2026-01-01T00:00:00Z",
        }
    }
    source.write_text(json.dumps(advisory), encoding="utf-8")

    data = import_snapshot(source, tmp_path / "store")

    assert data == advisory
    snap_path = tmp_path / "store" / f"{hashlib.sha256(source.read_bytes()).hexdigest()}.json"
    assert snap_path.is_file()
    meta = json.loads(
        (
            tmp_path / "store" / f"{hashlib.sha256(source.read_bytes()).hexdigest()}_meta.json"
        ).read_text(encoding="utf-8")
    )
    assert meta["_snapshot_digest"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert meta["_snapshot_source"] == str(source)
    # The timestamp is a real ISO-8601 datetime, not the crash the previous
    # implementation produced when a snapshot was imported.
    datetime.fromisoformat(meta["_snapshot_timestamp"])


def test_a_snapshot_that_is_a_json_list_is_refused(tmp_path: Path) -> None:
    source = tmp_path / "snapshot.json"
    source.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        import_snapshot(source, tmp_path / "store")


def test_the_matcher_reports_an_exact_advisory_hit() -> None:
    snapshots = {
        "ADV-1": {
            "ecosystem": "pip",
            "name": "requests",
            "range": ">=2.0,<2.3",
            "modified": "2026-01-01T00:00:00Z",
        }
    }
    matcher = VulnerabilityMatcher(snapshots)
    hit = matcher.match("pip", "requests", "2.1")
    assert hit["state"] == "exact_match"
    assert hit["advisory_id"] == "ADV-1"

    inside_name_outside_range = matcher.match("pip", "requests", "3.0")
    assert inside_name_outside_range["state"] == "candidate"

    no_hit = matcher.match("pip", "urllib3", "2.1")
    assert no_hit["state"] == "no_matching_advisory"


def test_an_unknown_component_version_is_not_compared_as_a_number() -> None:
    """The SCA report says ``unknown``; that is a state, not a version."""
    matcher = VulnerabilityMatcher(
        {
            "ADV-2": {
                "ecosystem": "maven",
                "name": "androidx-libraries",
                "range": "..1.0.0",
            }
        }
    )
    result = matcher.match("maven", "androidx-libraries", "unknown")
    assert result["state"] == "version_unknown"
    assert result["advisory_id"] == "ADV-2"


def test_the_matcher_without_a_snapshot_says_so() -> None:
    result = VulnerabilityMatcher().match("pip", "requests", "2.1")
    assert result["state"] == "source_unavailable"
    assert result["advisory_id"] is None
