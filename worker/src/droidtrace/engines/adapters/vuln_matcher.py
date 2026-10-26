"""Offline vulnerability snapshot matcher (Phase 06).

Matches identified components against a stored OSV-format vulnerability
snapshot without making any network requests.  Supports exact package/version
matches, ambiguous ecosystem mappings, unknown versions, and explicit
recording of the snapshot that was used.

The matcher never uploads APKs, source code, or engine reports to external
services.  All matching is performed locally against a versioned dataset.

Matching states (as documented in the Phase 06 plan):
- Exact package/version match.
- Candidate advisory requiring further validation.
- Unknown component version.
- Ambiguous package identity.
- Vulnerability source unavailable.
- No matching advisory in the selected dataset.
- Matching failed or was incomplete.

No vulnerability match is not proof that a component has no known vulnerabilities.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────
# OSV snapshot format (minimal fields we support)
# An OSV advisory has:
#   - id: advisory ID (e.g. "CVE-2023-12345")
#   - modified: last modification date
#   - ecosystem: ecosystem name (e.g. "maven", "nuget")
#   - name: package name
#   - range: version range (e.g. ">=4.4.0,<4.4.16" or "..4.4.16")
#   - cves: optional CVE IDs
#   - severity: severity rating
#   - fixed: fixed version


# ──────────────────────────────────────────────────────────────────────
# Snapshot import / loading


def import_snapshot(source_path: Path, target_dir: Path) -> dict[str, Any]:
    """Import an OSV-format snapshot JSON into a matcher dataset.

    The import is idempotent — the snapshot is stored keyed by its
    SHA-256 digest so repeated imports overwrite the same file.
    """
    digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
    data = json.loads(source_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Snapshot {source_path} is not a JSON object")

    # A store that does not exist yet is a normal first-import condition,
    # not an error.
    target_dir.mkdir(parents=True, exist_ok=True)
    # Store alongside the snapshot source information
    out_path = target_dir / f"{digest}.json"
    out_path.write_text(json.dumps(data, indent=2))
    # Attach source metadata
    meta = {
        "_snapshot_id": str(out_path),
        "_snapshot_timestamp": datetime.now(UTC).isoformat(),
        "_snapshot_source": str(source_path),
        "_snapshot_digest": digest,
    }
    meta_path = target_dir / f"{digest}_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2))
    return data


# ──────────────────────────────────────────────────────────────────────
# Version normalisation


def _normalise_algorithm(algorithm: str | None, value: str) -> str | None:
    """Normalise a version string against a algorithm hint.

    currently only supports comma-separated >=X,<Y ranges and inclusive
    .. ranges  (e.g. ">=4.4.0,<4.4.16" or "..4.4.16").
    """
    if not algorithm:
        return None
    alg = algorithm.strip().lower()
    if not alg:
        return None

    # Comma‑separated ranges: >=X,<Y  or  >=X, <=Y
    if "," in alg:
        parts = [p.strip() for p in alg.split(",")]
        norms: list[str | None] = []
        for p in parts:
            if p.startswith(">="):
                norms.append(p[2:])
            elif p.startswith("<"):
                norms.append(p[1:])
            elif p.startswith(">"):
                norms.append(p[1:])
            elif p.startswith("<="):
                norms.append(p[2:])
            elif ".." in p:
                norms.append(_normalise_algorithm(None, p))
            else:
                norms.append(None)
        # All ranges must be satisfiable simultaneously
        if any(n is None for n in norms):
            return None
        return " and ".join(f"{n} satisfied" for n in norms)

    # Inclusive range: ..X  meaning "up to and including X"
    if alg.startswith(".."):
        return f"up to {alg[2:]}"

    # Single >= or > prefix
    if alg.startswith(">=") or alg.startswith(">"):
        return alg[2:]

    # Single token – treat as exact
    return alg


# ──────────────────────────────────────────────────────────────────────
# Range comparison


def _version_satisfies(version: str, range_str: str | None) -> bool:
    """Check whether *version* satisfies the *range_str* OSV range.

    Supports:
      - comma‑separated ``>=X,<Y`` patterns
      - inclusive ``..Y`` ranges  (up to and including Y)
      - bare exact strings (exact match)
    """
    if not range_str:
        return True  # no restriction = always satisfies

    rang = range_str.strip()
    # Comma‑separated ranges: >=X,<Y
    if "," in rang:
        return all(_version_satisfies(version, r.strip()) for r in rang.split(","))

    # Inclusive .. range: ..4.4.16  meaning version <= 4.4.16
    if rang.startswith(".."):
        target = rang[2:]
        return _compare_versions(version, target, "<=")

    # >=X
    if rang.startswith(">="):
        target = rang[2:]
        return _compare_versions(version, target, ">=")

    # >X
    if rang.startswith(">"):
        target = rang[1:]
        return _compare_versions(version, target, ">")

    # <=X
    if rang.startswith("<="):
        target = rang[3:]
        return _compare_versions(version, target, "<=")

    # <X
    if rang.startswith("<"):
        target = rang[1:]
        return _compare_versions(version, target, "<")

    # Exact match
    return _compare_versions(version, rang, "==")


def _is_comparable_version(version: str) -> bool:
    """Whether *version* is a numeric version this matcher can compare.

    ``unknown`` is a real state in the SCA report, not a version. Comparing
    it numerically raised ``ValueError`` and failed the whole scan.
    """
    if not version:
        return False
    return version.lstrip("v").split(".", 1)[0].isdigit()


def _compare_versions(v1: str, v2: str, op: str) -> bool:
    """Compare two version strings using the given operator."""

    def _parse(v: str) -> list[int]:
        return [int(x) for x in v.lstrip("v").split(".")]

    a = _parse(v1)
    b = _parse(v2)
    # Pad to same length
    max_len = max(len(a), len(b))
    a += [0] * (max_len - len(a))
    b += [0] * (max_len - len(b))
    for x, y in zip(a, b, strict=False):
        if x < y:
            cmp = -1
        elif x > y:
            cmp = 1
        else:
            cmp = 0
        if cmp == 0:
            continue
        if op == "==":
            return cmp == 0
        if op == "!=":
            return cmp != 0
        if op == "<":
            return cmp < 0
        if op == "<=":
            return cmp <= 0
        if op == ">":
            return cmp > 0
        if op == ">=":
            return cmp >= 0
    # All components equal
    return op in ("==", "!=")


# ──────────────────────────────────────────────────────────────────────
# Main matcher class


class VulnerabilityMatcher:
    """Match components against stored OSV-format vulnerability snapshots."""

    def __init__(self, snapshot_data: dict[str, Any] | None = None) -> None:
        self._snapshots: dict[str, Any] = snapshot_data or {}

    # ── matching ─────────────────────────────────────────────────────

    def match(self, pkg_ecosystem: str, pkg_name: str, pkg_version: str) -> dict[str, Any]:
        """Match a component against the loaded snapshots.

        Returns a dict with ``state`` and optional ``advisory_id``.
        """
        if not self._snapshots:
            return {
                "state": "source_unavailable",
                "advisory_id": None,
                "_snapshot_id": None,
                "_snapshot_timestamp": None,
                "_snapshot_source": None,
            }

        # Normalise ecosystem name — map common aliases
        ecosys = pkg_ecosystem.lower().strip()
        # Simple mapping: maven -> maven, pip -> pip, etc.
        # Ambiguous ecosystems fall through to candidate matching

        # Iterate known snapshots
        for advisory_id, advisory in self._snapshots.items():
            # Check ecosystem mapping
            adv_ecosystem = advisory.get("ecosystem", "").lower().strip()
            if adv_ecosystem and adv_ecosystem != ecosys:
                # Ecosystem mismatch — could be a candidate if names are similar
                # but we skip strict cross-ecosystem matching for now
                continue

            # Check package name
            adv_name = advisory.get("name", "").lower().strip()
            if adv_name and adv_name != pkg_name.lower():
                # Package name mismatch — skip
                continue

            # An unknown version cannot satisfy a recorded range, and it must
            # never be compared as if it were a number. The advisory stays a
            # candidate that names the package; the version stays unknown.
            if not _is_comparable_version(pkg_version):
                return {
                    "state": "version_unknown",
                    "advisory_id": advisory_id,
                    "_snapshot_id": advisory_id,
                    "_snapshot_timestamp": advisory.get("modified"),
                    "_snapshot_source": None,
                }

            # Version range check
            version_range = advisory.get("range")
            if version_range and _version_satisfies(pkg_version, version_range):
                return {
                    "state": "exact_match",
                    "advisory_id": advisory_id,
                    "_snapshot_id": advisory_id,
                    "_snapshot_timestamp": advisory.get("modified"),
                    "_snapshot_source": None,
                }

            # No exact match but we found an advisory with same name
            # Record as candidate for further validation
            return {
                "state": "candidate",
                "advisory_id": advisory_id,
                "_snapshot_id": advisory_id,
                "_snapshot_timestamp": advisory.get("modified"),
                "_snapshot_source": None,
            }

        # No matching advisory found
        return {
            "state": "no_matching_advisory",
            "advisory_id": None,
            "_snapshot_id": None,
            "_snapshot_timestamp": None,
            "_snapshot_source": None,
        }

    # ── snapshot information ─────────────────────────────────────────

    def snapshot_info(self) -> dict[str, Any]:
        """Return information about the loaded snapshots."""
        total = len(self._snapshots)
        return {
            "snapshot_id": "unknown" if not self._snapshots else list(self._snapshots.keys())[0],
            "timestamp": None,
            "advisory_count": total,
        }


# ──────────────────────────────────────────────────────────────────────
# Convenience / CLI


def run_matcher(
    snapshot_dir: Path,
    components: list[tuple[str, str, str]],
) -> list[dict[str, Any]]:
    """Run the matcher against multiple components from stored snapshots.

    Loads all ``*.json`` files from *snapshot_dir* and matches each
    ``(ecosystem, name, version)`` tuple against them.
    """

    data: dict[str, Any] = {}
    for sp in sorted(snapshot_dir.glob("*.json")):
        # Skip metadata sidecars
        if sp.name.endswith("_meta.json"):
            continue
        loaded = json.loads(sp.read_text(encoding="utf-8"))
        # Key by advisory ID
        for advisory_id, advisory in loaded.items():
            data[advisory_id] = advisory

    matcher = VulnerabilityMatcher(data)
    results: list[dict[str, Any]] = []
    for ecosystem, name, version in components:
        results.append(matcher.match(ecosystem, name, version))
    return results
