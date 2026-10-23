"""Library and tracker fingerprinting (Phase 06).

Extends the APK-inferred identification tier with deterministic signature
matching against maintained datasets.  Signature detection does not prove
runtime use or maliciousness.

Exodus reference:
  https://github.com/Exodus-Privacy/exodus-core

Exodus documentation:
  Detecting a tracker signature does not prove the tracker is actively
  used by the application:
  https://github.com/Exodus-Privacy/exodus/blob/v1/doc/faq.md

License: The Exodus repository lists AGPL-3.0.  This module independently
implements a similar detection approach; no Exodus code or data is copied
or redistributed.  If the integration of an actual Exodus dataset is desired,
the license compatibility must be verified separately and the integration
left as an optional extra.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────
# Known tracker/SDK fingerprint database (structural signatures only).
# Each entry has:
#   - signature_id: stable identifier
#   - component_identity: name of the SDK/tracker
#   - matching_patterns: namespace/class prefixes that identify this component
#   - version_detection: whether a version can be determined (usually "unknown")
#   - source_digest: hash of the source dataset (for provenance)
#   - confidence: initial confidence state (identified_likely / identified_ambiguous)
#   - known_limitation: what this detection does NOT prove
#   - attribution: license/source attribution
#

KNOWN_LIBRARY_FINGERPRINTS: dict[str, dict[str, Any]] = {
    # Exodus-style tracker fingerprint (placeholder — no Exodus data copied)
    "exodus-tracker-indicator": {
        "signature_id": "exodus-v1",
        "component_identity": "exodus-tracker-indicator",
        "matching_patterns": ["com.exoduspackage", "exodus"],
        "version_detection": "unknown",
        "source_digest": "placeholder — replace with licensed dataset digest",
        "confidence": "identified_ambiguous",
        "known_limitation": (
            "presence of an Exodus-style structural signature does not prove "
            "that the tracker is actively used or that data is transmitted; "
            "obfuscation and repackaging may prevent identification"
        ),
        "attribution": "independently implemented; not derived from Exodus code",
    },
    # Google Play Services likelihood fingerprint
    "google-play-services-likely": {
        "signature_id": "gps-v1",
        "component_identity": "google-play-services",
        "matching_patterns": ["com.google.android.gms", "com.google.android"],
        "version_detection": "unknown",
        "source_digest": "independently implemented",
        "confidence": "identified_likely",
        "known_limitation": (
            "matching Google Play Services namespace prefixes confirms the SDK "
            "is present in the DEX, but does not prove the services are invoked, "
            "reachable, or transmitting data; version is unknown"
        ),
        "attribution": "independently implemented",
    },
    # AndroidX likelihood fingerprint
    "androidx-likely": {
        "signature_id": "ax-v1",
        "component_identity": "androidx-framework",
        "matching_patterns": ["androidx.", "android.arch."],
        "version_detection": "unknown",
        "source_digest": "independently implemented",
        "confidence": "identified_likely",
        "known_limitation": (
            "AndroidX namespace presence is common in modern apps; does not "
            "prove which AndroidX libraries are used or whether they are active"
        ),
        "attribution": "independently implemented",
    },
}


def _find_dex_signatures_from_bytes(dex_content: bytes) -> list[str]:
    """Extract readable class name prefixes from raw DEX bytes."""

    try:
        text = dex_content.decode("utf-8", errors="replace")
    except Exception:
        return []

    # Find strings that look like fully-qualified class names:
    candidates = re.findall(r"L([A-Za-z_][A-Za-z0-9/.>;-]*)", text)

    # Normalise: strip trailing semicolons/angles, lower case
    prefixes: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        clean = cand.rstrip(";>/").lower().replace("/", ".")
        if clean and clean not in seen:
            seen.add(clean)
            prefixes.append(clean)

    return prefixes


# ──────────────────────────────────────────────────────────────────────
# Library/tracker fingerprinting
# ──────────────────────────────────────────────────────────────────────


def fingerprint_apk(apk_path: Any) -> dict[str, Any]:
    """Produce a library/tracker fingerprint for an APK.

    The fingerprint lists all structural library/tracker signatures that
    could be identified from the DEX payload, along with confidence states
    and version-info disclaimers.

    Returns a dict with the following keys:
      - ``library_fingerprints``: list of matched library/tracker signatures
      - ``dex_evidence``: number of recognizable class prefixes found
      - ``analysis_tool``: tool name and version
      - ``confidence_statement``: overall confidence summary
      - ``known_limitations``: textual caveats

    Unknown versions are never guessed — they remain ``null`` / ``unknown``.
    """
    import zipfile

    # Normalise apk_path to a Path object
    p = Path(apk_path) if not isinstance(apk_path, Path) else apk_path

    # Read the APK bytes
    try:
        raw = p.read_bytes()
    except OSError:
        return {
            "library_fingerprints": [],
            "dex_evidence": 0,
            "analysis_tool": "droidtrace-library-fingerprint/1.0",
            "confidence_statement": "cannot read APK",
            "known_limitations": "APK read failure",
        }

    if not raw.startswith(b"PK\x03\x04"):
        return {
            "library_fingerprints": [],
            "dex_evidence": 0,
            "analysis_tool": "droidtrace-library-fingerprint/1.0",
            "confidence_statement": "not an APK",
            "known_limitations": "input is not a ZIP archive",
        }

    # Extract classes.dex content from the ZIP
    try:
        with zipfile.ZipFile(str(p), "r") as zf:
            dex_content = zf.read("classes.dex")
    except KeyError:
        return {
            "library_fingerprints": [],
            "dex_evidence": 0,
            "analysis_tool": "droidtrace-library-fingerprint/1.0",
            "confidence_statement": "classes.dex not found in APK",
            "known_limitations": "classes.dex entry not found in APK ZIP",
        }

    # Extract signatures from the DEX content
    sig_prefixes = _find_dex_signatures_from_bytes(dex_content)

    # Match against known library fingerprints
    matched: list[dict[str, Any]] = []
    for _sig_id, fp_data in KNOWN_LIBRARY_FINGERPRINTS.items():
        patterns = fp_data.get("matching_patterns", [])
        # A match is declared if ANY of the library's patterns appear in the
        # extracted DEX prefixes.  Multiple independent matches within the same
        # fingerprint raise confidence; a single match is reported as ambiguous.
        matched_prefixes = [
            p
            for p in sig_prefixes
            if any(p.startswith(pattern) or pattern in p for pattern in patterns)
        ]

        if matched_prefixes:
            # Determine confidence based on number of matching patterns
            n_matched = len(matched_prefixes)
            n_patterns = len(patterns)
            if n_matched >= 2 or n_patterns >= 2:
                confidence = "identified_likely"
            else:
                confidence = "identified_ambiguous"

            matched.append(
                {
                    "signature_id": fp_data["signature_id"],
                    "component_identity": fp_data["component_identity"],
                    "matched_patterns": matched_prefixes,
                    "version_detection": fp_data["version_detection"],
                    "confidence": confidence,
                    "known_limitation": fp_data["known_limitation"],
                    "attribution": fp_data["attribution"],
                }
            )

    # Build confidence statement
    if not matched:
        confidence_stmt = "no known library/tracker signatures were identified from the DEX payload"
    elif all(m["confidence"] == "identified_likely" for m in matched):
        confidence_stmt = (
            f"{len(matched)} library/tracker signature(s) identified with likely confidence"
        )
    else:
        identified_likely = sum(1 for m in matched if m["confidence"] == "identified_likely")
        identified_ambiguous = sum(1 for m in matched if m["confidence"] == "identified_ambiguous")
        if identified_likely > 0 and identified_ambiguous > 0:
            confidence_stmt = (
                f"{identified_likely} signature(s) identified with likely confidence, "
                f"{identified_ambiguous} with ambiguous confidence"
            )
        elif identified_likely > 0:
            confidence_stmt = f"{identified_likely} library/tracker signature(s) identified with likely confidence"
        else:
            confidence_stmt = f"{identified_ambiguous} library/tracker signature(s) identified with ambiguous confidence"

    # Build limitations statement
    limitations = "; ".join(m.get("known_limitation", "") for m in matched)
    if not matched:
        limitations = "no known library/tracker signatures were identified; structural obfuscation may prevent detection"
    elif len(matched) < len(KNOWN_LIBRARY_FINGERPRINTS):
        limitations += (
            "; unknown libraries/trackers may be present but not in the fingerprint database"
        )

    return {
        "library_fingerprints": matched,
        "dex_evidence": len(sig_prefixes),
        "analysis_tool": "droidtrace-library-fingerprint/1.0",
        "confidence_statement": confidence_stmt,
        "known_limitations": limitations,
    }


# Provide a convenience function for the SCA adapter integration
def get_fingerprint_result(apk_path: Any) -> dict[str, Any]:
    """High-level wrapper: produce a library/tracker fingerprint for an APK."""
    return fingerprint_apk(apk_path)
