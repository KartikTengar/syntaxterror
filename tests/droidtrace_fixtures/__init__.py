"""Shared, synthetic test fixtures for DroidTrace.

The fixtures are generated rather than downloaded or committed as binaries
(AGENTS.md 2.2 and 3.3). The encoders in this package produce byte
deterministic APKs that the real analysis engines can parse.
"""

from __future__ import annotations

__all__ = ["apk", "axml", "dex"]
