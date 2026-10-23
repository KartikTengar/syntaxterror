"""The static analysis package (Phase 05).

This package contains the first-party static analyzers for the DroidTrace
platform: manifest, resource, DEX and security rule evaluation.

The :mod:`~droidtrace.static` module exposes the following submodules:

- :mod:`droidtrace.static.manifest` — manifest analysis
- :mod:`droidtrace.static.resources` — resource/NSC analysis
- :mod:`droidtrace.static.indicators` — IoC extraction
- :mod:`droidtrace.static.apiref` — DEX API-reference extraction
- :mod:`droidtrace.static.detectors` — rule engine
- :mod:`droidtrace.static.facts` — fact models
- :mod:`droidtrace.static.platform` — Android platform semantics
"""

from droidtrace.static import (
    apiref,  # noqa: F401
    detectors,  # noqa: F401
    facts,  # noqa: F401
    indicators,  # noqa: F401
    manifest,  # noqa: F401
    platform,  # noqa: F401
)

__all__ = [
    "platform",
    "indicators",
    "apiref",
    "detectors",
    "facts",
    "manifest",
]
