"""Minimal, source-verified stubs for ``yara-python`` (worker venv install).

Covers the surface used by ``droidtrace.engines.programs.yara_runner``.
Everything the runner reads beyond what is typed here (match internals vary
across yara-python generations) goes through ``getattr(..., default)`` in the
runner, so the stub does not pretend those attributes have a stable type.
"""

from typing import Any, Iterator

class Error(Exception):
    """Raised when a rule pack fails to compile or an artifact cannot be scanned."""

class Rule:
    identifier: str
    tags: list[str]
    meta: dict[str, Any]
    strings: Any

class Match:
    """One rule match, as documented by yara-python."""

    rule: str
    namespace: str
    tags: list[str]
    meta: dict[str, Any]
    #: Shape differs across yara-python releases (tuples vs objects); the
    #: runner reads it defensively and must keep doing so.
    strings: Any

class Rules:
    #: Iterating a compiled rule set yields its rules (verified against the
    #: installed yara-python: element type is ``yara.Rule``).
    def __iter__(self) -> Iterator[Rule]: ...

    def match(
        self,
        *,
        filepath: str,
        **kwargs: Any,
    ) -> list[Match]: ...

__version__: str

def compile(
    source: str,
    *,
    includes: bool = True,
    **kwargs: Any,
) -> Rules: ...

def load(filepath: str) -> Rules: ...
