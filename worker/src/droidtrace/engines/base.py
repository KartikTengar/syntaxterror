"""Base engine types and protocols.

Defines the data classes and protocols used across all engine adapters.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from droidtrace_evidence.capabilities import AdapterCapabilities

from droidtrace.execution.supervisor import ExecutionResult

# ──────────────────────────────────────────────────────────────────────
# Engine adapter base class
# ──────────────────────────────────────────────────────────────────────


class EngineAdapter:
    """Base class for all engine adapters.

    Subclasses must implement:
    - accepts(input_path): Whether this adapter can handle the input
    - build_request(input_path, scratch, timeout_seconds, limits, max_output_bytes): Build a execution request
    - collect_raw_output(result, scratch): Collect raw output from execution
    - tool_version(): Return the tool version string
    - tool_files(): Return list of temporary files used by the tool
    - report_is_complete(raw): Whether the raw report is complete
    - run(input_path, output_dir): Execute the adapter and write reports

    The base declares the attributes the orchestrator reads, so that a
    caller that holds an ``EngineAdapter`` can read them without knowing
    which adapter it has.
    """

    #: The version of the adapter itself, not of the engine it runs.
    adapter_version: str = "1.0.0"

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports.

        An adapter that does not override this declares nothing, which is
        honest: the orchestrator then knows that no capability was
        published rather than that every capability is missing.
        """
        from droidtrace_evidence.capabilities import (
            InvocationMethod,
            InvocationSpec,
        )

        return AdapterCapabilities(
            engine="unknown",
            adapter_version=self.adapter_version,
            invocation=InvocationSpec(method=InvocationMethod.SUBPROCESS),
            tool_version_discovery="the adapter did not publish one",
            raw_output_format="unknown",
        )

    def build_request(self, *args: Any, **kwargs: Any) -> Any:
        """Build the supervised execution request for one task."""
        raise NotImplementedError

    def collect_raw_output(self, *args: Any, **kwargs: Any) -> Any:
        """Read the engine's raw report from the finished task."""
        raise NotImplementedError

    def tool_digest(self) -> str | None:
        """The SHA-256 of the engine binary, when it can be computed.

        Provenance records which bytes produced a report. The base
        implementation reports ``None`` rather than a digest it cannot
        verify, because an invented digest would be worse provenance than a
        missing one. Adapters that know where their executable lives
        override this.
        """
        return None

    def tool_version(self, result: ExecutionResult, *, scratch: Path) -> str | None:
        """The version the engine reported, when it reports one.

        ``None`` means the engine said nothing. The orchestrator keeps the
        adapter's declared version beside it, so an engine that never
        reports a version is still distinguishable from one that did.

        The signature is the one the orchestrator calls it with, so an
        adapter that reads the version out of the engine's own report
        narrows nothing: it receives the execution result and the scratch
        directory, exactly as the base declares them.
        """
        return None

    def check_output_limit(self, raw: RawOutput) -> None:
        """Refuse a report the adapter declared it would not produce.

        The limit is the one the adapter itself published in its
        capabilities (:class:`AdapterCapabilities.output_limits`). A report
        beyond it is refused rather than truncated, so a runaway engine can
        never silently remove part of its own evidence.
        """
        try:
            from droidtrace_evidence.capabilities import AdapterCapabilities

            declaration = self.capabilities()  # type: ignore[attr-defined]
            if not isinstance(declaration, AdapterCapabilities):
                return
            limit = declaration.output_limits.max_raw_output_bytes
        except Exception:  # pragma: no cover - defensive: never block a run on this
            return
        size = len(raw.data)
        if size > limit:
            raise InvalidOutputError(
                f"The engine produced {size} bytes of report, beyond the "
                f"{limit} bytes its own capability declaration allows. "
                "The report was refused rather than truncated."
            )


class UnsupportedInputError(Exception):
    """Raised when an engine receives input it cannot process.

    This is used to signal that an adapter cannot handle the given input,
    and the supervisor should move on to the next adapter or report a failure.
    """


class InvalidOutputError(Exception):
    """Raised when an engine produces output that fails validation checks.

    This is used by the orchestrator and normalizer to reject reports
    that do not conform to the expected schema or contain impossible data.
    """


# ──────────────────────────────────────────────────────────────────────
# Raw report format
# ──────────────────────────────────────────────────────────────────────


@dataclass
class RawOutput:
    """The bytes of an engine's raw report and their format."""

    data: bytes
    format: str
    schema_version: str | None = None
    #: The name of a file in the scratch directory that holds the report,
    #: when the engine writes its report to a file instead of stdout.
    file_name: str | None = None

    def digest(self) -> str:
        """Return SHA-256 digest of the raw report content."""
        return hashlib.sha256(self.data).hexdigest()

    @property
    def content(self) -> bytes:
        """Return the raw report content bytes."""
        return self.data


# ──────────────────────────────────────────────────────────────────────
# Engine outcome
# ──────────────────────────────────────────────────────────────────────


@dataclass
class EngineOutcome:
    """What the adapter makes of an execution."""

    #: The canonical outcome, using the Phase 03 taxonomy.
    outcome: str
    #: The raw report, when the engine produced one.
    raw_output: RawOutput | None = None
    #: Diagnostics that are safe to show (never a path, never raw output).
    diagnostics: list[str] = field(default_factory=list)
    #: The coverage of the analysis surfaces, per ADR-005.
    coverage: dict[str, float] = field(default_factory=dict)
    #: The reasons a part of the analysis was skipped.
    skipped_reasons: list[str] = field(default_factory=list)
    #: Facts about the run that are not findings.
    engine_metadata: dict[str, object] = field(default_factory=dict)
    #: The version the engine reported, when it reported one.
    engine_version: str | None = None
