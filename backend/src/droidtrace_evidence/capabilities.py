"""The machine-readable capability declaration of an engine adapter.

Every adapter declares what it *actually* supports. The declaration is
validated when the registry starts, so a mismatch between the declaration
and the implementation is a startup error rather than a surprise in the
middle of an analysis.

The declaration is also what the API exposes to a client, so an operator can
see that an engine is configured but not installed, and which input types and
operations it covers.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from droidtrace_evidence.version import NORMALIZER_VERSION

#: The engines that are part of the analysis plan but are **not** integrated
#: in this release.
#:
#: The worker's engine registry is the authority on what is integrated, but
#: the *plan* is shared: the API has to be able to say "this surface was
#: never inspected" without the backend keeping a second copy of the
#: worker's list. The worker's registry is checked against this list by a
#: worker test, so the two cannot drift apart silently.
PLANNED_ENGINES: tuple[str, ...] = (
    "certificates",
    "droidtrace-static",
    "elf_jni",
    "entropy_analysis",
    "evasion",
    "nested_artifacts",
    "packer_signals",
    "sca",
    "zip_inventory",
)


class InvocationMethod(str, Enum):
    """How the adapter starts the engine."""

    #: A real program, started as an argument array under the supervisor.
    SUBPROCESS = "subprocess"
    #: The engine is a library that is imported in the worker process.
    LIBRARY = "library"


class _CapabilityModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InvocationSpec(_CapabilityModel):
    """How the engine is invoked."""

    method: InvocationMethod
    #: The absolute path of the program, for a subprocess.
    executable: str | None = None
    #: The argument template, with ``{input}`` for the artifact path.
    argument_template: tuple[str, ...] = ()
    #: Whether the engine writes its result to a file instead of stdout.
    output_file: str | None = None
    #: Environment variables that are set for the engine.
    environment: dict[str, str] = Field(default_factory=dict)
    #: Whether the engine runs in the worker's own interpreter.
    in_process: bool = False

    @field_validator("executable")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("/"):
            raise ValueError("an engine executable must be an absolute path")
        return value


class RulesetSpec(_CapabilityModel):
    """The rule set an engine uses, when it has one."""

    name: str | None = None
    version: str | None = None
    #: The digest of the rule files, when it can be computed.
    digest: str | None = Field(default=None, min_length=64, max_length=64)
    #: Where the rules live in the worker image.
    location: str | None = None
    #: Whether the rules are bundled with the engine.
    bundled: bool = False


class ResourceLimitsSpec(_CapabilityModel):
    """The limits the adapter asks the supervisor to apply."""

    timeout_seconds: int = Field(default=300, ge=1, le=3600)
    cpu_seconds: int = Field(default=120, ge=1, le=3600)
    memory_mb: int = Field(default=2048, ge=64, le=16384)
    max_output_bytes: int = Field(default=8 * 1024 * 1024, ge=1024)


class OutputLimits(_CapabilityModel):
    """The limits on what the engine may produce."""

    max_raw_output_bytes: int = Field(default=8 * 1024 * 1024, ge=1024)
    max_findings: int = Field(default=1000, ge=1)
    max_evidence_items: int = Field(default=32, ge=1)


class AdapterCapabilities(_CapabilityModel):
    """What one engine adapter supports."""

    engine: str = Field(min_length=1, max_length=50)
    adapter_version: str = Field(min_length=1, max_length=32)
    normalizer_version: str = Field(default=NORMALIZER_VERSION, max_length=32)

    #: The input types the adapter accepts, e.g. ``apk``.
    supported_input_types: tuple[str, ...] = ()
    #: The analysis scopes the adapter really performs.
    supported_operations: tuple[str, ...] = ()
    #: The scopes the adapter knows about but does not implement.
    unsupported_operations: tuple[str, ...] = ()

    invocation: InvocationSpec
    #: How the tool's version is discovered at run time.
    tool_version_discovery: str = Field(min_length=1, max_length=512)
    ruleset: RulesetSpec | None = None

    required_configuration: dict[str, Any] = Field(default_factory=dict)
    #: Whether the engine needs network access. It must be false: the worker
    #: has no egress (ADR-007).
    external_network_required: bool = False

    resource_limits: ResourceLimitsSpec = Field(default_factory=ResourceLimitsSpec)
    output_limits: OutputLimits = Field(default_factory=OutputLimits)

    raw_output_format: str = Field(min_length=1, max_length=128)
    raw_output_schema_version: str | None = Field(default=None, max_length=64)

    known_limitations: tuple[str, ...] = ()

    def validate_self(self) -> list[str]:
        """Check the declaration against itself.

        Returns the list of problems; an empty list means the declaration is
        consistent. The registry calls this when it starts, so a broken
        declaration is a startup failure and not an analysis failure.
        """
        problems: list[str] = []
        if not self.supported_input_types:
            problems.append("an adapter must declare at least one supported input type")
        if self.external_network_required:
            problems.append(
                "an engine adapter must not require external network access: the worker "
                "has no egress (ADR-007)"
            )
        if self.invocation.method is InvocationMethod.SUBPROCESS:
            if not self.invocation.executable:
                problems.append("a subprocess adapter must declare an executable")
            if "{input}" not in self.invocation.argument_template:
                problems.append("the argument template must contain the '{input}' placeholder")
        if not self.raw_output_format:
            problems.append("an adapter must declare the format of its raw output")
        return problems


__all__ = [
    "PLANNED_ENGINES",
    "AdapterCapabilities",
    "InvocationMethod",
    "InvocationSpec",
    "OutputLimits",
    "ResourceLimitsSpec",
    "RulesetSpec",
]
