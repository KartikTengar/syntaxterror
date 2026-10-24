"""The engine registry (Phase 03, extended in Phase 04).

A registry entry is the *only* way an analysis can be run. The API accepts
an engine **name**; the worker maps that name to a program that the worker
image ships, at a fixed path. There is no path, no argument and no command
line that comes from a request, so a request can never choose what is
executed.

Two kinds of entry exist:

``integrated``
    The worker has a real executor and a real adapter for it.

``declared``
    The engine is part of the product plan but is not integrated yet. The
    worker reports ``unsupported_capability`` with a reason, so the request
    is answered honestly instead of pretending to have analysed anything.
    **No result is fabricated for a declared engine.**

An integrated engine is still not necessarily *available*: the executable may
be missing from the worker image (for example when a release is built
without an optional engine). Such an engine reports ``tool_unavailable``,
never a finding.

Every integrated entry declares its capabilities in a machine-readable
document, and the declaration is validated when the registry is built. A
declaration that contradicts itself is a startup error, not an analysis
error.

The ``harness`` engine is a deliberate self-test executor. It performs a
real, deterministic computation over the artifact it is given (it reads the
bytes and computes their digest), which makes it useful for exercising the
orchestration itself. It is **not** an Android analysis engine and its
output is labelled as such.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from droidtrace.config import worker_settings
from droidtrace.engines.adapters.androguard import AndroguardAdapter
from droidtrace.engines.adapters.apkid import ApkidAdapter
from droidtrace.engines.adapters.dynamic_trace import DynamicTraceAdapter
from droidtrace.engines.adapters.generic import GenericAdapter
from droidtrace.engines.adapters.quark import QuarkAdapter
from droidtrace.engines.adapters.static import StaticAdapter
from droidtrace.engines.adapters.yara import YaraAdapter
from droidtrace.engines.base import EngineAdapter
from droidtrace.logging import get_logger

logger = get_logger(__name__)

#: The directory the worker image installs its engine executables into.
ENGINE_BIN_DIR = Path(worker_settings.ENGINE_BIN_DIR)

#: The self-test harness. It is a real program that really runs.
HARNESS_NAME = "harness"
HARNESS_PATH = ENGINE_BIN_DIR / "droidtrace-harness"

#: The executable of the Androguard runner program.
ANDROGUARD_PATH = ENGINE_BIN_DIR / "droidtrace-androguard"

#: The executable of the dynamic-trace pipeline (Phase 08).
DYNAMIC_TRACE_PATH = ENGINE_BIN_DIR / "droidtrace-dynamic-trace"

#: The executable of APKiD.
APKID_PATH = ENGINE_BIN_DIR / "apkid"

#: The executable of Quark Engine. It is a wrapper that starts the isolated
#: Quark environment.
QUARK_PATH = ENGINE_BIN_DIR / "quark"

#: The bounded YARA runner. The active rule pack is attached per task.
YARA_PATH = ENGINE_BIN_DIR / "droidtrace-yara"

#: The first-party static analysis runner (Phase 05).
STATIC_PATH = ENGINE_BIN_DIR / "droidtrace-static"

#: The rule set of Quark Engine, installed in the worker image.
QUARK_RULES_DIR = Path(worker_settings.QUARK_RULES_DIR)

Integrations = Literal["integrated", "declared"]


@dataclass(frozen=True)
class EngineSpec:
    """One engine the worker knows about."""

    name: str
    version: str
    integration: Integrations
    executable: Path | None = None
    ruleset_version: str | None = None
    description: str = ""
    #: The reason reported when the engine is declared but not integrated.
    unavailable_reason: str | None = None
    #: The adapter that runs the engine, for an integrated engine.
    adapter: EngineAdapter | None = field(default=None, repr=False)

    @property
    def is_integrated(self) -> bool:
        return self.integration == "integrated"

    def resolve_executable(self) -> Path | None:
        """The absolute path of the program to run, if it is available."""
        if self.executable is None:
            return None
        if not self.executable.exists():
            return None
        if not shutil.which(str(self.executable)):
            return None
        return self.executable

    def capabilities(self) -> object | None:
        """The capability declaration of the engine, when it has one."""
        if self.adapter is None:
            return None
        return self.adapter.capabilities()


def _declared(name: str, version: str, description: str) -> EngineSpec:
    return EngineSpec(
        name=name,
        version=version,
        integration="declared",
        ruleset_version=None,
        description=description,
        unavailable_reason=(
            f"Engine '{name}' is part of the analysis plan but is not integrated in this "
            "release. No analysis was performed."
        ),
    )


#: The registry. The names here are the same allow-list the API accepts.
ENGINE_REGISTRY: dict[str, EngineSpec] = {
    HARNESS_NAME: EngineSpec(
        name=HARNESS_NAME,
        version="1.0.0",
        integration="integrated",
        executable=HARNESS_PATH,
        ruleset_version="harness-1",
        description=(
            "Orchestration self-test harness. Reads the artifact it is given and "
            "reports its digest and size. It is NOT an Android analysis engine."
        ),
        adapter=GenericAdapter(HARNESS_PATH, engine=HARNESS_NAME),
    ),
    "androguard": EngineSpec(
        name="androguard",
        version="3.3.5",
        integration="integrated",
        executable=ANDROGUARD_PATH,
        ruleset_version="androguard-3.3.5",
        description=(
            "Manifest, DEX and resource analysis with the Androguard library, run "
            "through a supervised runner program."
        ),
        adapter=AndroguardAdapter(ANDROGUARD_PATH, version="3.3.5"),
    ),
    "apkid": EngineSpec(
        name="apkid",
        version="2.1.3",
        integration="integrated",
        executable=APKID_PATH,
        ruleset_version="apkid-2.1.3",
        description=(
            "Packer, compiler and obfuscation identification with APKiD. The native "
            "JSON report is preserved unchanged."
        ),
        adapter=ApkidAdapter(APKID_PATH, version="2.1.3"),
    ),
    "quark": EngineSpec(
        name="quark",
        version="26.10.1",
        integration="integrated",
        executable=QUARK_PATH,
        ruleset_version="quark-rules-2024",
        description=(
            "Behavioural rule evaluation with Quark Engine, in an isolated "
            "environment with a pinned rule set."
        ),
        adapter=QuarkAdapter(QUARK_PATH, version="26.10.1", rules_directory=QUARK_RULES_DIR),
    ),
    "yara": EngineSpec(
        name="yara",
        version="3.11.0",
        integration="integrated",
        executable=YARA_PATH,
        ruleset_version="yara-active-pack",
        description=(
            "YARA rule scanning with the administrator-activated rule pack, run "
            "through a supervised runner with includes disabled. A match is an "
            "indicator, never a malware verdict."
        ),
        adapter=YaraAdapter(YARA_PATH, version="3.11.0"),
    ),
    "certificates": _declared("certificates", "1.0", "Signing certificate analysis"),
    "sca": _declared("sca", "1.0", "Dependency and known-vulnerability matching"),
    "evasion": _declared("evasion", "1.0", "Concealment and evasion heuristics"),
    "droidtrace-static": EngineSpec(
        name="droidtrace-static",
        version="1.0.0",
        integration="integrated",
        executable=STATIC_PATH,
        ruleset_version="droidtrace-static-rules-1.0.0",
        description=(
            "First-party static analysis: manifest, resource, DEX API-reference and "
            "indicator rules from the versioned catalogue, run through a supervised "
            "runner program."
        ),
        adapter=StaticAdapter(STATIC_PATH, version="1.0.0"),
    ),
    "zip_inventory": _declared(
        "zip_inventory", "1.0", "Safe ZIP inventory and anomaly analysis (Phase 07 Slice A)"
    ),
    "nested_artifacts": _declared(
        "nested_artifacts", "1.0", "Nested-artifact discovery and extraction (Phase 07 Slice B)"
    ),
    "entropy_analysis": _declared(
        "entropy_analysis",
        "1.0",
        "Entropy analysis and string-decoding candidates (Phase 07 Slice C)",
    ),
    "packer_signals": _declared(
        "packer_signals",
        "1.0",
        "Packer, obfuscation, anti-analysis, and masquerade signals (Phase 07 Slice D)",
    ),
    "elf_jni": _declared("elf_jni", "1.0", "Native ELF/JNI metadata extraction (Phase 07 Slice E)"),
    "dynamic-trace": EngineSpec(
        name="dynamic-trace",
        version="1.0",
        integration="integrated",
        executable=DYNAMIC_TRACE_PATH,
        ruleset_version="dynamic-trace-rules-1.0",
        description=(
            "Versioned dynamic trace import, deterministic offline replay, and capture "
            "state semantics (Phase 08). Replay never executes trace content."
        ),
        adapter=DynamicTraceAdapter(DYNAMIC_TRACE_PATH, version="1.0"),
    ),
}


def register(spec: EngineSpec) -> None:
    """Register (or replace) an engine. Used by tests and by deployments."""
    ENGINE_REGISTRY[spec.name] = spec


def resolve(name: str) -> EngineSpec | None:
    """The engine with this name, or None when it is not known."""
    return ENGINE_REGISTRY.get(name)


def adapter_for(name: str) -> EngineAdapter | None:
    """The adapter of the engine with this name, when it has one."""
    spec = ENGINE_REGISTRY.get(name)
    if spec is None:
        return None
    return spec.adapter


def known_engines() -> list[str]:
    """The names of every known engine."""
    return sorted(ENGINE_REGISTRY)


def integrated_engines() -> list[str]:
    """The names of the engines that really execute."""
    return sorted(name for name, spec in ENGINE_REGISTRY.items() if spec.is_integrated)


def availability() -> dict[str, bool]:
    """Whether each integrated engine's executable is present."""
    result: dict[str, bool] = {}
    for name, spec in ENGINE_REGISTRY.items():
        if not spec.is_integrated:
            result[name] = False
            continue
        result[name] = spec.resolve_executable() is not None
    return result


def capability_declarations() -> dict[str, object]:
    """The capability declaration of every integrated engine."""
    declarations: dict[str, object] = {}
    for name, spec in ENGINE_REGISTRY.items():
        declaration = spec.capabilities()
        if declaration is not None:
            declarations[name] = declaration
    return declarations


def validate_capabilities() -> list[str]:
    """Check every capability declaration.

    Returns the list of problems. An empty list means the registry is
    consistent. The worker calls this when it starts, so a declaration that
    contradicts itself is a startup failure rather than an analysis failure
    in the middle of a case.
    """
    problems: list[str] = []
    for name, spec in ENGINE_REGISTRY.items():
        if not spec.is_integrated:
            continue
        if spec.adapter is None:
            problems.append(f"the integrated engine {name!r} has no adapter")
            continue
        declaration = spec.adapter.capabilities()
        for problem in declaration.validate_self():
            problems.append(f"{name}: {problem}")
        if declaration.engine != name:
            problems.append(
                f"{name}: the capability declaration names the engine " f"{declaration.engine!r}"
            )
        if spec.executable is None:
            problems.append(f"{name}: an integrated engine must have an executable")
        elif not spec.executable.is_absolute():
            problems.append(f"{name}: the executable must be an absolute path")
    return problems


__all__ = [
    "ANDROGUARD_PATH",
    "APKID_PATH",
    "ENGINE_BIN_DIR",
    "ENGINE_REGISTRY",
    "EngineSpec",
    "HARNESS_NAME",
    "HARNESS_PATH",
    "QUARK_PATH",
    "QUARK_RULES_DIR",
    "YARA_PATH",
    "adapter_for",
    "availability",
    "capability_declarations",
    "integrated_engines",
    "known_engines",
    "register",
    "resolve",
    "validate_capabilities",
]
