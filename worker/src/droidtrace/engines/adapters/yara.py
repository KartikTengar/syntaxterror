"""The YARA engine adapter (Phase 14).

The adapter writes the active pack's rule text into the run's scratch
directory and starts the bounded runner under the supervisor. The API never
compiles or runs a rule; the orchestrator never imports at the runner's
result beyond handing it to the normalizer.

Rule text is a per-task input, not adapter state: a concurrent task cannot
swap the pack another task is using.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
    RulesetSpec,
)

from droidtrace.engines.base import EngineAdapter, RawOutput
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

REPORT_FORMAT = "droidtrace.yara/1.0"


@dataclass(frozen=True)
class YaraPack:
    """The subset of a pack the worker needs to execute it."""

    pack_id: str
    name: str
    version: str
    source: str
    license: str
    rules_sha256: str
    rules_text: str


class YaraAdapter(EngineAdapter):
    """Runs one YARA pack over one artifact in an isolated process."""

    name = "yara"
    adapter_version = "1.0.0"

    def __init__(
        self,
        executable: Path,
        *,
        version: str = "3.11.0",
        pack: YaraPack | None = None,
    ) -> None:
        self._executable = executable
        self._version = version
        self._pack = pack

    def with_pack(self, pack: YaraPack) -> YaraAdapter:
        """A task-local adapter bound to one pack."""
        return YaraAdapter(self._executable, version=self._version, pack=pack)

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk", "zip", "dex", "any"),
            supported_operations=("yara.rule_scan",),
            unsupported_operations=(
                "malware_verdict",
                "behavioural_analysis",
                "decompilation",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("rules.yar", "{input}", "<rules-sha256>"),
                environment={},
                in_process=False,
            ),
            tool_version_discovery="the runner reports yara.__version__ in its JSON report",
            ruleset=RulesetSpec(
                name="active-yara-pack",
                version=self._pack.version if self._pack else "unconfigured",
                digest=self._pack.rules_sha256 if self._pack else None,
                bundled=False,
                location="the API's active YARA pack",
            ),
            required_configuration={"active_yara_pack": "an administrator-activated rule pack"},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
                memory_mb=1024,
                max_output_bytes=1024 * 1024,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=8 * 1024 * 1024,
                max_findings=1000,
                max_evidence_items=32,
            ),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "A YARA match is an indicator from an analyst-supplied pack, not a "
                "malware verdict.",
                "No match does not mean the artifact is clean: the active pack has "
                "finite coverage and the runner's report says how many rules it loaded.",
                "Rule includes are disabled; a rule that depends on an include fails to "
                "compile instead of reading another file.",
            ),
        )

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        if self._pack is None:
            raise RuntimeError("the YARA adapter was used without an active rule pack")
        rules_path = scratch / "rules.yar"
        rules_path.write_text(self._pack.rules_text, encoding="utf-8")
        return ExecutionRequest(
            argv=[
                str(self._executable),
                str(rules_path),
                str(input_path),
                self._pack.rules_sha256,
                self._pack.pack_id,
            ],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            label=self.name,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        data = result.stdout
        if not data.strip():
            return None
        return RawOutput(data=data, format=REPORT_FORMAT, schema_version="1.0")

    def tool_version(self, result: ExecutionResult, *, scratch: Path) -> str | None:
        try:
            document = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        version = document.get("engine_version")
        return str(version) if version else None

    def tool_digest(self) -> str | None:
        try:
            return hashlib.sha256(self._executable.read_bytes()).hexdigest()
        except OSError:
            return None

    def tool_files(self) -> list[Path]:
        return [self._executable]

    def rules_digest(self) -> str | None:
        return self._pack.rules_sha256 if self._pack else None

    @property
    def pack(self) -> YaraPack | None:
        return self._pack


__all__ = ["REPORT_FORMAT", "YaraAdapter", "YaraPack"]
