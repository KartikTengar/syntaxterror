"""The APKiD adapter (Phase 04).

APKiD is a real program with a JSON output mode (``apkid -j``). The adapter
starts it as a subprocess under the supervisor and keeps its output exactly
as it is: the JSON document APKiD prints is the raw report, byte for byte.

APKiD identifies packers, compilers, obfuscators and similar traits of an
artifact. Those are *indicators*, never malware verdicts, and the normalizer
records them as such.
"""

from __future__ import annotations

import json
from pathlib import Path

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
    RulesetSpec,
)

from droidtrace.engines.base import EngineAdapter, RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The format of the native APKiD JSON report.
REPORT_FORMAT = "apkid.json/1.0"

#: The magic bytes of a ZIP archive, which is what an APK is.
ZIP_MAGIC = b"PK\x03\x04"

#: The magic bytes of a DEX file, which APKiD also accepts.
DEX_MAGIC = b"dex\n"


def _package_directory(name: str) -> Path | None:
    """The directory of an installed package, when it is installed."""
    import importlib.util

    try:
        spec = importlib.util.find_spec(name)
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.origin:
        return None
    return Path(spec.origin).parent


class ApkidAdapter(EngineAdapter):
    """Runs APKiD over an artifact and keeps its native JSON report."""

    name = "apkid"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, version: str = "2.1.3") -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk", "dex", "zip"),
            supported_operations=(
                "packer.identification",
                "compiler.identification",
                "obfuscator.identification",
                "archive_member.scanning",
            ),
            unsupported_operations=(
                "behavioural_analysis",
                "certificate.analysis",
                "decompilation",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("-j", "{input}"),
                environment={},
                in_process=False,
            ),
            tool_version_discovery=(
                "APKiD reports its own version in the 'apkid_version' field of its " "JSON report"
            ),
            ruleset=RulesetSpec(
                name="apkid-yara",
                version=self._version,
                bundled=True,
                location=str(self._executable.parent),
            ),
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
                memory_mb=2048,
                max_output_bytes=1024 * 1024,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=16 * 1024 * 1024,
                max_findings=2000,
                max_evidence_items=32,
            ),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "APKiD identifies traits of the binary, not the behaviour of the "
                "application: a packer or an obfuscator is not a malware verdict.",
                "The 'rules_sha256' field of the APKiD report is the digest of the "
                "uncompiled YARA sources. The distributed build ships the compiled "
                "rules, so the field is the digest of an empty byte string and is not "
                "a usable rule identity.",
                "The scan depth of nested archives and the size of the scanned "
                "entries are the defaults of APKiD.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """APKiD scans Android packages, DEX files and ZIP archives."""
        try:
            with input_path.open("rb") as handle:
                head = handle.read(4)
        except OSError:
            return False
        return head == ZIP_MAGIC or head == DEX_MAGIC

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """The supervised execution of APKiD."""
        if not self.accepts(input_path):
            raise UnsupportedInputError("the artifact is neither an Android package nor a DEX file")
        return ExecutionRequest(
            argv=[str(self._executable), "-j", str(input_path)],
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
        """The JSON document APKiD printed."""
        data = result.stdout
        if not data.strip():
            return None
        return RawOutput(data=data, format=REPORT_FORMAT, schema_version="1.0")

    def tool_version(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> str | None:
        """The version APKiD reported in its own report."""
        try:
            document = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        version = document.get("apkid_version")
        return str(version) if version else None

    def tool_files(self) -> list[Path]:
        """The files that determine the behaviour of the engine."""
        files = [self._executable]
        package = _package_directory("apkid")
        if package is not None:
            files.append(package / "__init__.py")
        return files

    def rules_file(self) -> Path | None:
        """The compiled YARA rules APKiD uses."""
        package = _package_directory("apkid")
        if package is None:
            return None
        candidate = package / "rules" / "rules.yarc"
        return candidate if candidate.is_file() else None

    def rules_digest(self) -> str | None:
        """The digest of the compiled YARA rules APKiD uses."""
        import hashlib

        candidate = self.rules_file()
        if candidate is None:
            return None
        try:
            return hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            return None


__all__ = ["REPORT_FORMAT", "ApkidAdapter"]
