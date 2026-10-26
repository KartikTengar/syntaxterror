"""The certificate adapter (Phase 06).

The adapter runs the ``certificate_runner`` program as a supervised
subprocess. The runner reads the v1 signature files and the APK Signing Block
with a bounded pure-Python parser and uses ``apksigner`` when the image
provides it. The adapter itself performs no analysis, so a parser bug cannot
take the worker down with it.

The raw report format is ``droidtrace.certificate.report/1.0``.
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
)

from droidtrace.engines.base import EngineAdapter, RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The format of the raw certificate report.
REPORT_FORMAT = "droidtrace.certificate.report/1.0"

#: The report file the runner writes in the scratch directory.
REPORT_FILE_NAME = "certificate-report.json"

#: The magic bytes of a ZIP archive, which is what an APK is.
ZIP_MAGIC = b"PK\x03\x04"


class CertificateAdapter(EngineAdapter):
    """Runs the certificate evidence runner over an APK."""

    name = "certificates"
    adapter_version = "1.0.0"

    def __init__(self, executable: Path, *, version: str = "1.0.0") -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk",),
            supported_operations=(
                "certificate.signing",
                "certificate.trust_anchors",
                "certificate.network_security_config",
            ),
            unsupported_operations=(
                "certificate.chain_validation",
                "certificate.revocation",
                "apk.installability",
                "dynamic_analysis",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("{input}", "--output", REPORT_FILE_NAME),
                output_file=REPORT_FILE_NAME,
                environment={},
                in_process=False,
            ),
            tool_version_discovery=(
                "the runner reports the version of its own parser in the report"
            ),
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
                memory_mb=1024,
                max_output_bytes=1024 * 1024,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=8 * 1024 * 1024,
                max_findings=256,
                max_evidence_items=128,
            ),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "The pure-Python fallback reads the certificates that are present; "
                "it does not verify the APK signature. Signature verification is a "
                "separate claim and is only made when a verifier actually ran.",
                "A certificate in the signing block proves the package carries it; "
                "it does not prove who produced or approved the package.",
                "The network security config is read when it is present; a config "
                "the parser cannot read is reported as a gap, never as absent.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """Android packages are ZIP archives."""
        try:
            with input_path.open("rb") as handle:
                return handle.read(4) == ZIP_MAGIC
        except OSError:
            return False

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """The supervised execution of the certificate runner."""
        if not self.accepts(input_path):
            raise UnsupportedInputError(
                "the artifact is not a ZIP archive, so it is not an Android package"
            )
        report_path = scratch / REPORT_FILE_NAME
        return ExecutionRequest(
            argv=[
                str(self._executable),
                str(input_path),
                "--output",
                str(report_path),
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
        """The report the runner wrote."""
        report_path = scratch / REPORT_FILE_NAME
        try:
            data = report_path.read_bytes()
        except OSError:
            return None
        if not data.strip():
            return None
        return RawOutput(
            data=data,
            format=REPORT_FORMAT,
            schema_version="1.0",
            file_name=REPORT_FILE_NAME,
        )

    def tool_version(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> str | None:
        """The parser version the runner reported."""
        report_path = scratch / REPORT_FILE_NAME
        try:
            document = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        version = document.get("engine_version")
        return str(version) if version else None

    def report_is_complete(self, data: bytes) -> bool:
        """Whether the runner could read the signing evidence."""
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return document.get("complete") is True


__all__ = ["CertificateAdapter", "REPORT_FILE_NAME", "REPORT_FORMAT"]
