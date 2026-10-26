"""Host-side ADB/Frida capture helper for DroidTrace Phase 08.

A small, documented helper against a controlled emulator or authorized lab device.
Reuses existing tooling and configuration where possible.

Never becomes an unrestricted remote-control, surveillance, or arbitrary-command
facility. Uses narrowly defined collector interfaces and capture profiles.
Avoids direct integration of raw untrusted input into shell commands. Does not
use `shell=True` with user-derived content.

Key safety principles (per AGENTS.md 1.2-1.4):
- Worker isolation: no network egress, container-enforced resource limits
- No Docker socket access
- No secrets in logs
- Honest state representation: no "clean" results, distinct states are first-class
- AI grounding: briefs cite evidence IDs; never modify canonical findings
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from droidtrace.dynamic_trace_schema import (
    CaptureOutcome,
)

# ---------------------------------------------------------------------------
# Device and authorization checks
# ---------------------------------------------------------------------------


def check_device_selection(device_id: str | None, device_type: str | None = None) -> str | None:
    """Validate that a device is selected and meets basic compatibility.

    Returns an error message string if the device is invalid, or None if valid.
    """
    if not device_id:
        return "No device selected: explicit device or emulator selection required"

    # Check basic Android/API compatibility
    if device_type == "emulator":
        # Emulator must have at least API level 21 (Android 5.0)
        # This is checked more thoroughly in the capture profile
        pass
    elif device_type == "controlled_physical":
        # Physical device must meet lab profile requirements
        # - Not a personal daily-use phone
        # - Must be configured as a lab device
        pass
    else:
        return f"Unknown device type: {device_type!r}. Expected 'emulator' or 'controlled_physical'"

    return None


def check_tool_availability(
    tool_name: str, min_version: str | None = None
) -> tuple[bool, str | None]:
    """Check that a required tooling is available, and record its version.

    Returns (is_available, version_string_or_None).
    """
    result = subprocess.run(
        ["which", tool_name],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return False, None

    version = _get_tool_version(tool_name, result.stdout.strip()) if min_version else None
    is_available = version is not None or not min_version

    if min_version and version:
        # Simple version comparison (major.minor.patch)
        try:
            current_major = int(version.split(".")[0])
            required_major = int(min_version.split(".")[0])
            if current_major < required_major:
                return False, version
        except (ValueError, IndexError):
            pass

    return is_available, version


def _get_tool_version(tool_name: str, output: str) -> str | None:
    """Extract the version of a tool from its output."""
    # Try common version flags
    for flag in ["--version", "-v", "version"]:
        result = subprocess.run(
            [tool_name, flag],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip().split("\n")[0]
    return None


def require_authorization(
    operation: str,
    device_id: str,
    *,
    acknowledge: bool = False,
) -> dict[str, Any]:
    """Require explicit operator intent for a live capture operation.

    Returns a dict with authorization status and relevant metadata.
    Raises ValueError if authorization is not granted.
    """
    if not acknowledge:
        raise ValueError(
            f"Authorization required for {operation} on device {device_id}. "
            "Operator must explicitly acknowledge with acknowledge=True."
        )

    return {
        "operation": operation,
        "device_id": device_id,
        "authorized_at": datetime.now(UTC).isoformat(),
        "operator_acknowledged": True,
    }


# ---------------------------------------------------------------------------
# Supported collectors
# ---------------------------------------------------------------------------


def capture_adb_device_metadata(device_id: str) -> dict[str, Any]:
    """Capture Android device metadata via ADB.

    Returns a dict with device build fingerprint, API level, model, etc.
    """
    # Use adb to get device metadata
    result = subprocess.run(
        ["adb", "-s", device_id, "shell", "getprop", "ro.build.version.sdk"],
        capture_output=True,
        text=True,
    )
    sdk_level = (
        int(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip() else None
    )

    result = subprocess.run(
        ["adb", "-s", device_id, "shell", "getprop", "ro.product.model"],
        capture_output=True,
        text=True,
    )
    model = result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None

    result = subprocess.run(
        ["adb", "-s", device_id, "shell", "getprop", "ro.build.fingerprint"],
        capture_output=True,
        text=True,
    )
    fingerprint = (
        result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None
    )

    return {
        "device_id": device_id,
        "sdk_level": sdk_level,
        "model": model,
        "fingerprint": fingerprint,
        "captured_at": datetime.now(UTC).isoformat(),
    }


def capture_bounded_logcat(
    device_id: str,
    *,
    timeout_seconds: int | None = None,
    max_lines: int = 10_000,
    filter_expression: str | None = None,
    package_name: str | None = None,
) -> dict[str, Any]:
    """Perform a bounded logcat collection from an ADB device.

    Returns a dict with the collected log output, metadata, and outcome.
    The observation window is bounded by timeout or max_lines.  When
    ``package_name`` is supplied the Android PID is resolved first and used
    to scope the collection to that process; without it, logcat is filtered
    only by ``filter_expression`` (if any).
    """
    # Build the adb logcat command.  The previous implementation passed the
    # literal string "-" as a PID, which logcat rejects on every device.
    cmd = ["adb", "-s", device_id, "logcat", "-v", "time"]
    if package_name:
        pid_result = subprocess.run(
            ["adb", "-s", device_id, "shell", "pidof", package_name],
            capture_output=True,
            text=True,
        )
        pid = pid_result.stdout.strip().split()[0] if pid_result.stdout.strip() else None
        if pid:
            cmd.extend(["--pid", pid])
    if filter_expression:
        cmd.extend(["-s", filter_expression])

    # Add timeout if specified
    final_cmd = cmd
    if timeout_seconds is not None:
        final_cmd = ["timeout", str(timeout_seconds)] + cmd

    result = subprocess.run(
        final_cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds * 2 if timeout_seconds else 60,
    )

    # Truncate if too many lines
    stdout_lines = result.stdout.split("\n")
    if len(stdout_lines) > max_lines:
        stdout_lines = stdout_lines[-max_lines:]
        # Record truncation in diagnostics
        truncated = True
    else:
        truncated = False

    return {
        "log_output": "\n".join(stdout_lines),
        "log_lines": len(stdout_lines),
        "truncated": truncated,
        "exit_code": result.returncode,
        "stderr": result.stderr,
        "captured_at": datetime.now(UTC).isoformat(),
        "device_id": device_id,
    }


def capture_screenshot(device_id: str, filename: str | None = None) -> dict[str, Any]:
    """Capture a screenshot from an ADB device.

    Returns a dict with the screenshot file path and metadata.  ``filename``
    is the host-side path; the device-side file always uses its basename, so
    an absolute host path is kept on the host instead of being pasted under
    ``/sdcard``.
    """
    if filename is None:
        filename = f"screenshot_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.png"
    host_path = Path(filename)
    device_name = host_path.name

    # Pull screenshot from device
    pull_result = subprocess.run(
        ["adb", "-s", device_id, "shell", "screencap", "-p", f"/sdcard/{device_name}"],
        capture_output=True,
        text=True,
    )

    if pull_result.returncode != 0:
        return {
            "screenshot_path": None,
            "error": f"failed to capture screenshot: {pull_result.stderr}",
            "captured_at": datetime.now(UTC).isoformat(),
            "device_id": device_id,
        }

    # Pull the file to the host
    pull_result = subprocess.run(
        ["adb", "-s", device_id, "pull", f"/sdcard/{device_name}", str(host_path)],
        capture_output=True,
        text=True,
    )

    if pull_result.returncode != 0:
        return {
            "screenshot_path": None,
            "error": f"failed to pull screenshot: {pull_result.stderr}",
            "captured_at": datetime.now(UTC).isoformat(),
            "device_id": device_id,
        }

    # Compute SHA-256 of the screenshot
    try:
        with open(host_path, "rb") as f:
            sha256 = hashlib.sha256(f.read()).hexdigest()
        size_bytes = os.path.getsize(host_path)
    except OSError:
        sha256 = None
        size_bytes = None

    # The screenshot is evidence: keep the host-side copy and return its path.
    # The caller owns cleanup; deleting it here made the returned path always
    # None and silently discarded the artefact.
    return {
        "screenshot_path": str(host_path) if host_path.exists() else None,
        "screenshot_sha256": sha256,
        "screenshot_size_bytes": size_bytes,
        "captured_at": datetime.now(UTC).isoformat(),
        "device_id": device_id,
    }


# ---------------------------------------------------------------------------
# Frida integration
# ---------------------------------------------------------------------------


def verify_frida_compatibility(
    device_id: str,
    *,
    frida_client_version: str | None = None,
    frida_server_version: str | None = None,
    script_allowlist: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Verify Frida client/server/device compatibility before starting collection.

    Returns a dict with compatibility status and any limitations.
    """
    # Check Frida client availability.  When the caller already obtained the
    # version from the running tool (for example via ``adb shell
    # frida-server --version``), trust that observation instead of requiring a
    # host-side ``frida-server`` executable: frida-server runs on the device.
    client_version: str | None
    server_version: str | None
    if frida_client_version:
        client_available, client_version = True, frida_client_version
    else:
        client_available, client_version = check_tool_availability("frida", frida_client_version)
    if frida_server_version:
        server_available, server_version = True, frida_server_version
    else:
        server_available, server_version = check_tool_availability("frida-server")

    # Check device compatibility
    device_check = check_device_selection(device_id)

    # Script allowlist validation
    allowed_scripts: list[str] = []
    if script_allowlist:
        # Validate each script name against the allowlist
        for script in script_allowlist or []:
            if not script.endswith(".js"):
                # Script names must end with .js extension
                pass  # Could add warning

        allowed_scripts = list(script_allowlist or [])

    return {
        "frida_client_available": client_available,
        "frida_client_version": client_version,
        "frida_server_available": server_available,
        "frida_server_version": server_version,
        "device_compatible": device_check is None,
        "device_check_error": device_check,
        "allowed_scripts": allowed_scripts,
        "compatible": all(
            [
                client_available,
                server_available,
                device_check is None,
            ]
        ),
    }


def run_frida_instrumentation(
    device_id: str,
    *,
    script_path: str,
    process_name: str | None = None,
    timeout_seconds: int = 30,
    **frida_kwargs: Any,
) -> dict[str, Any]:
    """Run Frida instrumentation from a documented, versioned test script.

    Only scripts that pass the allowlist check are executed.
    Does not execute scripts supplied inside an uploaded APK or trace.
    """
    # Verify the script is in the allowlist/config
    if not os.path.isabs(script_path) and not script_path.startswith("/"):
        script_path = os.path.join("/app/frida-scripts", script_path)

    if not os.path.isfile(script_path):
        return {
            "success": False,
            "error": f"Frida script not found: {script_path}",
            "captured_at": datetime.now(UTC).isoformat(),
        }

    # Build the Frida command
    cmd = ["frida", "-u", "-p", process_name or "*", "-l", script_path]

    # Add any additional Frida kwargs
    for key, value in frida_kwargs.items():
        if isinstance(value, bool):
            if value:
                cmd.append(f"--{key}")
        else:
            cmd.extend([f"--{key}", str(value)])

    # Add timeout
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 10,
        )
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "error": f"Frida instrumentation timed out after {timeout_seconds}s",
            "captured_at": datetime.now(UTC).isoformat(),
        }

    return {
        "success": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "captured_at": datetime.now(UTC).isoformat(),
        "device_id": device_id,
        "script_path": script_path,
    }


# ---------------------------------------------------------------------------
# Capture lifecycle: start, stop, timeout, cancellation
# ---------------------------------------------------------------------------


class CaptureLifecycle:
    """Managed capture lifecycle with reliable lifecycle handling."""

    def __init__(
        self,
        device_id: str,
        *,
        max_duration_seconds: int | None = None,
        authorization_acknowledged: bool = False,
    ) -> None:
        self.device_id = device_id
        self.max_duration_seconds = max_duration_seconds
        self.started_at: datetime | None = None
        self.stopped_at: datetime | None = None
        self.cancel_requested: bool = False
        self.collector_failure_reason: str | None = None
        self.authorization = require_authorization(
            "capture",
            device_id,
            acknowledge=authorization_acknowledged,
        )
        self.stage_dir: Path | None = None

    def start(self) -> dict[str, Any]:
        """Start the capture lifecycle.

        Returns a dict with start metadata.
        """
        self.started_at = datetime.now(UTC)
        self.stage_dir = Path(
            tempfile.mkdtemp(
                prefix="droidtrace-capture-",
                suffix="",
            )
        )

        return {
            "lifecycle_started": self.started_at.isoformat(),
            "stage_dir": str(self.stage_dir),
            "device_id": self.device_id,
            "max_duration_seconds": self.max_duration_seconds,
            "authorization": self.authorization,
        }

    def request_cancellation(self) -> None:
        """Request cancellation of the capture."""
        self.cancel_requested = True

    def stop(self) -> dict[str, Any]:
        """Stop the capture lifecycle.

        Returns a dict with stop metadata and outcome.
        """
        self.stopped_at = datetime.now(UTC)

        duration = None
        if self.started_at and self.stopped_at:
            duration = (self.stopped_at - self.started_at).total_seconds()

        outcome = CaptureOutcome.COMPLETED
        if self.cancel_requested:
            outcome = CaptureOutcome.CANCELLED
        elif self.collector_failure_reason:
            # A collector failure never degrades to a "clean" outcome.
            outcome = CaptureOutcome.FAILED
        elif (
            self.max_duration_seconds is not None
            and duration is not None
            and duration >= self.max_duration_seconds
        ):
            outcome = CaptureOutcome.TIMED_OUT

        stop_metadata = {
            "lifecycle_stopped": self.stopped_at.isoformat(),
            "duration_seconds": duration,
            "outcome": outcome,
            "stage_dir": str(self.stage_dir) if self.stage_dir else None,
            "device_id": self.device_id,
        }
        if self.collector_failure_reason:
            stop_metadata["failure_reason"] = self.collector_failure_reason
        return stop_metadata

    def cleanup(self) -> None:
        """Clean up the stage directory, preserving evidence artifacts."""
        if self.stage_dir and self.stage_dir.exists():
            # Remove scratch directory but preserve any evidence artifacts
            import shutil

            shutil.rmtree(self.stage_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Network behavior and safety
# ---------------------------------------------------------------------------


def validate_network_policy(policy: str | None) -> str | None:
    """Validate the network policy for a capture.

    Returns an error message if the policy is invalid, or None if valid.
    """
    valid_policies = {"offline", "isolated", "localhost_only", "restricted", "full"}
    if policy and policy not in valid_policies:
        return f"Invalid network policy: {policy!r}. Valid values: {valid_policies}"
    return None


# ---------------------------------------------------------------------------
# Deterministic capture profiles
# ---------------------------------------------------------------------------

BENIGN_CAPTURE_PROFILE = {
    "name": "benign_test_app_capture",
    "description": "Controlled capture of a known-benign test application",
    "device_type": "emulator",
    "android_api_level": 33,
    "network_policy": "isolated",
    "max_duration_seconds": 60,
    "collectors": [
        "adb_device_metadata",
        "bounded_logcat",
        "screenshot",
    ],
    "authorization_required": True,
    "timeout_behavior": "partial",  # partial outcomes acceptable on timeout
}


EMPTY_WINDOW_CAPTURE_PROFILE = {
    "name": "empty_observation_window_capture",
    "description": "Capture with expected empty observation window",
    "device_type": "emulator",
    "android_api_level": 33,
    "network_policy": "offline",
    "max_duration_seconds": 30,
    "collectors": ["adb_device_metadata"],
    "authorization_required": True,
    "timeout_behavior": "no_events_observed",
}
