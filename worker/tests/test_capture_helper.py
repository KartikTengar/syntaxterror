"""Focused regression tests for the Phase 08 live-capture helper.

These cover the defects found while running the helper against a real
emulator: logcat was invoked with a literal ``-`` PID, the screenshot was
deleted before its path was returned, and an explicitly observed frida-server
version was ignored unless a host-side executable existed.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

from droidtrace import capture_helper


def test_bounded_logcat_uses_resolved_pid(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):  # noqa: ANN001, ANN003
        calls.append(list(command))
        if "pidof" in command:
            return SimpleNamespace(returncode=0, stdout="4242\n", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout="10-26 13:00:00.000 I/DroidTraceLive( 4242): hello\n",
            stderr="",
        )

    monkeypatch.setattr(capture_helper.subprocess, "run", fake_run)
    result = capture_helper.capture_bounded_logcat(
        "emulator-5554",
        timeout_seconds=1,
        package_name="com.droidtrace.livetest",
    )

    assert result["exit_code"] == 0
    assert "hello" in result["log_output"]
    logcat = next(command for command in calls if "logcat" in command)
    assert "--pid" in logcat
    assert logcat[logcat.index("--pid") + 1] == "4242"
    assert "-" not in logcat


def test_bounded_logcat_without_package_has_no_dash_pid(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):  # noqa: ANN001, ANN003
        calls.append(list(command))
        return SimpleNamespace(returncode=0, stdout="line\n", stderr="")

    monkeypatch.setattr(capture_helper.subprocess, "run", fake_run)
    capture_helper.capture_bounded_logcat("emulator-5554", filter_expression="DroidTraceLive")

    logcat = next(command for command in calls if "logcat" in command)
    assert "--pid" not in logcat
    assert "-" not in logcat
    assert logcat[-2:] == ["-s", "DroidTraceLive"]


def test_screenshot_keeps_the_evidence_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    def fake_run(command, **kwargs):  # noqa: ANN001, ANN003
        if "pull" in command:
            Path(command[-1]).write_bytes(b"\x89PNG\r\n\x1a\nlive")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(capture_helper.subprocess, "run", fake_run)
    result = capture_helper.capture_screenshot("emulator-5554", "capture.png")

    target = tmp_path / "capture.png"
    assert result["screenshot_path"] == "capture.png"
    assert target.read_bytes() == b"\x89PNG\r\n\x1a\nlive"
    assert result["screenshot_sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert result["screenshot_size_bytes"] == target.stat().st_size


def test_explicit_frida_versions_do_not_require_host_server(monkeypatch):
    def fail_if_called(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("check_tool_availability should not be called")

    monkeypatch.setattr(capture_helper, "check_tool_availability", fail_if_called)
    monkeypatch.setattr(capture_helper, "check_device_selection", lambda *args, **kwargs: None)

    result = capture_helper.verify_frida_compatibility(
        "emulator-5554",
        frida_client_version="17.24.3",
        frida_server_version="17.24.3",
    )

    assert result["compatible"] is True
    assert result["frida_client_available"] is True
    assert result["frida_server_available"] is True
    assert result["frida_client_version"] == "17.24.3"
    assert result["frida_server_version"] == "17.24.3"


def test_screenshot_absolute_host_path_uses_basename_on_device(monkeypatch, tmp_path):
    commands: list[list[str]] = []

    def fake_run(command, **kwargs):  # noqa: ANN001, ANN003
        commands.append(list(command))
        if "pull" in command:
            Path(command[-1]).write_bytes(b"\x89PNG\r\n\x1a\nabsolute")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(capture_helper.subprocess, "run", fake_run)
    target = tmp_path / "nested" / "live.png"
    target.parent.mkdir()
    result = capture_helper.capture_screenshot("emulator-5554", str(target))

    screencap = next(command for command in commands if "screencap" in command)
    assert screencap[-1] == "/sdcard/live.png"
    assert result["screenshot_path"] == str(target)
    assert result["screenshot_sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
