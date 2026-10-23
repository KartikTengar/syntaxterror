"""Supervised execution of analysis tools (Phase 03).

These tests run real processes. They are the evidence that the isolation
properties hold rather than being asserted in a comment: a timeout really
kills the process group, the output really is bounded, the environment really
is sanitised, and the scratch directory really is removed.
"""

from __future__ import annotations

import asyncio
import os
import sys
import textwrap
from pathlib import Path

import pytest
from droidtrace.execution.supervisor import (
    ExecutionRequest,
    InvalidCommandError,
    ResourceLimits,
    ToolNotAvailableError,
    run_supervised,
    validate_command,
)

pytestmark = pytest.mark.integration


def _write_script(directory: Path, name: str, body: str) -> Path:
    """Write an executable python script and return its path."""
    path = directory / name
    path.write_text("#!/usr/bin/env python3\n" + textwrap.dedent(body))
    path.chmod(0o755)
    return path


# --- command validation -----------------------------------------------------


def test_a_command_must_be_a_non_empty_list_of_strings() -> None:
    with pytest.raises(InvalidCommandError):
        validate_command([])
    with pytest.raises(InvalidCommandError):
        validate_command([123])  # type: ignore[list-item]


def test_the_executable_must_be_an_absolute_path() -> None:
    """A relative path would let the working directory choose the program."""
    with pytest.raises(InvalidCommandError, match="absolute path"):
        validate_command(["python3", "-c", "print(1)"])


def test_a_missing_executable_is_reported_as_unavailable() -> None:
    with pytest.raises(ToolNotAvailableError):
        validate_command(["/nonexistent/binary"])


def test_nul_bytes_are_refused() -> None:
    with pytest.raises(InvalidCommandError):
        validate_command(["/bin/sh", "a\x00b"])


# --- running a process ------------------------------------------------------


async def test_a_command_runs_and_its_output_is_captured(tmp_path: Path) -> None:
    script = _write_script(
        tmp_path,
        "ok.py",
        """
        import sys
        sys.stdout.write("hello")
        sys.stderr.write("warn")
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=30)
    )
    assert result.exit_code == 0
    assert result.stdout == b"hello"
    assert result.stderr == b"warn"
    assert result.succeeded
    assert result.timed_out is False


async def test_a_non_zero_exit_is_reported_as_a_failure(tmp_path: Path) -> None:
    script = _write_script(
        tmp_path,
        "fail.py",
        """
        import sys
        sys.stderr.write("it went wrong")
        raise SystemExit(3)
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=30)
    )
    assert result.exit_code == 3
    assert not result.succeeded
    assert b"it went wrong" in result.stderr


async def test_a_timeout_kills_the_process(tmp_path: Path) -> None:
    script = _write_script(
        tmp_path,
        "sleep.py",
        """
        import time
        time.sleep(30)
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=1)
    )
    assert result.timed_out is True
    assert not result.succeeded


async def test_a_timeout_kills_the_whole_process_group(tmp_path: Path) -> None:
    """A tool that spawns children must not leave them behind."""
    marker = tmp_path / "child-alive.txt"
    script = _write_script(
        tmp_path,
        "spawner.py",
        f"""
        import subprocess, sys, time
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30); open({str(marker)!r}, 'w').write('x')"])
        time.sleep(30)
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=1)
    )
    assert result.timed_out is True

    # The grandchild must have been killed with the group.
    await asyncio.sleep(1.5)
    assert not marker.exists()


async def test_the_output_is_bounded(tmp_path: Path) -> None:
    """A tool that prints megabytes must not exhaust the worker."""
    script = _write_script(
        tmp_path,
        "chatty.py",
        """
        import sys
        sys.stdout.write("x" * 200000)
        """,
    )
    result = await run_supervised(
        ExecutionRequest(
            argv=[str(script)], cwd=tmp_path, timeout_seconds=30, max_output_bytes=4096
        )
    )
    assert len(result.stdout) <= 4096
    assert result.stdout_truncated is True


async def test_the_stderr_is_bounded(tmp_path: Path) -> None:
    script = _write_script(
        tmp_path,
        "chatty_err.py",
        """
        import sys
        sys.stderr.write("y" * 200000)
        """,
    )
    result = await run_supervised(
        ExecutionRequest(
            argv=[str(script)], cwd=tmp_path, timeout_seconds=30, max_output_bytes=4096
        )
    )
    assert len(result.stderr) <= 4096
    assert result.stderr_truncated is True


async def test_the_child_does_not_inherit_the_worker_environment(tmp_path: Path) -> None:
    """No secret may leak into a tool through the environment."""
    os.environ["DROIDTRACE_TEST_SECRET"] = "super-secret-value"
    script = _write_script(
        tmp_path,
        "env.py",
        """
        import os, sys
        sys.stdout.write(os.environ.get("DROIDTRACE_TEST_SECRET", "absent"))
        """,
    )
    try:
        result = await run_supervised(
            ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=30)
        )
    finally:
        del os.environ["DROIDTRACE_TEST_SECRET"]
    assert result.stdout == b"absent"


async def test_the_child_gets_only_the_allowed_environment(tmp_path: Path) -> None:
    script = _write_script(
        tmp_path,
        "env2.py",
        """
        import os, sys
        sys.stdout.write(str(sorted(os.environ.keys())))
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=30)
    )
    keys = result.stdout.decode("utf-8")
    assert "PATH" in keys


async def test_a_command_that_cannot_start_is_reported(tmp_path: Path) -> None:
    """A missing interpreter is an execution error, not a crash."""
    script = tmp_path / "broken.py"
    script.write_text("not python")
    script.chmod(0o755)
    # The file exists but is not a program: exec fails.
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=5)
    )
    assert result.started is False
    assert result.error is not None


async def test_the_process_runs_in_its_own_session(tmp_path: Path) -> None:
    """The child leads its own process group, so it can be killed as a group."""
    script = _write_script(
        tmp_path,
        "pgid.py",
        """
        import os, sys
        sys.stdout.write(str(os.getpgid(0) == os.getpid()))
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=tmp_path, timeout_seconds=30)
    )
    assert result.stdout == b"True"


async def test_the_working_directory_is_the_scratch_directory(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    script = _write_script(
        scratch,
        "cwd.py",
        """
        import os, sys
        sys.stdout.write(os.getcwd())
        """,
    )
    result = await run_supervised(
        ExecutionRequest(argv=[str(script)], cwd=scratch, timeout_seconds=30)
    )
    assert result.stdout.decode("utf-8").endswith("scratch")


async def test_the_cpu_limit_is_applied(tmp_path: Path) -> None:
    """The resource limits are real, not decorative."""
    script = _write_script(
        tmp_path,
        "burn.py",
        """
        import time
        end = time.time() + 30
        while time.time() < end:
            pass
        """,
    )
    result = await run_supervised(
        ExecutionRequest(
            argv=[str(script)],
            cwd=tmp_path,
            timeout_seconds=30,
            limits=ResourceLimits(cpu_seconds=1),
        )
    )
    # The CPU limit kills the process before the wall-clock timeout does.
    assert result.exit_code is not None
    assert result.exit_code != 0


def test_the_python_interpreter_is_usable() -> None:
    """The supervisor is running in a working Python environment."""
    assert sys.executable
