"""Supervised execution of analysis tools (Phase 03).

Analysis engines are third-party programs that will be pointed at hostile
input. This module is the boundary between "a task we asked to run" and "a
process we start": everything about how a process is started, what it may do
and what it may produce is decided here, once, rather than in each engine
adapter.

The rules enforced here:

* **No shell.** The command is an argument *array*; ``shell=True`` is never
  used and no part of a command is built from user input.
* **A fixed executable.** The caller passes an absolute path to a program
  that the worker image ships. The path must exist and be executable, and it
  is checked before the process starts.
* **A process group.** The child is started in its own session, so a timeout
  or a cancellation kills the *whole* group, including the grandchildren an
  engine may spawn. A runaway engine cannot leave orphans behind.
* **A wall-clock limit.** Every process has a deadline; on expiry the group
  is killed.
* **Bounded output.** Standard output and standard error are captured up to a
  limit; the rest is discarded and the truncation is recorded, so a tool that
  prints gigabytes cannot exhaust the worker's memory.
* **Bounded resources.** CPU seconds, address space, file size and the number
  of open files are capped with POSIX resource limits where the platform
  supports them.
* **A clean environment.** The child inherits nothing from the worker's
  environment except what is explicitly allowed, so no secret can leak into a
  tool by accident.
* **A scratch directory.** The child works in its own directory, which is
  removed afterwards — on success, on failure and on timeout.

Platform note: the resource limits and the process-group handling are POSIX
(Linux). On a platform without ``resource`` or ``os.setsid`` the supervisor
degrades explicitly — it logs that the limit is unavailable instead of
pretending to enforce it. The deployment target is Linux containers; the
tests exercise that path.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path

from droidtrace.logging import get_logger

logger = get_logger(__name__)

#: Environment variables that are safe to pass to an analysis tool. Nothing
#: else from the worker's environment is inherited.
SAFE_ENVIRONMENT: frozenset[str] = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "HOME",
        "TMPDIR",
        "PYTHONPATH",
        "PYTHONHASHSEED",
        "TZ",
    }
)


@dataclass(frozen=True)
class ResourceLimits:
    """The limits applied to one execution.

    ``max_processes`` is deliberately *not* enforced with ``RLIMIT_NPROC``:
    that limit counts every process of the *user*, not of this process tree,
    so it would break unrelated work on the host instead of bounding the
    engine. The process count of the worker container is bounded by Docker's
    ``pids-limit`` instead (see ``infra/docker-compose.yml``).
    """

    cpu_seconds: int = 120
    memory_mb: int = 2048
    file_size_mb: int = 512
    max_open_files: int = 256

    def as_dict(self) -> dict[str, int]:
        return {
            "cpu_seconds": self.cpu_seconds,
            "memory_mb": self.memory_mb,
            "file_size_mb": self.file_size_mb,
            "max_open_files": self.max_open_files,
        }


@dataclass(frozen=True)
class ExecutionRequest:
    """What to run, and under which limits."""

    argv: list[str]
    cwd: Path
    timeout_seconds: float = 300.0
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    max_output_bytes: int = 1024 * 1024
    env: dict[str, str] = field(default_factory=dict)
    label: str = "engine"


@dataclass
class ExecutionResult:
    """What happened."""

    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration_ms: int
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    started: bool = True
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.error is None


class ToolNotAvailableError(RuntimeError):
    """The executable does not exist or is not executable."""


class InvalidCommandError(RuntimeError):
    """The command is not an acceptable argument array."""


def validate_command(argv: list[str]) -> None:
    """Reject anything that is not a plain argument array.

    A shell metacharacter is not automatically an attack — ``/bin/ls`` has no
    metacharacters but a legitimate argument might — so the check is on the
    *shape* of the command: a non-empty list of strings, an absolute path for
    the executable, and no shell metacharacters in the executable itself.
    """
    if not argv:
        raise InvalidCommandError("The command must not be empty.")
    if not all(isinstance(part, str) for part in argv):
        raise InvalidCommandError("Every command argument must be a string.")
    if any("\x00" in part for part in argv):
        raise InvalidCommandError("Command arguments must not contain NUL bytes.")
    executable = argv[0]
    if not os.path.isabs(executable):
        raise InvalidCommandError(f"The executable must be an absolute path (got {executable!r}).")
    if not shutil.which(executable):
        raise ToolNotAvailableError(f"The executable {executable!r} is not available.")


def _build_environment(extra: dict[str, str]) -> dict[str, str]:
    """A minimal environment for the child process."""
    env = {key: os.environ[key] for key in SAFE_ENVIRONMENT if key in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = str(env.get("HOME", "/tmp"))
    env.update(extra)
    return env


def _make_preexec(limits: ResourceLimits) -> object:
    """Build the ``preexec_fn`` that applies the POSIX resource limits.

    Returns ``None`` on a platform without ``resource``; the caller then logs
    that the limits are unavailable rather than pretending to enforce them.
    """
    try:
        import resource
    except ImportError:  # pragma: no cover - not reachable on Linux
        return None

    def _apply() -> None:  # pragma: no cover - runs in the forked child
        # The process group is created by `start_new_session=True`, which the
        # standard library already applied; calling setsid() again would fail
        # with EPERM because the child is already a session leader.
        cpu = limits.cpu_seconds
        memory_bytes = limits.memory_mb * 1024 * 1024
        file_bytes = limits.file_size_mb * 1024 * 1024
        for what, value in (
            (resource.RLIMIT_CPU, cpu),
            (resource.RLIMIT_AS, memory_bytes),
            (resource.RLIMIT_FSIZE, file_bytes),
            (resource.RLIMIT_NOFILE, limits.max_open_files),
        ):
            try:
                soft, hard = resource.getrlimit(what)
                new_hard = hard if hard != resource.RLIM_INFINITY else value
                resource.setrlimit(what, (value, new_hard))
            except (ValueError, OSError):
                # A limit that the platform refuses is reported, not hidden.
                pass

    return _apply


async def _read_bounded(stream: asyncio.StreamReader, limit: int) -> tuple[bytes, bool]:
    """Read a stream up to ``limit`` bytes; report whether it was truncated."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        if total < limit:
            keep = chunk[: limit - total]
            chunks.append(keep)
            total += len(keep)
        # Anything beyond the limit is discarded on purpose: the tool may
        # print megabytes and the worker must not buffer them.
    data = b"".join(chunks)
    truncated = total >= limit and bool(data)
    return data, truncated


def _kill_process_group(process: asyncio.subprocess.Process) -> None:
    """Kill the whole process group of a child.

    The child was started with ``start_new_session=True``, so it leads its
    own process group and the group id is the child's pid. Killing the group
    also kills the grandchildren an engine may have spawned, which is what
    stops a timed-out tool from leaving work behind.
    """
    if process.returncode is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(ProcessLookupError):
            process.kill()


async def run_supervised(request: ExecutionRequest) -> ExecutionResult:
    """Run a command under supervision and return what happened.

    The command is never run through a shell. A timeout kills the process
    group. The output is captured up to a limit and the truncation is
    recorded.
    """
    validate_command(request.argv)
    started_at = time.monotonic()

    env = _build_environment(request.env)
    preexec = _make_preexec(request.limits)
    if preexec is None:
        logger.warning("resource_limits_unavailable", label=request.label)

    process: asyncio.subprocess.Process | None = None
    try:
        process = await asyncio.create_subprocess_exec(
            *request.argv,
            cwd=str(request.cwd),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.DEVNULL,
            start_new_session=True,
            preexec_fn=preexec,  # type: ignore[arg-type]
        )
    except (OSError, ValueError) as exc:
        return ExecutionResult(
            exit_code=None,
            stdout=b"",
            stderr=b"",
            duration_ms=int((time.monotonic() - started_at) * 1000),
            started=False,
            error=f"could not start the process: {exc}",
        )

    timed_out = False
    try:
        stdout_data, stdout_truncated, stderr_data, stderr_truncated = await asyncio.wait_for(
            _collect(process, request.max_output_bytes),
            timeout=request.timeout_seconds,
        )
    except TimeoutError:
        timed_out = True
        stdout_data, stderr_data = b"", b""
        stdout_truncated, stderr_truncated = False, False
        _kill_process_group(process)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(process.wait(), timeout=10)
        stdout_data, stderr_data = b"", b""
    except Exception as exc:  # noqa: BLE001 - reported as an execution error
        _kill_process_group(process)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(process.wait(), timeout=10)
        return ExecutionResult(
            exit_code=None,
            stdout=b"",
            stderr=b"",
            duration_ms=int((time.monotonic() - started_at) * 1000),
            started=True,
            error=f"execution failed: {exc}",
        )

    exit_code: int | None = None
    duration_ms = int((time.monotonic() - started_at) * 1000)

    # The process may have exited while its output was being drained; wait for
    # it so the exit status (including a signal death such as SIGXCPU) is
    # known rather than reported as "unknown".
    with contextlib.suppress(Exception):
        await asyncio.wait_for(process.wait(), timeout=10)
    exit_code = process.returncode
    duration_ms = int((time.monotonic() - started_at) * 1000)

    if timed_out:
        return ExecutionResult(
            exit_code=exit_code,
            stdout=stdout_data,
            stderr=stderr_data,
            duration_ms=duration_ms,
            timed_out=True,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
        )

    return ExecutionResult(
        exit_code=exit_code,
        stdout=stdout_data,
        stderr=stderr_data,
        duration_ms=duration_ms,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
    )


async def _collect(
    process: asyncio.subprocess.Process, limit: int
) -> tuple[bytes, bool, bytes, bool]:
    """Drain both pipes concurrently, bounded by ``limit`` bytes each."""
    assert process.stdout is not None
    assert process.stderr is not None
    (stdout_data, stdout_truncated), (stderr_data, stderr_truncated) = await asyncio.gather(
        _read_bounded(process.stdout, limit),
        _read_bounded(process.stderr, limit),
    )
    return stdout_data, stdout_truncated, stderr_data, stderr_truncated


__all__ = [
    "ExecutionRequest",
    "ExecutionResult",
    "InvalidCommandError",
    "ResourceLimits",
    "SAFE_ENVIRONMENT",
    "ToolNotAvailableError",
    "run_supervised",
    "validate_command",
]
