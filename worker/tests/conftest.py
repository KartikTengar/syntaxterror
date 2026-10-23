"""Shared fixtures of the worker tests.

The tests use the *real* engines whenever the environment provides them, and
the captured reports of those engines as fixtures. The synthetic APKs are
generated, never downloaded (AGENTS.md 2.2 and 3.3).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

#: The root of the repository.
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

#: The shared fixture package (the synthetic APK builders).
_FIXTURE_ROOT = REPOSITORY_ROOT / "tests"
if str(_FIXTURE_ROOT) not in sys.path:
    sys.path.insert(0, str(_FIXTURE_ROOT))

#: The captured reports of the real engines.
FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "engine_outputs"


def _worker_venv_bin(name: str) -> Path | None:
    """A program of the worker's own virtual environment."""
    candidate = REPOSITORY_ROOT / "worker" / ".venv" / "bin" / name
    return candidate if candidate.exists() else None


def _which(name: str) -> str | None:
    """A program on the PATH."""
    return shutil.which(name)


def androguard_runner() -> list[str]:
    """The command that starts the real Androguard runner program."""
    python = _worker_venv_bin("python") or Path(sys.executable)
    return [str(python), "-m", "droidtrace.engines.programs.androguard_runner"]


def apkid_executable() -> str | None:
    """The real APKiD program, when the environment provides it."""
    return (
        os.environ.get("DROIDTRACE_APKID_EXECUTABLE")
        or str(_worker_venv_bin("apkid") or _which("apkid") or "")
        or None
    )


def quark_executable() -> str | None:
    """The real Quark program, when the environment provides it."""
    return (
        os.environ.get("DROIDTRACE_QUARK_EXECUTABLE")
        or str(_worker_venv_bin("quark") or _which("quark") or "")
        or None
    )


def quark_rules_directory() -> Path | None:
    """The Quark rule set, when the environment provides it."""
    candidate = os.environ.get("DROIDTRACE_QUARK_RULES_DIR")
    if candidate:
        path = Path(candidate)
        return path if path.is_dir() else None
    for path in (
        REPOSITORY_ROOT / "worker" / "engines" / "quark-rules" / "rules",
        Path("/app/engines/quark-rules/rules"),
    ):
        if path.is_dir():
            return path
    return None


def fixture(name: str) -> bytes:
    """The bytes of a captured engine report."""
    path = FIXTURE_ROOT / name
    if not path.exists():
        raise FileNotFoundError(f"the fixture {name} does not exist")
    return path.read_bytes()


@pytest.fixture
def insecure_apk(tmp_path: Path) -> Path:
    """A synthetic, purpose-built insecure application."""
    from droidtrace_fixtures.apk import insecure_test_apk

    path = tmp_path / "insecure.apk"
    path.write_bytes(insecure_test_apk())
    return path


@pytest.fixture
def benign_apk(tmp_path: Path) -> Path:
    """A synthetic benign application."""
    from droidtrace_fixtures.apk import benign_apk as build_benign

    path = tmp_path / "benign.apk"
    path.write_bytes(build_benign())
    return path


@pytest.fixture
def not_an_apk(tmp_path: Path) -> Path:
    """A file that is not an Android package."""
    path = tmp_path / "notes.txt"
    path.write_bytes(b"this is not an Android package")
    return path


@pytest.fixture(scope="session")
def apkid_program() -> str:
    """The real APKiD program, or a skip."""
    executable = apkid_executable()
    if not executable:
        pytest.skip("APKiD is not installed in this environment")
    return executable


@pytest.fixture(scope="session")
def quark_program() -> str:
    """The real Quark program, or a skip."""
    executable = quark_executable()
    if not executable:
        pytest.skip("Quark Engine is not installed in this environment")
    return executable


@pytest.fixture(scope="session")
def quark_rules() -> Path:
    """The Quark rule set, or a skip."""
    directory = quark_rules_directory()
    if directory is None:
        pytest.skip("the Quark rule set is not present in this environment")
    return directory


@pytest.fixture(scope="session")
def androguard_available() -> None:
    """The real Androguard library, or a skip."""
    python = _worker_venv_bin("python") or Path(sys.executable)
    result = subprocess.run(
        [str(python), "-c", "import androguard; print(androguard.__version__)"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip("Androguard is not installed in this environment")
