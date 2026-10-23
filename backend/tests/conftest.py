"""Test configuration and fixtures."""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Environment must be configured before application modules are imported.
_ARTIFACT_ROOT = tempfile.mkdtemp(prefix="droidtrace-test-artifacts-")
_BACKEND_DIR = Path(__file__).resolve().parents[1]

os.environ["ARTIFACT_STORE_TYPE"] = "local"
os.environ["LOCAL_ARTIFACT_PATH"] = _ARTIFACT_ROOT
os.environ.setdefault("POSTGRES_HOST", "localhost")
os.environ.setdefault("POSTGRES_PORT", "5432")
os.environ.setdefault("POSTGRES_USER", "droidtrace")
os.environ.setdefault("POSTGRES_PASSWORD", "droidtrace123")
os.environ["POSTGRES_DB"] = "droidtrace_test"
os.environ.setdefault("REDIS_HOST", "localhost")
os.environ.setdefault("REDIS_PORT", "6379")
os.environ.setdefault("REDIS_DB", "0")

import pytest  # noqa: E402
from droidtrace.artifact_store.factory import reset_artifact_store  # noqa: E402
from droidtrace.db.session import async_session_maker, close_db  # noqa: E402
from droidtrace.main import app  # noqa: E402
from droidtrace.services.rate_limit import LIMITER  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

_TABLES = (
    "cases, artifacts, analysis_runs, engine_runs, audit_events, "
    "engine_run_attempts, job_state_transitions, worker_heartbeats, "
    "findings, finding_groups, finding_group_members, engine_run_reports, "
    "normalization_runs, graph_snapshots, graph_nodes, graph_edges, "
    "apk_comparisons, reports, ai_briefs, intel_snapshots, intel_indicators, "
    "intel_provider_configs, intel_provider_queries, intel_provider_cache, "
    "yara_packs, data_tombstones"
)


@pytest.fixture(scope="session", autouse=True)
def provision_test_schema():
    """Apply Alembic migrations to the isolated test database once per session."""
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=_BACKEND_DIR,
        env={**os.environ},
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(
            "alembic upgrade head failed for the test database:\n"
            f"{result.stdout}\n{result.stderr}"
        )
    return result


@pytest.fixture(autouse=True)
async def cleanup():
    """Reset process-global state around each test."""
    reset_artifact_store()
    LIMITER.reset()
    yield
    await close_db()
    reset_artifact_store()
    LIMITER.reset()


@pytest.fixture(autouse=True)
async def isolate_state():
    """Leave no state behind so tests stay independent and deterministic.

    The audit trail deliberately outlives the rows it describes, so a test that
    deletes a case would otherwise leave audit rows behind for the next test.
    The artifact root is emptied for the same reason.
    """
    yield

    shutil.rmtree(_ARTIFACT_ROOT, ignore_errors=True)
    os.makedirs(_ARTIFACT_ROOT, exist_ok=True)

    async with async_session_maker() as session:
        # The audit trail and the disposition history are append-only at
        # the database level, so the harness cannot truncate them. It acts
        # here as the *database owner* — the position an operator has —
        # and switches the guard off for the cleanup only. This is the
        # same escape the guarantee is stated against: the application
        # cannot alter its own history through its own code, and an
        # operator with the credentials can. The switch is inside the
        # transaction, so a failure rolls it back with the cleanup.
        await session.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
        await session.execute(text("ALTER TABLE finding_dispositions DISABLE TRIGGER USER"))
        await session.execute(text(f"TRUNCATE {_TABLES} RESTART IDENTITY CASCADE"))
        # The guard goes back on before the commit, so a test never runs
        # with the append-only guarantee switched off.
        await session.execute(text("ALTER TABLE audit_events ENABLE TRIGGER USER"))
        await session.execute(text("ALTER TABLE finding_dispositions ENABLE TRIGGER USER"))
        await session.commit()


@pytest.fixture
async def client():
    """Create test client."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
async def db():
    """A database session against the isolated test database."""
    async with async_session_maker() as session:
        yield session
