FROM python:3.11-slim@sha256:b7a9e5f6a93d6d4a31f129bbd4bdee69efccb6ded0fb230d78aafaf37af98377 AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff /uv /bin/uv

# Dependency layer (cached unless pyproject/lock changes)
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Application code + full sync (installs the project)
COPY src ./src
RUN uv sync --frozen --no-dev

# Alembic configuration: the container applies the schema on start.
COPY alembic.ini ./alembic.ini
COPY alembic ./alembic
COPY scripts ./scripts

# Create non-root user
RUN useradd --create-home --shell /bin/bash appuser

# Data directories are owned by the runtime user. A named volume mounted here
# inherits this ownership when Docker initialises it, so the API can write
# backups without running as root.
RUN mkdir -p /var/lib/droidtrace/artifacts /var/lib/droidtrace/backups \
    && chown -R appuser:appuser /var/lib/droidtrace
USER appuser

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app/src"

EXPOSE 8000

# The entrypoint applies the database schema (Alembic is the sole schema
# authority) before the server starts.
COPY --chown=appuser:appuser docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["python", "-m", "uvicorn", "droidtrace.main:app", "--host", "0.0.0.0", "--port", "8000"]