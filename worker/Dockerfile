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

COPY --from=ghcr.io/astral-sh/uv:latest@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff /uv /bin/uv

# Dependency layer (cached unless pyproject/lock changes)
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Application code + full sync (installs the project)
COPY src ./src
RUN uv sync --frozen --no-dev

# ---------------------------------------------------------------------------
# The engine programs
#
# The worker may only run programs from a fixed directory: a request names an
# engine, never a path. Every wrapper is mode 0555 and starts a real program.
# ---------------------------------------------------------------------------
RUN mkdir -p /app/engines \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.harness "$@"\n' \
       > /app/engines/droidtrace-harness \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.androguard_runner "$@"\n' \
       > /app/engines/droidtrace-androguard \
    && printf '#!/bin/sh\nexec /app/.venv/bin/apkid "$@"\n' \
       > /app/engines/apkid \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.dynamic_trace_runner "$@"\n' \
       > /app/engines/droidtrace-dynamic-trace \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.yara_runner "$@"\n' \
       > /app/engines/droidtrace-yara \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.static_runner "$@"\n' \
       > /app/engines/droidtrace-static \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.certificate_runner "$@"\n' \
       > /app/engines/droidtrace-certificates \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.sca_runner "$@"\n' \
       > /app/engines/droidtrace-sca \
    && printf '#!/bin/sh\nexec /app/.venv/bin/python -m droidtrace.engines.programs.phase07_runner "$@"\n' \
       > /app/engines/droidtrace-phase07 \
    && chmod 0555 /app/engines/droidtrace-harness /app/engines/droidtrace-androguard /app/engines/apkid /app/engines/droidtrace-dynamic-trace /app/engines/droidtrace-yara /app/engines/droidtrace-static /app/engines/droidtrace-certificates /app/engines/droidtrace-sca /app/engines/droidtrace-phase07

# ---------------------------------------------------------------------------
# Quark Engine runs in its own environment.
#
# The pinned Quark release requires a different Androguard release than the
# one the worker itself uses. Isolating it in a separate environment keeps
# the worker stable (ADR-011) instead of destabilising the main one.
# ---------------------------------------------------------------------------
RUN uv venv /app/engines/quark-venv --python 3.11 \
    && uv pip install --python /app/engines/quark-venv/bin/python "quark-engine==26.10.1" \
    && printf '#!/bin/sh\nexec /app/engines/quark-venv/bin/quark "$@"\n' \
       > /app/engines/quark \
    && chmod 0555 /app/engines/quark

# ---------------------------------------------------------------------------
# The Quark rule set is vendored into the image.
#
# The worker has no network access at run time (ADR-007), so the rules are
# fetched once, while the image is built, and pinned by their commit and by
# the digest of the archive. The build fails loudly if the upstream archive
# changes.
# ---------------------------------------------------------------------------
ARG QUARK_RULES_COMMIT=80c902f420cf0b7d70ef9e41a9095e445171d01e
ARG QUARK_RULES_SHA256=80f76e698e74bf144d1803cc833924d0e75edb6fff3d38b0f5b18e94bae99207
COPY scripts/fetch_quark_rules.py /tmp/fetch_quark_rules.py
RUN /app/.venv/bin/python /tmp/fetch_quark_rules.py \
        "$QUARK_RULES_COMMIT" "$QUARK_RULES_SHA256" /app/engines/quark-rules \
    && rm /tmp/fetch_quark_rules.py \
    && chmod -R a-w /app/engines/quark-rules

COPY health_server.py /app/health_server.py

# Wrapper script to run both health server and orchestrator. Created before
# dropping privileges: /app is root-owned and the runtime user cannot write it.
RUN printf '#!/bin/sh\npython /app/health_server.py &\nexec python -m droidtrace.orchestrator.main\n' > /app/start.sh \
    && chmod 0555 /app/start.sh

RUN useradd --create-home --shell /bin/bash appuser
# The scratch directory is the only place a task may write.
RUN mkdir -p /tmp/droidtrace-scratch \
    && chown -R appuser:appuser /tmp/droidtrace-scratch
USER appuser

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app/src" \
    HEALTH_PORT="8000" \
    WORKER_HEARTBEAT_FILE="/tmp/droidtrace-scratch/worker-heartbeat"

EXPOSE 8000

CMD ["/app/start.sh"]
