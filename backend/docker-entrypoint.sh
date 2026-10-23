#!/bin/sh
# Container entrypoint for the DroidTrace API.
#
# Alembic is the sole schema authority (Phase 02): the API never creates or
# alters tables itself. The container therefore brings the schema up to the
# revision that matches the code it ships, before the server starts serving.
#
# `alembic upgrade head` is idempotent, so restarting a container is safe.
set -eu

cd /app

echo "applying database migrations (serialised with a PostgreSQL advisory lock)"
python scripts/migrate.py

exec "$@"
