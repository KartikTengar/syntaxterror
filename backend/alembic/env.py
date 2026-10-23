from __future__ import with_statement

import sys
import os
from logging.config import fileConfig
from pathlib import Path

# Migrations usually run inside the compose network. When run from the host,
# fall back to the repo's compose secret if it exists so the path stays
# portable across checkouts (no machine-specific absolute paths).
_default_secret = (
    Path(__file__).resolve().parents[2] / "infra" / "secrets" / "postgres_password.txt"
)
if _default_secret.exists():
    os.environ.setdefault("POSTGRES_PASSWORD_FILE", str(_default_secret))

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

# Add the backend src to path so we can import droidtrace
sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from droidtrace.core.config import get_settings
from droidtrace.db.models import Base

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# add your model's MetaData object here
# for 'autogenerate' support
target_metadata = Base.metadata

# other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def get_database_url() -> str:
    """Database URL for migrations, taken from application settings.

    No implicit host rewriting: inside the compose network the database is
    reachable as `postgres`; running migrations from the host requires
    POSTGRES_HOST/PORT to address the published port (see
    infra/docker-compose.override.yml.example).
    """
    settings = get_settings()
    return str(settings.database_url)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Run migrations using async engine."""
    connectable = create_async_engine(
        get_database_url(),
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def do_run_migrations(connection: Connection) -> None:
    """Run migrations with a synchronous connection."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
        render_as_batch=False,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    import asyncio

    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()