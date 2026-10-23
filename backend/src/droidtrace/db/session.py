from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from droidtrace.core.config import get_settings

settings = get_settings()

engine = create_async_engine(
    str(settings.database_url),
    # SQL echo installs its own handler, which both bypasses our level-based noise
    # suppression and double-logs every statement. Require LOG_LEVEL=DEBUG explicitly
    # instead of tying it to the broader DEBUG flag.
    echo=settings.DEBUG and settings.LOG_LEVEL.upper() == "DEBUG",
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
)

async_session_maker = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with async_session_maker() as session:
        try:
            yield session
        finally:
            await session.close()


async def check_db_connection() -> None:
    """Verify the database is reachable.

    Schema is owned by Alembic: the API never creates, alters or drops tables.
    Failing fast here surfaces an unmigrated database at startup instead of on
    the first request.
    """
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))


async def close_db() -> None:
    await engine.dispose()
