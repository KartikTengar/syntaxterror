"""Regression tests for configuration/DNS construction and secret resolution."""

from pathlib import Path
from urllib.parse import urlsplit

from droidtrace.core.config import Settings


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base: dict[str, object] = {
        "POSTGRES_USER": "droidtrace",
        "POSTGRES_PASSWORD": "pw",
        "POSTGRES_HOST": "postgres",
        "POSTGRES_PORT": 5432,
        "POSTGRES_DB": "droidtrace",
        "REDIS_HOST": "redis",
        "REDIS_PORT": 6379,
        "REDIS_DB": 0,
        "REDIS_PASSWORD": "redispw",
    }
    base.update(overrides)
    return Settings(**base)


def test_database_url_has_single_slash_before_db_name(tmp_path: Path) -> None:
    """Regression: `path=f"/{db}"` produced `...//db`, so asyncpg looked for a
    database literally named "/droidtrace" and startup failed."""
    settings = _settings(tmp_path)

    url = str(settings.database_url)
    parsed = urlsplit(url)

    assert parsed.scheme == "postgresql+asyncpg"
    assert parsed.path == "/droidtrace", f"malformed DSN path in {url}"
    assert parsed.hostname == "postgres"
    assert parsed.port == 5432
    assert url == "postgresql+asyncpg://droidtrace:pw@postgres:5432/droidtrace"


def test_redis_url_has_single_slash_before_db_number(tmp_path: Path) -> None:
    settings = _settings(tmp_path)

    url = str(settings.redis_url)
    parsed = urlsplit(url)

    assert parsed.path == "/0", f"malformed Redis DSN path in {url}"
    assert url == "redis://:redispw@redis:6379/0"


def test_redis_tls_uses_rediss_scheme(tmp_path: Path) -> None:
    """A managed Redis (Upstash) is TLS-only; a plain redis:// URL is refused."""
    settings = _settings(tmp_path, REDIS_TLS=True)

    url = str(settings.redis_url)

    assert url.startswith("rediss://")
    assert urlsplit(url).path == "/0"


def test_postgres_password_file_overrides_env(tmp_path: Path) -> None:
    secret = tmp_path / "pg_password"
    secret.write_text("from-secret-file\n", encoding="utf-8")

    settings = _settings(tmp_path, POSTGRES_PASSWORD_FILE=str(secret))

    assert "from-secret-file" in str(settings.database_url)
    assert "pw@" not in str(settings.database_url)


def test_minio_and_secret_key_files_are_resolved(tmp_path: Path) -> None:
    access = tmp_path / "minio_ak"
    secret = tmp_path / "minio_sk"
    app_secret = tmp_path / "app_secret"
    access.write_text("minioadmin\n", encoding="utf-8")
    secret.write_text("minio-secret\n", encoding="utf-8")
    app_secret.write_text("app-secret\n", encoding="utf-8")

    settings = _settings(
        tmp_path,
        MINIO_ACCESS_KEY_FILE=str(access),
        MINIO_SECRET_KEY_FILE=str(secret),
        SECRET_KEY_FILE=str(app_secret),
    )

    assert settings.MINIO_ACCESS_KEY == "minioadmin"
    assert settings.MINIO_SECRET_KEY == "minio-secret"
    assert settings.SECRET_KEY == "app-secret"


def test_missing_secret_file_falls_back_to_env(tmp_path: Path) -> None:
    settings = _settings(tmp_path, SECRET_KEY_FILE=str(tmp_path / "does-not-exist"))

    assert settings.SECRET_KEY == "dev-secret-key-change-in-production"
