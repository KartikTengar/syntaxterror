from pydantic import RedisDsn, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret_file(path: str | None, fallback: str) -> str:
    """Resolve a secret from a *_FILE path (Docker secrets) or fall back."""
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return fallback


class WorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Worker identity
    WORKER_ID: str = "worker-1"
    WORKER_CONCURRENCY: int = 2

    # Redis Queue
    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str | None = None
    REDIS_PASSWORD_FILE: str | None = None
    REDIS_DB: int = 0
    #: Managed Redis providers (Upstash, most hosted caches) require TLS on the
    #: public endpoint. Local Compose Redis does not, so this is off by default.
    REDIS_TLS: bool = False

    @property
    def redis_url(self) -> RedisDsn:
        password = _read_secret_file(self.REDIS_PASSWORD_FILE, self.REDIS_PASSWORD or "")
        return RedisDsn.build(
            scheme="rediss" if self.REDIS_TLS else "redis",
            password=password,
            host=self.REDIS_HOST,
            port=self.REDIS_PORT,
            path=str(self.REDIS_DB),
        )

    # API callback for artifact store
    API_INTERNAL_URL: str = "http://api:8000"
    API_TIMEOUT: int = 30

    # Artifact Store
    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ACCESS_KEY: str = "minioadmin"
    MINIO_SECRET_KEY: str = "changeme"
    MINIO_ACCESS_KEY_FILE: str | None = None
    MINIO_SECRET_KEY_FILE: str | None = None
    MINIO_BUCKET: str = "droidtrace-artifacts"
    MINIO_SECURE: bool = False
    ARTIFACT_STORE_TYPE: str = "minio"
    LOCAL_ARTIFACT_PATH: str = "/var/lib/droidtrace/artifacts"

    # Resource limits (enforced by Docker, but worker respects them)
    JOB_TIMEOUT_SECONDS: int = 300
    MAX_MEMORY_MB: int = 2048
    MAX_CPU_SECONDS: int = 120

    # ---------------------------------------------------------------------
    # Job orchestration (Phase 03)
    # ---------------------------------------------------------------------
    # Shared secret for the API's internal worker interface. The interface is
    # closed when this is empty, so the worker fails loudly rather than
    # running unauthenticated.
    WORKER_API_TOKEN: str = ""
    WORKER_API_TOKEN_FILE: str | None = None

    # Execution lease. The worker renews it every JOB_HEARTBEAT_INTERVAL
    # seconds; the API reclaims a task whose lease is older than
    # JOB_LEASE_SECONDS. The lease must be comfortably longer than the
    # heartbeat interval, otherwise a healthy worker would lose its own task
    # to a slow API.
    JOB_LEASE_SECONDS: int = 60
    JOB_HEARTBEAT_INTERVAL: int = 15

    # A worker is reported as stale when it has been silent for this long.
    WORKER_STALE_AFTER_SECONDS: int = 90

    # Bounded capture of the tool's standard output and standard error.
    MAX_CAPTURE_BYTES: int = 1024 * 1024

    # The scratch directory each task runs in. It is created per task and
    # removed afterwards, on success, on failure and on timeout.
    ENGINE_SCRATCH_DIR: str = "/tmp/droidtrace-scratch"

    # The file the worker touches to prove it is alive. The container
    # healthcheck reads its age. This is a *local* liveness probe; the
    # distributed liveness (which the API reports) is the database heartbeat.
    WORKER_HEARTBEAT_FILE: str = "/tmp/droidtrace-scratch/worker-heartbeat"

    # The maximum number of bytes a raw output may occupy.
    MAX_RAW_OUTPUT_BYTES: int = 8 * 1024 * 1024

    # Poll interval when the queue has nothing to hand out.
    QUEUE_POLL_INTERVAL: float = 1.0

    # Engine versions (pinned for reproducibility)
    ANDROGUARD_VERSION: str = "3.3.5"
    APKID_VERSION: str = "2.1.3"
    QUARK_VERSION: str = "26.10.1"

    # The directory the worker image installs its engine programs into. A
    # request names an engine, never a path, so this is a fixed location.
    ENGINE_BIN_DIR: str = "/app/engines"

    # The Quark rule set, vendored into the worker image. The worker has no
    # network access at run time (ADR-007).
    QUARK_RULES_DIR: str = "/app/engines/quark-rules/rules"

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    @model_validator(mode="after")
    def _resolve_secret_files(self) -> "WorkerSettings":
        """Resolve Docker-secret *_FILE paths into the secret values."""
        self.MINIO_ACCESS_KEY = _read_secret_file(self.MINIO_ACCESS_KEY_FILE, self.MINIO_ACCESS_KEY)
        self.MINIO_SECRET_KEY = _read_secret_file(self.MINIO_SECRET_KEY_FILE, self.MINIO_SECRET_KEY)
        self.WORKER_API_TOKEN = _read_secret_file(self.WORKER_API_TOKEN_FILE, self.WORKER_API_TOKEN)
        if self.JOB_LEASE_SECONDS <= self.JOB_HEARTBEAT_INTERVAL:
            raise ValueError(
                "JOB_LEASE_SECONDS must be greater than JOB_HEARTBEAT_INTERVAL, otherwise a "
                "healthy worker loses its own task to a slow API."
            )
        return self


worker_settings = WorkerSettings()
