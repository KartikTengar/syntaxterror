from pydantic import PostgresDsn, RedisDsn, model_validator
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


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "DroidTrace API"
    APP_VERSION: str = "0.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_PREFIX: str = "/api/v1"

    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # Database
    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "droidtrace"
    POSTGRES_PASSWORD: str = "changeme"
    POSTGRES_DB: str = "droidtrace"
    POSTGRES_PASSWORD_FILE: str | None = None

    @property
    def database_url(self) -> PostgresDsn:
        return PostgresDsn.build(
            scheme="postgresql+asyncpg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            path=self.POSTGRES_DB,
        )

    # Redis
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
            username=None,
            password=password,
            host=self.REDIS_HOST,
            port=self.REDIS_PORT,
            path=str(self.REDIS_DB),
        )

    # MinIO / Artifact Store
    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ACCESS_KEY: str = "minioadmin"
    MINIO_SECRET_KEY: str = "changeme"
    MINIO_ACCESS_KEY_FILE: str | None = None
    MINIO_SECRET_KEY_FILE: str | None = None
    MINIO_BUCKET: str = "droidtrace-artifacts"
    MINIO_SECURE: bool = False
    # Local-first (ADR-003): the filesystem adapter is the default so a checkout
    # works without any object-storage service. Compose sets 'minio' explicitly.
    ARTIFACT_STORE_TYPE: str = "local"  # 'local' or 'minio'
    LOCAL_ARTIFACT_PATH: str = "/var/lib/droidtrace/artifacts"
    # Backup bundles (Phase 02 backup/restore).
    BACKUP_PATH: str = "/var/lib/droidtrace/backups"

    # Security
    SECRET_KEY: str = "dev-secret-key-change-in-production"
    SECRET_KEY_FILE: str | None = None
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15 * 24 * 60  # 15 days
    ALGORITHM: str = "HS256"

    # Destructive operations (Phase 02 authorized-deletion guard).
    # Permanent deletion of cases and of original evidence is refused unless an
    # operator explicitly enables it, and even then only for an authenticated
    # admin principal (see droidtrace.services.authorization).
    DESTRUCTIVE_OPERATIONS_ENABLED: bool = False
    # Comma-separated API keys, optionally 'name:key' (e.g. 'ci:secret').
    # Empty means local mode: no API-key authentication is configured.
    API_KEYS: str = ""
    #: Optional Docker-secret file variants. A hosted deployment should use
    #: these rather than environment variables where the orchestrator supports
    #: secrets, so the value does not appear in container inspection output.
    API_KEYS_FILE: str | None = None
    API_KEY_ROLES_FILE: str | None = None
    #: The engines this deployment can actually *run*, with the version it
    #: runs, as ``name=version`` entries.
    #:
    #: ``ANALYSIS_ENGINES`` above is the wider allow-list: a request may
    #: name any engine in it, and an engine that is declared but not
    #: implemented answers with ``unsupported_capability`` rather than
    #: pretending to have analysed anything. This catalogue is the
    #: narrower list of engines that are really there, and it is what the
    #: interface offers the analyst — with the version, so that the
    #: engine run records the version that was actually requested rather
    #: than a guess made by the client.
    ANALYSIS_ENGINE_CATALOGUE: str = (
        "harness=1.0.0,androguard=3.3.5,apkid=2.1.3,quark=26.10.1,yara=3.11.0,"
        "certificates=1.0.0,sca=1.0.0,zip_inventory=1.0.0,"
        "nested_artifacts=1.0.0,entropy_analysis=1.0.0,"
        "packer_signals=1.0.0,elf_jni=1.0.0,droidtrace-static=1.0.0,"
        "dynamic-trace=1.0.0"
    )

    #: The roles of each API key, as ``name=role[,role…]`` entries.
    #: A key that is not named here keeps the default roles (admin and
    #: analyst), so an existing deployment is unaffected by this setting
    #: existing at all. A key named here may be narrowed to a single role:
    #: a viewer key reads and nothing else.
    API_KEY_ROLES: str = ""

    # External Calls (ADR-007)
    EXTERNAL_CALLS_ENABLED: bool = False
    OSV_API_ENABLED: bool = False
    THREAT_INTEL_ENABLED: bool = False
    AI_PROVIDER_ENABLED: bool = False

    # ---------------------------------------------------------------------
    # Threat intelligence (Phase 14, ADR-018/019)
    # ---------------------------------------------------------------------
    # Offline snapshots work with every external provider disabled. An
    # external lookup additionally requires EXTERNAL_CALLS_ENABLED, the
    # provider's own enabled flag, a configured key and per-request consent.
    INTEL_SNAPSHOT_MAX_BYTES: int = 32 * 1024 * 1024
    INTEL_SNAPSHOT_MAX_OBJECTS: int = 50_000
    #: Export bounds. The STIX exporter is read-only, but it still must not
    #: build an unbounded response in the API process. The snapshot object
    #: limit is reused; the YARA observation and response-size limits are
    #: specific to the case bundle.
    INTEL_STIX_EXPORT_MAX_BYTES: int = 64 * 1024 * 1024
    INTEL_STIX_EXPORT_MAX_YARA_OBSERVATIONS: int = 5_000
    INTEL_PROVIDER_TIMEOUT_SECONDS: float = 10.0
    INTEL_PROVIDER_MAX_RESPONSE_BYTES: int = 1 * 1024 * 1024
    INTEL_CACHE_TTL_SECONDS: int = 24 * 60 * 60
    #: Base64-encoded 32-byte AES-GCM key. External provider responses are
    #: never cached in plaintext; an external lookup is refused if no key is
    #: configured.
    INTEL_CACHE_ENCRYPTION_KEY: str = ""
    INTEL_CACHE_ENCRYPTION_KEY_FILE: str | None = None
    INTEL_MALWAREBAZAAR_API_KEY: str = ""
    INTEL_MALWAREBAZAAR_API_KEY_FILE: str | None = None
    INTEL_URLHAUS_API_KEY: str = ""
    INTEL_URLHAUS_API_KEY_FILE: str | None = None
    #: The API validates YARA rule text and stores it; the worker compiles it
    #: in an isolated process. A pack larger than this is refused.
    YARA_MAX_RULES_BYTES: int = 2 * 1024 * 1024

    # ---------------------------------------------------------------------
    # AI-assisted brief and AI assessment (Phase 13, ADR-010, ADR-023)
    # ---------------------------------------------------------------------
    # AI is optional and off by default. Every AI output is generated only
    # on explicit request, reads only persisted finding metadata, and can
    # never write to findings, scores, graph or artifact storage.
    AI_BRIEF_ENABLED: bool = False
    #: ``ollama`` (a local OpenAI-compatible endpoint), ``openai_compatible``
    #: (any OpenAI-compatible chat completions endpoint), ``openrouter``,
    #: ``nvidia``, ``groq`` or ``disabled``. Every a non-local endpoint
    #: additionally requires ``EXTERNAL_CALLS_ENABLED``,
    #: ``AI_EXTERNAL_PROVIDER_ENABLED`` and per-request consent.
    #: ``openai`` / ``openai-compatible`` / ``external`` remain accepted as
    #: legacy aliases for ``openai_compatible``.
    AI_PROVIDER: str = "ollama"
    #: Legacy single-provider settings. They remain the compatibility path
    #: for deployments that configured a provider before ADR-023. A
    #: per-provider block below takes precedence when it is configured.
    AI_PROVIDER_BASE_URL: str = "http://127.0.0.1:11434"
    AI_PROVIDER_MODEL: str = "llama3.1:8b"
    AI_PROVIDER_API_KEY: str = ""
    AI_PROVIDER_API_KEY_FILE: str | None = None
    AI_EXTERNAL_PROVIDER_ENABLED: bool = False

    # Per-provider configuration. Equal peers: no provider is a default
    # fallback for another, and an unconfigured provider is an explicit
    # configuration error rather than a silent switch to a different host.
    OLLAMA_BASE_URL: str = ""
    OLLAMA_API_KEY: str = "ollama"
    OLLAMA_API_KEY_FILE: str | None = None
    OLLAMA_MODEL: str = ""
    OPENAI_COMPATIBLE_BASE_URL: str = ""
    OPENAI_COMPATIBLE_API_KEY: str = ""
    OPENAI_COMPATIBLE_API_KEY_FILE: str | None = None
    OPENAI_COMPATIBLE_MODEL: str = ""
    OPENROUTER_BASE_URL: str = "https://openrouter.ai/api/v1"
    OPENROUTER_API_KEY: str = ""
    OPENROUTER_API_KEY_FILE: str | None = None
    OPENROUTER_MODEL: str = ""
    NVIDIA_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    NVIDIA_API_KEY: str = ""
    NVIDIA_API_KEY_FILE: str | None = None
    NVIDIA_MODEL: str = ""
    #: ``disabled`` sends ``chat_template_kwargs.enable_thinking=false`` for
    #: NVIDIA models (Nemotron thinks by default and can spend the whole
    #: answer budget on reasoning). It is never sent to another vendor.
    NVIDIA_THINKING_MODE: str = "disabled"
    GROQ_BASE_URL: str = "https://api.groq.com/openai/v1"
    GROQ_API_KEY: str = ""
    GROQ_API_KEY_FILE: str | None = None
    GROQ_MODEL: str = ""

    # Fast/quality profiles. A profile may override the provider, model and
    # timeout; an empty value keeps the selected provider's own setting.
    AI_MODE: str = "fast"
    AI_FAST_PROVIDER: str = ""
    AI_FAST_MODEL: str = ""
    AI_FAST_TIMEOUT_SECONDS: int = 90
    AI_QUALITY_PROVIDER: str = ""
    AI_QUALITY_MODEL: str = ""
    AI_QUALITY_TIMEOUT_SECONDS: int = 180
    AI_TIMEOUT_SECONDS: int = 60
    AI_MAX_RETRIES: int = 1
    #: Optional. Sent as ``reasoning_effort`` only to endpoints that were
    #: explicitly configured to understand it; never to a local Ollama.
    AI_REASONING_EFFORT: str = ""

    # Brief bounds.
    AI_BRIEF_TIMEOUT_SECONDS: int = 60
    #: Bound the context sent to a model. The brief reads persisted findings
    #: only; it never receives artifact bytes, evidence payloads or raw
    #: engine output.
    AI_BRIEF_MAX_FINDINGS: int = 40
    AI_BRIEF_MAX_CONTEXT_BYTES: int = 200_000
    AI_BRIEF_MAX_CLAIMS: int = 50

    # Assessment bounds (Phase D). The assessment is case-scoped and reads
    # the same bounded finding metadata as the brief.
    AI_ASSESSMENT_TIMEOUT_SECONDS: int = 120
    AI_ASSESSMENT_MAX_FINDINGS: int = 40
    AI_ASSESSMENT_MAX_CONTEXT_BYTES: int = 200_000
    AI_ASSESSMENT_MAX_STATEMENTS: int = 60
    #: A provider probe is a real network request. It is explicit, bounded,
    #: rate-limited and cached; capability status never contacts a provider.
    AI_HEALTH_PROBE_TIMEOUT_SECONDS: float = 15.0
    AI_HEALTH_CACHE_SECONDS: float = 30.0
    AI_HEALTH_ERROR_CACHE_SECONDS: float = 5.0

    # ---------------------------------------------------------------------
    # Evidence packages (Phase 13)
    # ---------------------------------------------------------------------
    #: Export bounds. A package is built from persisted bytes, and a case
    #: larger than these limits is refused with an explanation instead of
    #: exhausting the API process.
    PACKAGE_MAX_ARTIFACTS: int = 1000
    PACKAGE_MAX_BYTES: int = 512 * 1024 * 1024
    PACKAGE_MAX_FILES: int = 2000

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"  # 'json' or 'console'

    # ---------------------------------------------------------------------
    # Operations and observability (Phase 16)
    # ---------------------------------------------------------------------
    #: The metrics endpoint is internal. In a hosted deployment it requires a
    #: bearer token; locally it is available without one for developer use.
    METRICS_ENABLED: bool = True
    METRICS_TOKEN: str = ""
    METRICS_TOKEN_FILE: str | None = None
    #: Host-header allow-list. A wildcard is acceptable only in local mode;
    #: hosted startup refuses it.
    TRUSTED_HOSTS: list[str] = ["*"]
    #: Thresholds are advisory: they drive metric/alert values, never an
    #: automatic deletion or a fabricated "healthy" state.
    ALERT_QUEUE_DEPTH: int = 100
    ALERT_OLDEST_JOB_SECONDS: int = 900
    ALERT_WORKER_STALE_COUNT: int = 1
    DISK_FREE_MIN_BYTES: int = 1_000_000_000
    DISK_FREE_MIN_PERCENT: float = 10.0

    # CORS
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    # File Upload
    MAX_UPLOAD_SIZE: int = 100 * 1024 * 1024  # 100 MB

    # ---------------------------------------------------------------------
    # Application-level rate limits (Phase 11)
    # ---------------------------------------------------------------------
    # The limits are generous enough that an analyst working normally never
    # meets them. They exist so that an accidental loop cannot consume the
    # machine, not to defend against an authenticated attacker. A hosted
    # deployment behind several workers needs a shared counter, and the
    # reverse proxy is the right place for it: the proxy sees the
    # connection, not the principal.
    RATE_LIMITS_ENABLED: bool = True
    #: Uploads per minute, per principal.
    RATE_LIMIT_UPLOADS: int = 60
    #: Analysis submissions per minute, per principal.
    RATE_LIMIT_ANALYSIS_SUBMISSIONS: int = 30
    #: Expensive reads and builds per minute, per principal.
    RATE_LIMIT_EXPENSIVE_OPERATIONS: int = 30
    UPLOAD_TIMEOUT: int = 300  # seconds

    # ---------------------------------------------------------------------
    # Analysis job orchestration (Phase 03)
    # ---------------------------------------------------------------------
    # Engines an analyst may ask for. This is an allow-list, not a command
    # line: a request can only name one of these engines, never an arbitrary
    # executable. Engines that are declared but not yet implemented report
    # `unsupported_capability` rather than pretending to have analysed anything.
    ANALYSIS_ENGINES: str = (
        "harness,androguard,apkid,quark,yara,certificates,sca,evasion,"
        "droidtrace-static,dynamic-trace,zip_inventory,nested_artifacts,"
        "entropy_analysis,packer_signals,elf_jni"
    )

    # Shared secret for the internal worker interface. The interface is
    # closed when no token is configured (fail-closed, never open).
    WORKER_API_TOKEN: str = ""
    WORKER_API_TOKEN_FILE: str | None = None

    # Execution lease. A worker must renew it at least every
    # JOB_HEARTBEAT_INTERVAL seconds; a task whose lease has expired is
    # reclaimed by the reconciler.
    #
    # Rationale for the defaults: a 60 s lease detects a dead worker within a
    # minute, and a 15 s heartbeat tolerates three consecutive missed beats
    # (a slow API, a GC pause, a transient network fault) before the lease is
    # considered lost. A lease must be longer than the heartbeat interval or
    # a healthy worker would lose its own task.
    JOB_LEASE_SECONDS: int = 60
    JOB_HEARTBEAT_INTERVAL: int = 15

    # A worker is reported as stale when it has not been heard from for this
    # long. It must be greater than the lease, because a worker that is
    # working is silent between heartbeats.
    WORKER_STALE_AFTER_SECONDS: int = 90

    # Automatic (lease-expiry) retries are bounded: one initial attempt plus
    # JOB_MAX_ATTEMPTS-1 retries. A deterministic failure is never retried at
    # all (see services.job_state.is_retryable).
    JOB_MAX_ATTEMPTS: int = 3

    # Per-task wall-clock timeout, and the ceiling a request may ask for.
    JOB_DEFAULT_TIMEOUT_SECONDS: int = 300
    JOB_MAX_TIMEOUT_SECONDS: int = 3600

    # A starting replica waits for the migration advisory lock rather than
    # racing another replica through DDL. A timeout is a failed start, not a
    # silent "probably migrated".
    MIGRATION_LOCK_TIMEOUT_SECONDS: int = 300
    MIGRATION_TIMEOUT_SECONDS: int = 3600

    # Exponential backoff for automatic retries: base * 2^(attempt-1),
    # capped. 10s/20s/40s... gives a failing dependency time to recover
    # without hammering it.
    JOB_BACKOFF_BASE_SECONDS: int = 10
    JOB_BACKOFF_MAX_SECONDS: int = 600

    # How often the reconciler runs: republishes undispatched tasks, reclaims
    # expired leases, applies deadlines and finalises cancellations.
    RECONCILER_INTERVAL_SECONDS: int = 10

    # Priority bands of the dispatch queue (lowest number = highest priority).
    ANALYSIS_QUEUE_BANDS: str = "1,5,10"

    @property
    def analysis_engines(self) -> list[str]:
        """The allow-list of engine names, parsed."""
        return [item.strip() for item in self.ANALYSIS_ENGINES.split(",") if item.strip()]

    @property
    def analysis_engine_catalogue(self) -> dict[str, str]:
        """The engines this deployment can run, with their versions.

        An entry whose name is not in the allow-list is ignored: the
        catalogue may only narrow the allow-list, never widen it.
        """
        allowed = set(self.analysis_engines)
        catalogue: dict[str, str] = {}
        for entry in self.ANALYSIS_ENGINE_CATALOGUE.split(","):
            name, _, version = entry.partition("=")
            name = name.strip()
            version = version.strip()
            if not name or not version or name not in allowed:
                continue
            catalogue[name] = version
        return catalogue

    @property
    def analysis_queue_bands(self) -> list[int]:
        """The priority bands, most urgent first."""
        bands = sorted(
            {int(item.strip()) for item in self.ANALYSIS_QUEUE_BANDS.split(",") if item.strip()}
        )
        return bands or [10]

    @model_validator(mode="after")
    def _resolve_secret_files(self) -> "Settings":
        """Resolve Docker-secret *_FILE paths into the secret values."""
        self.POSTGRES_PASSWORD = _read_secret_file(
            self.POSTGRES_PASSWORD_FILE, self.POSTGRES_PASSWORD
        )
        self.REDIS_PASSWORD = _read_secret_file(self.REDIS_PASSWORD_FILE, self.REDIS_PASSWORD or "")
        self.MINIO_ACCESS_KEY = _read_secret_file(self.MINIO_ACCESS_KEY_FILE, self.MINIO_ACCESS_KEY)
        self.MINIO_SECRET_KEY = _read_secret_file(self.MINIO_SECRET_KEY_FILE, self.MINIO_SECRET_KEY)
        self.SECRET_KEY = _read_secret_file(self.SECRET_KEY_FILE, self.SECRET_KEY)
        self.API_KEYS = _read_secret_file(self.API_KEYS_FILE, self.API_KEYS)
        self.API_KEY_ROLES = _read_secret_file(self.API_KEY_ROLES_FILE, self.API_KEY_ROLES)
        self.WORKER_API_TOKEN = _read_secret_file(self.WORKER_API_TOKEN_FILE, self.WORKER_API_TOKEN)
        self.METRICS_TOKEN = _read_secret_file(self.METRICS_TOKEN_FILE, self.METRICS_TOKEN)
        self.AI_PROVIDER_API_KEY = _read_secret_file(
            self.AI_PROVIDER_API_KEY_FILE, self.AI_PROVIDER_API_KEY
        )
        self.INTEL_CACHE_ENCRYPTION_KEY = _read_secret_file(
            self.INTEL_CACHE_ENCRYPTION_KEY_FILE, self.INTEL_CACHE_ENCRYPTION_KEY
        )
        self.INTEL_MALWAREBAZAAR_API_KEY = _read_secret_file(
            self.INTEL_MALWAREBAZAAR_API_KEY_FILE, self.INTEL_MALWAREBAZAAR_API_KEY
        )
        self.INTEL_URLHAUS_API_KEY = _read_secret_file(
            self.INTEL_URLHAUS_API_KEY_FILE, self.INTEL_URLHAUS_API_KEY
        )
        if self.ARTIFACT_STORE_TYPE not in {"local", "minio"}:
            raise ValueError(
                "ARTIFACT_STORE_TYPE must be 'local' or 'minio'; refusing an unknown backend."
            )
        if self.JOB_LEASE_SECONDS <= self.JOB_HEARTBEAT_INTERVAL:
            raise ValueError(
                "JOB_LEASE_SECONDS must be greater than JOB_HEARTBEAT_INTERVAL, otherwise "
                "a healthy worker loses its own task to a slow API."
            )
        if self.WORKER_STALE_AFTER_SECONDS <= self.JOB_LEASE_SECONDS:
            raise ValueError(
                "WORKER_STALE_AFTER_SECONDS must be greater than JOB_LEASE_SECONDS so a "
                "working worker is not reported as stale."
            )
        return self


def get_settings() -> Settings:
    return Settings()
