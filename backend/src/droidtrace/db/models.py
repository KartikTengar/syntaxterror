"""SQLAlchemy models for DroidTrace core entities."""

import enum
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    DateTime,
    Enum,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from droidtrace.db.session import Base


class ArtifactSource(str, enum.Enum):
    UPLOAD = "upload"
    DERIVED = "derived"
    IMPORT = "import"
    #: A dynamic trace captured with the Phase 08 host-side tooling or
    #: imported by an analyst. Distinct from ``IMPORT``: a trace stays
    #: labelled as dynamic evidence so that no later stage can mistake it
    #: for a static artifact.
    DYNAMIC_TRACE = "dynamic-trace"


class ArtifactStatus(str, enum.Enum):
    STAGING = "staging"
    COMMITTED = "committed"
    FAILED = "failed"
    DELETED = "deleted"


class AnalysisRunStatus(str, enum.Enum):
    """Lifecycle of an analysis job (the unit an analyst submits and watches).

    ``PENDING`` means accepted but not yet dispatched; ``QUEUED`` means
    dispatched to the queue and awaiting a worker. The two are genuinely
    different: a job that is durably recorded but could not be published to
    the queue (Redis outage) stays ``PENDING`` until the reconciler publishes
    it, which is what makes the "created but never queued" case observable
    instead of silent.
    """

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    CANCEL_REQUESTED = "cancel_requested"
    RETRY_SCHEDULED = "retry_scheduled"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class EngineRunStatus(str, enum.Enum):
    """Lifecycle of a single analysis task (one engine, one artifact)."""

    QUEUED = "queued"
    RUNNING = "running"
    CANCEL_REQUESTED = "cancel_requested"
    RETRY_SCHEDULED = "retry_scheduled"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class EngineOutcome(str, enum.Enum):
    """Fine-grained result of one analysis task.

    The coarse :class:`EngineRunStatus` answers "where is the task in its
    lifecycle"; this answers "what actually happened". The distinction matters
    because a task that never completed must never be presented as a clean
    result: ``SUCCEEDED_NO_FINDINGS`` is only meaningful when the engine
    actually ran the analysis, while ``TOOL_FAILURE`` / ``INVALID_OUTPUT`` /
    ``INFRASTRUCTURE_FAILURE`` mean the opposite of "nothing found".
    """

    NOT_STARTED = "not_started"
    SUCCEEDED_WITH_FINDINGS = "succeeded_with_findings"
    SUCCEEDED_NO_FINDINGS = "succeeded_no_findings"
    PARTIAL = "partial"
    UNSUPPORTED_INPUT = "unsupported_input"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    TOOL_UNAVAILABLE = "tool_unavailable"
    TOOL_FAILURE = "tool_failure"
    INVALID_OUTPUT = "invalid_output"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"


class ErrorCategory(str, enum.Enum):
    """Why a task failed, and therefore whether retrying can help."""

    NONE = "none"
    TRANSIENT = "transient"
    PERMANENT = "permanent"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    TOOL_MISSING = "tool_missing"
    INVALID_OUTPUT = "invalid_output"
    INFRASTRUCTURE = "infrastructure"


class AuditAction(str, enum.Enum):
    CASE_CREATE = "case_create"
    CASE_UPDATE = "case_update"
    CASE_DELETE = "case_delete"
    CASE_SOFT_DELETE = "case_soft_delete"
    ARTIFACT_UPLOAD = "artifact_upload"
    ARTIFACT_COMMIT = "artifact_commit"
    ARTIFACT_VERIFY = "artifact_verify"
    ARTIFACT_DELETE = "artifact_delete"
    ANALYSIS_START = "analysis_start"
    ANALYSIS_COMPLETE = "analysis_complete"
    ANALYSIS_CANCEL = "analysis_cancel"
    ANALYSIS_RETRY = "analysis_retry"
    ENGINE_RUN_START = "engine_run_start"
    ENGINE_RUN_COMPLETE = "engine_run_complete"
    MANIFEST_EXPORT = "manifest_export"
    BACKUP_CREATE = "backup_create"
    BACKUP_RESTORE = "backup_restore"
    GRAPH_GENERATE = "graph_generate"
    COMPARISON_CREATE = "comparison_create"
    SCORE_COMPUTE = "score_compute"
    OPACITY_COMPUTE = "opacity_compute"
    COVERAGE_COMPUTE = "coverage_compute"
    # Phase 13: reports, evidence packages and AI briefs.
    REPORT_GENERATE = "report_generate"
    REPORT_EXPORT = "report_export"
    PACKAGE_EXPORT = "package_export"
    PACKAGE_VERIFY = "package_verify"
    BRIEF_GENERATE = "brief_generate"
    BRIEF_REJECTED = "brief_rejected"
    # Phase 13/15: the case-scoped AI assessment (ADR-023).
    AI_ASSESSMENT_GENERATE = "ai_assessment_generate"
    AI_ASSESSMENT_REJECTED = "ai_assessment_rejected"
    CASE_OWNERSHIP_TRANSFER = "case_ownership_transfer"
    ARTIFACT_DOWNLOAD = "artifact_download"
    FINDING_DISPOSITION = "finding_disposition"
    DESTRUCTIVE_DENIED = "destructive_denied"
    # Phase 14: threat intelligence, lifecycle and tombstones.
    INTEL_SNAPSHOT_IMPORT = "intel_snapshot_import"
    INTEL_SNAPSHOT_ACTIVATE = "intel_snapshot_activate"
    INTEL_LOOKUP = "intel_lookup"
    INTEL_PROVIDER_CONFIG = "intel_provider_config"
    INTEL_CACHE_PURGE = "intel_cache_purge"
    INTEL_EXPORT = "intel_export"
    YARA_PACK_CREATE = "yara_pack_create"
    YARA_PACK_ACTIVATE = "yara_pack_activate"
    RETENTION_PRUNED = "retention_pruned"
    DATA_TOMBSTONE = "data_tombstone"


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retention_policy: Mapped[str | None] = mapped_column(String(100), nullable=True)
    legal_hold: Mapped[bool] = mapped_column(default=False, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    #: The principal that created the case, and the only principal that
    #: may act on it without holding the admin role (Phase 11, ADR-006).
    #: The default is the implicit local principal, so a row that no
    #: principal claimed belongs to the local user rather than to nobody.
    created_by: Mapped[str] = mapped_column(
        String(255), nullable=False, default="local-user", index=True
    )

    artifacts: Mapped[list["Artifact"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    analysis_runs: Mapped[list["AnalysisRun"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    # The audit trail must survive the deletion it records: the database
    # foreign key is ON DELETE SET NULL, so the ORM must not cascade the
    # delete. `passive_deletes` hands the un-linking to the database.
    audit_events: Mapped[list["AuditEvent"]] = relationship(
        back_populates="case", cascade="save-update, merge", passive_deletes=True
    )

    __table_args__ = (
        Index("ix_cases_created_at", "created_at"),
        Index("ix_cases_deleted_at", "deleted_at"),
    )


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    object_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(nullable=False)
    mime_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[ArtifactSource] = mapped_column(
        Enum(ArtifactSource), nullable=False, default=ArtifactSource.UPLOAD
    )
    status: Mapped[ArtifactStatus] = mapped_column(
        Enum(ArtifactStatus), nullable=False, default=ArtifactStatus.STAGING
    )
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    acquired_by: Mapped[str] = mapped_column(String(255), nullable=False)
    parent_object_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("artifacts.object_id", use_alter=True, name="fk_artifact_parent_object_id"),
        nullable=True,
        index=True,
    )
    transform: Mapped[str | None] = mapped_column(String(255), nullable=True)
    validation_warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    storage_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    storage_backend: Mapped[str] = mapped_column(String(50), nullable=False, default="local")

    case: Mapped["Case"] = relationship(back_populates="artifacts")
    derived_artifacts: Mapped[list["Artifact"]] = relationship(
        "Artifact",
        back_populates="parent",
        primaryjoin="Artifact.parent_object_id == Artifact.object_id",
        foreign_keys=[parent_object_id],
    )
    parent: Mapped["Artifact | None"] = relationship(
        "Artifact",
        back_populates="derived_artifacts",
        remote_side=[object_id],
    )
    engine_runs: Mapped[list["EngineRun"]] = relationship(
        back_populates="artifact", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("case_id", "sha256", name="uq_case_artifact_sha256"),
        Index("ix_artifacts_case_id", "case_id"),
        Index("ix_artifacts_parent_object_id", "parent_object_id"),
        Index("ix_artifacts_status", "status"),
    )


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[AnalysisRunStatus] = mapped_column(
        Enum(AnalysisRunStatus), nullable=False, default=AnalysisRunStatus.PENDING
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    engine_versions: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict, nullable=False)
    ruleset_versions: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict, nullable=False)
    config_digests: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict, nullable=False)
    score: Mapped[float | None] = mapped_column(nullable=True)
    opacity: Mapped[float | None] = mapped_column(nullable=True)
    coverage: Mapped[dict[str, float]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    # Phase 03: idempotent submission. The key is a digest of the logical
    # operation (case, artifact, engine set, engine/ruleset/config versions),
    # so a retried request returns the same job instead of creating a second
    # active run.
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True, unique=True
    )
    # Who asked for the job, and who asked for it to stop.
    requested_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancel_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Operator-initiated retries, counted separately from automatic
    # lease-expiry retries so the two policies stay distinguishable.
    retry_count: Mapped[int] = mapped_column(default=0, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="analysis_runs")
    artifact: Mapped["Artifact"] = relationship()
    engine_runs: Mapped[list["EngineRun"]] = relationship(
        back_populates="analysis_run", cascade="all, delete-orphan"
    )
    transitions: Mapped[list["JobStateTransition"]] = relationship(
        back_populates="analysis_run",
        cascade="all, delete-orphan",
        foreign_keys="JobStateTransition.analysis_run_id",
    )

    __table_args__ = (
        Index("ix_analysis_runs_case_id", "case_id"),
        Index("ix_analysis_runs_artifact_id", "artifact_id"),
        Index("ix_analysis_runs_status", "status"),
    )


class EngineRun(Base):
    __tablename__ = "engine_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    engine: Mapped[str] = mapped_column(String(50), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(50), nullable=False)
    ruleset_version: Mapped[str] = mapped_column(String(50), nullable=True)
    config_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[EngineRunStatus] = mapped_column(
        Enum(EngineRunStatus), nullable=False, default=EngineRunStatus.QUEUED
    )
    priority: Mapped[int] = mapped_column(default=10, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(default=300, nullable=False)
    resource_limits: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_summary: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    raw_output_object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    coverage: Mapped[dict[str, float]] = mapped_column(JSONB, default=dict, nullable=False)
    errors: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    skipped_reasons: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    worker_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # --- Phase 03: lease, attempts and honest outcome -------------------------
    # The coarse `status` is the state machine; `outcome` records what the
    # engine actually did. A task that never completed must never be reported
    # as "no findings" — that is what `outcome` prevents.
    outcome: Mapped[EngineOutcome] = mapped_column(
        Enum(EngineOutcome), nullable=False, default=EngineOutcome.NOT_STARTED
    )
    error_category: Mapped[ErrorCategory] = mapped_column(
        Enum(ErrorCategory), nullable=False, default=ErrorCategory.NONE
    )
    # Sanitised diagnostic detail. Never raw tool output, never a path.
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Number of claims so far. Bounded by `max_attempts` for automatic
    # (lease-expiry) retries.
    attempts: Mapped[int] = mapped_column(default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(default=3, nullable=False)
    # Execution lease. A worker must renew it; a worker that dies stops
    # renewing and the reconciler reclaims the task.
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Fencing token. Every worker update must present the token issued by the
    # claim that it belongs to. A worker whose lease expired and was taken
    # over by another worker presents a stale token and is rejected, so two
    # workers can never modify the same active execution state.
    dispatch_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancel_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # When an automatic retry becomes eligible (exponential backoff).
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Absolute wall-clock deadline for the whole task.
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Transactional-outbox marker: set when the task has been handed to the
    # dispatch queue. NULL means "durably recorded but not yet dispatched".
    queue_published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    # --- Phase 04: the evidence contract -------------------------------------
    # The digest of the raw report that was preserved for this task. The
    # report itself is an immutable, content-addressed artifact.
    raw_output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_output_size_bytes: Mapped[int | None] = mapped_column(nullable=True)
    # The format of the raw report, e.g. "apkid.json/1.0". It decides which
    # normalizer may read it.
    raw_output_format: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # The tool that produced the result: its version and the digest of the
    # files that determine its behaviour.
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # The adapter that ran the engine and the normalizer that read the report.
    adapter_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    normalizer_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ruleset_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The kind of artifact the engine was given.
    input_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # How the engine was invoked, without any path that leaks the worker.
    execution_config: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    # Facts about the run that are not findings, e.g. the engine's own score.
    engine_metadata: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    analysis_run: Mapped["AnalysisRun"] = relationship(back_populates="engine_runs")
    artifact: Mapped["Artifact"] = relationship(back_populates="engine_runs")
    attempt_records: Mapped[list["EngineRunAttempt"]] = relationship(
        back_populates="engine_run", cascade="all, delete-orphan"
    )
    transitions: Mapped[list["JobStateTransition"]] = relationship(
        back_populates="engine_run",
        cascade="all, delete-orphan",
        foreign_keys="JobStateTransition.engine_run_id",
    )

    __table_args__ = (
        UniqueConstraint("analysis_run_id", "engine", name="uq_analysis_run_engine"),
        # The idempotency key identifies the logical operation *inside* a
        # job. It is not unique across jobs: the same artifact may be
        # analysed again by a later job, and the key of that operation is
        # the same. The job's own key is what makes a repeated submission
        # return the existing job.
        UniqueConstraint("analysis_run_id", "idempotency_key", name="uq_engine_run_idempotency"),
        Index("ix_engine_runs_analysis_run_id", "analysis_run_id"),
        Index("ix_engine_runs_artifact_id", "artifact_id"),
        Index("ix_engine_runs_status", "status"),
        Index("ix_engine_runs_idempotency_key", "idempotency_key"),
        Index("ix_engine_runs_lease_expires_at", "lease_expires_at"),
        Index("ix_engine_runs_queue_published_at", "queue_published_at"),
    )


class EngineRunAttempt(Base):
    """One execution attempt of an analysis task.

    Attempts are never overwritten: a retry adds a row, so the history of a
    flaky task (and the diagnostics of every failed attempt) survives.
    """

    __tablename__ = "engine_run_attempts"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    engine_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=False
    )
    attempt_number: Mapped[int] = mapped_column(nullable=False)
    worker_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[EngineRunStatus] = mapped_column(
        Enum(EngineRunStatus), nullable=False, default=EngineRunStatus.RUNNING
    )
    outcome: Mapped[EngineOutcome] = mapped_column(
        Enum(EngineOutcome), nullable=False, default=EngineOutcome.NOT_STARTED
    )
    error_category: Mapped[ErrorCategory] = mapped_column(
        Enum(ErrorCategory), nullable=False, default=ErrorCategory.NONE
    )
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(nullable=True)
    exit_code: Mapped[int | None] = mapped_column(nullable=True)
    stdout_bytes: Mapped[int] = mapped_column(default=0, nullable=False)
    stderr_bytes: Mapped[int] = mapped_column(default=0, nullable=False)
    stdout_truncated: Mapped[bool] = mapped_column(default=False, nullable=False)
    stderr_truncated: Mapped[bool] = mapped_column(default=False, nullable=False)
    tool_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)

    engine_run: Mapped["EngineRun"] = relationship(back_populates="attempt_records")

    __table_args__ = (
        UniqueConstraint("engine_run_id", "attempt_number", name="uq_engine_run_attempt_number"),
        Index("ix_engine_run_attempts_engine_run_id", "engine_run_id"),
    )


class NormalizationRun(Base):
    """One normalization of one preserved raw report.

    The row is the record of *how* a raw report was turned into findings.
    A re-normalization with another normalizer version adds a row; it never
    replaces the previous one, and it never touches the raw report.
    """

    __tablename__ = "normalization_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    engine_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=False
    )
    # The preserved raw report this normalization read.
    raw_output_object_id: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_output_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_output_format: Mapped[str] = mapped_column(String(128), nullable=False)
    # The versions that produced this representation.
    normalizer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    contract_version: Mapped[str] = mapped_column(String(16), nullable=False)
    # ``succeeded`` or ``failed``. A failed normalization keeps the previous
    # representation and the raw report untouched.
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_created: Mapped[int] = mapped_column(default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        Index("ix_normalization_runs_analysis_run_id", "analysis_run_id"),
        Index("ix_normalization_runs_engine_run_id", "engine_run_id"),
        Index("ix_normalization_runs_created_at", "created_at"),
    )


class EngineRunReport(Base):
    """One preserved raw report of one engine execution.

    A retry that runs the engine again produces a *new* row: the previous
    report is never replaced. The row links the report to the artifact that
    was analysed, to the task, to the engine and to the tool that produced it.
    """

    __tablename__ = "engine_run_reports"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    engine_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=False
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    attempt_number: Mapped[int] = mapped_column(default=1, nullable=False)

    raw_output_object_id: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_output_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_output_size_bytes: Mapped[int] = mapped_column(default=0, nullable=False)
    raw_output_format: Mapped[str] = mapped_column(String(128), nullable=False)
    raw_output_schema_version: Mapped[str | None] = mapped_column(String(64), nullable=True)

    engine: Mapped[str] = mapped_column(String(50), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    adapter_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    normalizer_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ruleset_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ruleset_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("engine_run_id", "attempt_number", name="uq_engine_run_report_attempt"),
        Index("ix_engine_run_reports_engine_run_id", "engine_run_id"),
        Index("ix_engine_run_reports_analysis_run_id", "analysis_run_id"),
        Index("ix_engine_run_reports_created_at", "created_at"),
    )


class Finding(Base):
    """One normalized security observation (ADR-005, contract version 1.0).

    The row is the *normalized view* of an engine observation. The
    observation itself stays in the raw report, which is an immutable
    artifact; nothing here overwrites it.
    """

    __tablename__ = "findings"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    engine_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    # The normalization that produced this representation.
    normalization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("normalization_runs.id", ondelete="SET NULL"), nullable=True
    )

    contract_version: Mapped[str] = mapped_column(String(16), nullable=False)
    normalizer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    #: The stable identity of the observation.
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)

    engine: Mapped[str] = mapped_column(String(50), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(64), nullable=False)
    ruleset_version: Mapped[str | None] = mapped_column(String(128), nullable=True)

    rule_id: Mapped[str] = mapped_column(String(512), nullable=False)
    rule_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rule_title: Mapped[str | None] = mapped_column(String(512), nullable=True)

    title: Mapped[str] = mapped_column(String(1024), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)

    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    native_severity: Mapped[str | None] = mapped_column(String(128), nullable=True)
    native_score: Mapped[float | None] = mapped_column(nullable=True)
    confidence: Mapped[float | None] = mapped_column(nullable=True)
    evidence_strength: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_classification: Mapped[str] = mapped_column(String(32), nullable=False)

    #: The artifact the observation was made in.
    source_artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_location: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    evidence: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    #: The engine-independent identity of the issue, used for grouping.
    issue_key: Mapped[str] = mapped_column(String(2048), nullable=False)

    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    provenance: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    mitre_attack: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    #: The analyst's decision. It never rewrites the observation.
    triage_status: Mapped[str] = mapped_column(String(32), nullable=False)

    raw_output_object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "engine_run_id",
            "normalizer_version",
            "finding_id",
            name="uq_finding_engine_run_normalizer",
        ),
        Index("ix_findings_analysis_run_id", "analysis_run_id"),
        Index("ix_findings_engine_run_id", "engine_run_id"),
        Index("ix_findings_artifact_id", "artifact_id"),
        Index("ix_findings_finding_id", "finding_id"),
        Index("ix_findings_issue_key", "issue_key"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_category", "category"),
        Index("ix_findings_created_at", "created_at"),
    )


class FindingGroup(Base):
    """A set of observations that describe the same issue.

    The group is a convenience. It never replaces its members, and it never
    turns cross-engine agreement into a confirmation.
    """

    __tablename__ = "finding_groups"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    issue_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    primary_finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    distinct_engines: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    member_count: Mapped[int] = mapped_column(default=0, nullable=False)
    #: Always false: agreement between engines is corroboration, not proof.
    constitutes_confirmation: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("analysis_run_id", "group_id", name="uq_finding_group_run"),
        Index("ix_finding_groups_analysis_run_id", "analysis_run_id"),
        Index("ix_finding_groups_artifact_id", "artifact_id"),
        Index("ix_finding_groups_kind", "kind"),
    )


class FindingGroupMember(Base):
    """One observation inside a group.

    The link to the observation is kept, so the original observation is never
    destroyed by the grouping.
    """

    __tablename__ = "finding_group_members"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("finding_groups.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    engine: Mapped[str] = mapped_column(String(50), nullable=False)
    relation: Mapped[str] = mapped_column(String(64), nullable=False)
    independently_conclusive: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("group_id", "finding_id", name="uq_finding_group_member"),
        Index("ix_finding_group_members_group_id", "group_id"),
        Index("ix_finding_group_members_finding_id", "finding_id"),
    )


class FindingDisposition(Base):
    """One analyst decision about one finding.

    The decision is **not** part of the finding. The finding is the
    engine's observation and its payload is never rewritten by an analyst;
    the decision is a separate record that points at the finding and says
    what the analyst concluded, when, and why.

    The history is append-only in the application: a disposition is never
    edited, and a change of mind is a *new* disposition whose
    ``previous_status`` names the one it replaced. The current status of
    a finding is therefore the latest disposition, and the sequence of
    dispositions reconstructs how the analyst's view of it evolved.
    """

    __tablename__ = "finding_dispositions"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    #: The contract finding_id of the finding the decision is about.
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The analyst's conclusion: confirmed, rejected or accepted_risk.
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    #: The status this decision replaced, when it replaced one.
    previous_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The analyst's note. It is the analyst's own words, and it is
    #: bounded so that the trail cannot become a data store.
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Why the decision was made. Required when the decision is a
    #: rejection or an acceptance: those are the ones a reviewer has to
    #: be able to reconstruct.
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        Index("ix_finding_dispositions_case_id", "case_id"),
        Index("ix_finding_dispositions_analysis_run_id", "analysis_run_id"),
        Index("ix_finding_dispositions_finding_id", "finding_id"),
    )


class WorkerHeartbeat(Base):
    """Liveness record for a worker.

    A worker is only "alive" while it keeps refreshing this row. The row is
    the evidence used by the API to report worker health; it is never assumed
    from the fact that a job was claimed.
    """

    __tablename__ = "worker_heartbeats"

    worker_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    current_engine_run_id: Mapped[UUID | None] = mapped_column(nullable=True)
    jobs_completed: Mapped[int] = mapped_column(default=0, nullable=False)
    jobs_failed: Mapped[int] = mapped_column(default=0, nullable=False)
    concurrency: Mapped[int] = mapped_column(default=1, nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    __table_args__ = (Index("ix_worker_heartbeats_last_seen_at", "last_seen_at"),)


class JobStateTransition(Base):
    """An append-only record of one state transition.

    This is the execution history an analyst and an auditor can read: which
    state the job was in, who moved it, why, and when.
    """

    __tablename__ = "job_state_transitions"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=True
    )
    engine_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=True
    )
    from_state: Mapped[str] = mapped_column(String(50), nullable=False)
    to_state: Mapped[str] = mapped_column(String(50), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    attempt_number: Mapped[int | None] = mapped_column(nullable=True)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    analysis_run: Mapped["AnalysisRun | None"] = relationship(
        back_populates="transitions", foreign_keys=[analysis_run_id]
    )
    engine_run: Mapped["EngineRun | None"] = relationship(
        back_populates="transitions", foreign_keys=[engine_run_id]
    )

    __table_args__ = (
        Index("ix_job_state_transitions_analysis_run_id", "analysis_run_id"),
        Index("ix_job_state_transitions_engine_run_id", "engine_run_id"),
        Index("ix_job_state_transitions_occurred_at", "occurred_at"),
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    artifact_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[AuditAction] = mapped_column(Enum(AuditAction), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    previous_state: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    new_state: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    case: Mapped["Case | None"] = relationship(back_populates="audit_events")
    artifact: Mapped["Artifact | None"] = relationship()

    __table_args__ = (
        Index("ix_audit_events_case_id", "case_id"),
        Index("ix_audit_events_artifact_id", "artifact_id"),
        Index("ix_audit_events_action", "action"),
        Index("ix_audit_events_timestamp", "timestamp"),
        Index("ix_audit_events_actor", "actor"),
    )


# ──────────────────────────────────────────────────────────────────────
# Phase 09: derived relationships. Nothing here is evidence: a node points
# at the record that owns its data and an edge names the records it is
# supported by, so the graph can be deleted and rebuilt without ever
# touching an artifact, a finding or a raw report.
# ──────────────────────────────────────────────────────────────────────


class GraphSnapshot(Base):
    """One deterministic graph build for one case.

    The identity of a snapshot is (case, graph schema version, indicator
    normalizer version, input digest). Building the graph twice over the same
    inputs refreshes the same snapshot; building it under a new normalizer
    version produces a *new* snapshot, so an old conclusion is never silently
    replaced by a different one.
    """

    __tablename__ = "graph_snapshots"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    graph_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    indicator_normalizer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    #: SHA-256 over the sorted contributing finding identities.
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The digest of the common-indicator policy this snapshot was built under.
    policy_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    node_count: Mapped[int] = mapped_column(default=0, nullable=False)
    edge_count: Mapped[int] = mapped_column(default=0, nullable=False)
    #: What the generator saw but could not turn into a node or an edge.
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    #: When the snapshot was last rebuilt over the same inputs. A refresh
    #: keeps the snapshot's identity and replaces its content.
    last_refreshed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()
    nodes: Mapped[list["GraphNode"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan"
    )
    edges: Mapped[list["GraphEdge"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "graph_schema_version",
            "indicator_normalizer_version",
            "policy_digest",
            "input_digest",
            name="uq_graph_snapshot_identity",
        ),
        Index("ix_graph_snapshots_case_id", "case_id"),
    )


class GraphNode(Base):
    """One node in a graph snapshot.

    A node never carries a payload of its own: it names the artifact, the
    analysis run, the engine run or the finding that owns the data, and for an
    indicator node it records the canonical value's digest so the node can be
    matched without re-deriving it.
    """

    __tablename__ = "graph_nodes"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("graph_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    node_type: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=True
    )
    analysis_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=True
    )
    engine_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("engine_runs.id", ondelete="CASCADE"), nullable=True
    )
    #: The contract finding_id of the finding this node came from.
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    indicator_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    indicator_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: The label an analyst reads. Derived for display, never evidence.
    label: Mapped[str] = mapped_column(String(512), nullable=False)
    #: The identity the normalization kept: the original value, the canonical
    #: value, the normalization method and the normalizer's version. The
    #: original value is what the source actually said, and keeping it is
    #: what makes the normalization inspectable rather than opaque.
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Where the indicator was observed: the finding, the engine run, the
    #: artifact and the evidence item the value was read from. Every one of
    #: them names a record that really exists.
    evidence: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The deterministic identity of this node inside its snapshot.
    node_key: Mapped[str] = mapped_column(String(64), nullable=False)

    snapshot: Mapped["GraphSnapshot"] = relationship(back_populates="nodes")

    __table_args__ = (
        UniqueConstraint("snapshot_id", "node_key", name="uq_graph_node_key"),
        Index("ix_graph_nodes_case_id", "case_id"),
        Index("ix_graph_nodes_indicator_digest", "indicator_digest"),
        Index("ix_graph_nodes_node_type", "node_type"),
        Index("ix_graph_nodes_snapshot_id", "snapshot_id"),
    )


class GraphEdge(Base):
    """One typed relationship between two nodes.

    ``relationship_class`` separates an exact relationship from a heuristic
    one, and a heuristic edge never borrows an exact edge's meaning: a shared
    canonical value is an *indicator* relationship, not authorship.
    """

    __tablename__ = "graph_edges"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("graph_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    edge_type: Mapped[str] = mapped_column(String(64), nullable=False)
    #: ``exact`` or ``heuristic``.
    relationship_class: Mapped[str] = mapped_column(String(16), nullable=False)
    match_method: Mapped[str] = mapped_column(String(64), nullable=False)
    normalizer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_node_key: Mapped[str] = mapped_column(String(64), nullable=False)
    target_node_key: Mapped[str] = mapped_column(String(64), nullable=False)
    supporting_finding_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    supporting_artifact_sha256: Mapped[list[str]] = mapped_column(
        JSONB, default=list, nullable=False
    )
    #: The local common-infrastructure policy that annotated this edge, when
    #: one did. An annotation never removes the edge or its evidence.
    policy_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    policy_rationale: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    #: What the relation does not establish. Never empty for a relation whose
    #: meaning is limited.
    caveats: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    edge_key: Mapped[str] = mapped_column(String(64), nullable=False)

    snapshot: Mapped["GraphSnapshot"] = relationship(back_populates="edges")

    __table_args__ = (
        UniqueConstraint("snapshot_id", "edge_key", name="uq_graph_edge_key"),
        Index("ix_graph_edges_case_id", "case_id"),
        Index("ix_graph_edges_edge_type", "edge_type"),
        Index("ix_graph_edges_snapshot_id", "snapshot_id"),
    )


class ApkComparison(Base):
    """One side-by-side comparison of two artifacts.

    A comparison is immutable derived content: its identity is the pair plus
    the schema version plus the configuration digest plus the digest of the
    source state it was computed from, so re-running under a changed
    normalizer or configuration writes a new row and never rewrites a
    previous conclusion.

    The source-state digest matters because the content of a comparison
    depends on the findings that existed when it ran. Comparing the same two
    artifacts again after a fresh analysis is a new question with a new
    answer, and it must not be answered with the previous run's result.
    """

    __tablename__ = "apk_comparisons"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    left_artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    left_analysis_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="SET NULL"), nullable=True
    )
    left_artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    right_artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    right_analysis_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="SET NULL"), nullable=True
    )
    right_artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    comparison_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    configuration_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The digest of the source records the comparison was computed from.
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The engine/normalizer versions the comparison was produced under.
    engine_versions: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: The deterministic comparison content.
    comparison_result: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    #: The source records that did not exist, so the reader can tell a
    #: missing source apart from a negative result.
    missing_sources: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "left_artifact_id",
            "right_artifact_id",
            "comparison_schema_version",
            "configuration_digest",
            "input_digest",
            name="uq_comparison_identity",
        ),
        Index("ix_apk_comparisons_case_id", "case_id"),
        Index("ix_apk_comparisons_left_artifact_id", "left_artifact_id"),
        Index("ix_apk_comparisons_right_artifact_id", "right_artifact_id"),
    )


class TriageScore(Base):
    """One triage priority, computed under one policy, from one set of inputs.

    A score is immutable derived content. Its identity is (analysis run,
    policy digest, input digest): recomputing under the same policy over the
    same findings is the same question with the same answer, and a *changed*
    policy — or changed findings — produces a *new* row rather than
    rewriting a previous conclusion.

    The row holds the score and the facts that produced it, never a copy of
    the findings themselves: the contributions name the findings they came
    from, and the findings keep their own payloads.
    """

    __tablename__ = "triage_scores"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )

    #: The policy that gave the score its meaning.
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The schema of the policy document, the version of the computation and
    #: the versions of the contract and the normalizer it was applied to.
    policy_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    service_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    normalizer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    #: SHA-256 over the contributing finding identities, so a score can be
    #: recognised as covering the same evidence.
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)

    #: The score itself and the band it falls in. A priority, not a
    #: probability: the interpretation text below says so.
    score: Mapped[float] = mapped_column(nullable=False)
    band: Mapped[str] = mapped_column(String(32), nullable=False)
    band_meaning: Mapped[str] = mapped_column(Text, nullable=False)
    interpretation: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)

    contribution_count: Mapped[int] = mapped_column(default=0, nullable=False)
    included_count: Mapped[int] = mapped_column(default=0, nullable=False)
    capped_count: Mapped[int] = mapped_column(default=0, nullable=False)
    suppressed_count: Mapped[int] = mapped_column(default=0, nullable=False)
    not_scored_count: Mapped[int] = mapped_column(default=0, nullable=False)
    #: The groups the policy refused to score because it caps the number of
    #: contributed groups. A truncated score says so.
    truncated_group_count: Mapped[int] = mapped_column(default=0, nullable=False)
    #: Every fallback that was applied, so a reader can see what was guessed.
    applied_fallbacks: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()
    contributions: Mapped[list["ScoreContribution"]] = relationship(
        back_populates="triage_score", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint(
            "analysis_run_id",
            "policy_digest",
            "input_digest",
            name="uq_triage_score_identity",
        ),
        Index("ix_triage_scores_case_id", "case_id"),
        Index("ix_triage_scores_analysis_run_id", "analysis_run_id"),
    )


class ScoreContribution(Base):
    """One grouped finding's contribution to a triage score.

    The row is the explanation: it names the rule, the findings, the
    weights, the factors, any cap that was applied and the sentence that
    says what happened. It never carries the finding's payload — only the
    identities of the findings it came from, so the evidence stays in one
    place and is never copied.
    """

    __tablename__ = "score_contributions"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    triage_score_id: Mapped[UUID] = mapped_column(
        ForeignKey("triage_scores.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    #: The deterministic identity of the contribution inside its score.
    contribution_id: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The group the contribution came from, and the issue it describes.
    group_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    issue_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(512), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    engines: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    #: The findings that support this contribution. Identities, not payloads.
    supporting_finding_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    contribution_count: Mapped[int] = mapped_column(default=0, nullable=False)

    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    severity_source: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_strength: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_strength_source: Mapped[str] = mapped_column(Text, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    classification_source: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float | None] = mapped_column(nullable=True)
    confidence_source: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_was_fallback: Mapped[bool] = mapped_column(default=False, nullable=False)

    severity_weight: Mapped[float] = mapped_column(nullable=False)
    strength_factor: Mapped[float] = mapped_column(nullable=False)
    confidence_factor: Mapped[float] = mapped_column(nullable=False)
    classification_factor: Mapped[float] = mapped_column(nullable=False)
    corroboration_factor: Mapped[float] = mapped_column(nullable=False)
    corroboration_source: Mapped[str] = mapped_column(Text, nullable=False)
    suppression_factor: Mapped[float] = mapped_column(nullable=False)
    suppression_source: Mapped[str] = mapped_column(Text, nullable=False)

    #: The amount the group would have contributed before the cap and before
    #: the suppression, so a reader can see what was taken out.
    raw_amount: Mapped[float] = mapped_column(nullable=False)
    applied_cap: Mapped[float | None] = mapped_column(nullable=True)
    amount: Mapped[float] = mapped_column(nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    exclusion_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    #: The raw reports the contribution traces to.
    evidence_references: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    #: The engine's own values, reported and never blended in.
    native_scores: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)

    triage_score: Mapped["TriageScore"] = relationship(back_populates="contributions")

    __table_args__ = (
        UniqueConstraint("triage_score_id", "contribution_id", name="uq_score_contribution"),
        Index("ix_score_contributions_triage_score_id", "triage_score_id"),
        Index("ix_score_contributions_case_id", "case_id"),
    )


class OpacityResult(Base):
    """The analysis opacity of one analysed artifact.

    Opacity is a *separate* value from the triage priority and from the
    coverage matrix, and it is stored separately so that it can never be
    read as part of the score. The two components it is made of are stored
    as they were computed, because "the artifact hid things" and "the
    analysis could not look" are different statements.
    """

    __tablename__ = "opacity_results"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    opacity_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    #: SHA-256 over the contributing finding identities.
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)

    score: Mapped[float] = mapped_column(nullable=False)
    #: The artifact-side part: what the artifact itself did to hide.
    concealment_score: Mapped[float] = mapped_column(nullable=False)
    #: The analysis-side part: what the analysis could not do.
    limit_score: Mapped[float] = mapped_column(nullable=False)
    dimension_scores: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    signals: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    contributing_finding_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    contributing_engine_run_ids: Mapped[list[str]] = mapped_column(
        JSONB, default=list, nullable=False
    )
    interpretation: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        UniqueConstraint(
            "analysis_run_id",
            "opacity_schema_version",
            "input_digest",
            name="uq_opacity_result_identity",
        ),
        Index("ix_opacity_results_case_id", "case_id"),
        Index("ix_opacity_results_analysis_run_id", "analysis_run_id"),
    )


class CoverageResult(Base):
    """The coverage matrix of one analysis run.

    It is stored as a matrix and not as a percentage, because the useful
    fact is not "87% covered" but "the DEX was parsed, the certificate
    chain was not read, and the dynamic capture never ran". The modules
    that did not complete are kept as rows with their reasons.
    """

    __tablename__ = "coverage_results"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    artifact_id: Mapped[UUID] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    coverage_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    #: SHA-256 over the engine run identities the matrix was built from.
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)

    #: One row per intended module, with its state and its reason.
    modules: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    intended_module_count: Mapped[int] = mapped_column(default=0, nullable=False)
    succeeded_count: Mapped[int] = mapped_column(default=0, nullable=False)
    partial_count: Mapped[int] = mapped_column(default=0, nullable=False)
    failed_count: Mapped[int] = mapped_column(default=0, nullable=False)
    skipped_count: Mapped[int] = mapped_column(default=0, nullable=False)
    not_applicable_count: Mapped[int] = mapped_column(default=0, nullable=False)
    not_started_count: Mapped[int] = mapped_column(default=0, nullable=False)
    completed_module_percent: Mapped[float] = mapped_column(default=0.0, nullable=False)
    covered_regions: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    gaps: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    #: Engines that are part of the plan but are not integrated in this
    #: release. No analysis was performed for them.
    not_integrated_engines: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    interpretation: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        UniqueConstraint(
            "analysis_run_id",
            "coverage_schema_version",
            "input_digest",
            name="uq_coverage_result_identity",
        ),
        Index("ix_coverage_results_case_id", "case_id"),
        Index("ix_coverage_results_analysis_run_id", "analysis_run_id"),
    )


class ReportRecord(Base):
    """One saved, digest-addressed report.

    Reports are immutable derived content. A report is saved together with
    its full canonical payload: reading it back returns exactly the bytes
    that were saved, not a fresh interpretation of evidence that may have
    changed since. The digest is the content identity, so regenerating over
    an unchanged evidence snapshot returns the existing row instead of
    writing a duplicate; changed evidence writes a new digest and a new row.
    Nothing is ever overwritten, so a historical conclusion survives a later
    analysis or a changed rule set.
    """

    __tablename__ = "reports"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    digest: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    #: The exact report payload that was generated, digest included.
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    export_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    export_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    pdf_object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pdf_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        Index("ix_reports_case_id", "case_id"),
        Index("ix_reports_analysis_run_id", "analysis_run_id"),
    )


class AIBrief(Base):
    """One saved, evidence-grounded AI brief.

    A brief is advisory output. It is stored *beside* canonical evidence,
    never in it: no column here is read by scoring, graph construction,
    normalization or any other analysis stage. Every claim it contains was
    checked against the finding ids of the report it was generated from;
    claims that failed the check are kept in ``rejected_claims`` with the
    reason, so that a refusal is auditable. The refused text stays in the
    stored record but is withheld from ordinary API responses and disclosed
    only on an explicit request.

    The row records the provider, model, prompt template version, prompt
    digest, response digest and the content digest of the report it read, so
    that the exact request can be reconstructed where policy allows.
    """

    __tablename__ = "ai_briefs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    brief_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    #: generated | insufficient_evidence | rejected
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_template_version: Mapped[str] = mapped_column(String(16), nullable=False)
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    response_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    external_transfer: Mapped[bool] = mapped_column(default=False, nullable=False)
    consent_recorded: Mapped[bool] = mapped_column(default=False, nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    claims: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    rejected_claims: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    sections: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        Index("ix_ai_briefs_case_id", "case_id"),
        Index("ix_ai_briefs_analysis_run_id", "analysis_run_id"),
        Index("ix_ai_briefs_report_id", "report_id"),
    )


class AIAssessment(Base):
    """One saved, provenance-labelled AI assessment of a case.

    An assessment is advisory output stored *beside* canonical evidence,
    never in it: no column here is read by scoring, graph construction,
    normalization or any other analysis stage.

    Every statement it keeps declares a provenance (observed, inferred,
    hypothesis, unknown, limitation) and cites finding ids that were checked
    against the report it was generated from. A statement that failed the
    check is kept in ``withheld`` as a *refusal record* — its reason, what it
    claimed to be, what it cited — rather than as an assertion: a refused
    statement is visible for audit, never rendered as analysis output.

    The row records the provider, model, prompt template version, prompt
    digest, response digest and the content digest of the report it read, so
    that the exact request can be reconstructed where policy allows.
    """

    __tablename__ = "ai_assessments"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    assessment_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_run_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    #: generated | insufficient_evidence | rejected
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_template_version: Mapped[str] = mapped_column(String(16), nullable=False)
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    response_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    external_transfer: Mapped[bool] = mapped_column(default=False, nullable=False)
    consent_recorded: Mapped[bool] = mapped_column(default=False, nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    statements: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    #: Refusal records. Metadata only in the API; the text is disclosed on
    #: explicit request and is never presented as an assessment statement.
    withheld: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)

    case: Mapped["Case"] = relationship()

    __table_args__ = (
        Index("ix_ai_assessments_assessment_id", "assessment_id"),
        Index("ix_ai_assessments_case_id", "case_id"),
        Index("ix_ai_assessments_analysis_run_id", "analysis_run_id"),
        Index("ix_ai_assessments_report_id", "report_id"),
    )


# ──────────────────────────────────────────────────────────────────────
# Phase 14: offline threat intelligence, optional providers and lifecycle
# tombstones. Intelligence is derived context, never evidence: a match
# annotates an observation but never rewrites it, and no provider response
# is ever stored as plaintext.
# ──────────────────────────────────────────────────────────────────────


class IntelSnapshot(Base):
    """One imported, versioned offline intelligence snapshot.

    A snapshot is a self-contained STIX 2.1 subset. Only one snapshot is
    active at a time: activation is an explicit, audited operation, so an
    update cannot silently change what every case is matched against.
    """

    __tablename__ = "intel_snapshots"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    snapshot_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    source_version: Mapped[str] = mapped_column(String(128), nullable=False)
    license: Mapped[str] = mapped_column(String(512), nullable=False)
    redistribution_notes: Mapped[str] = mapped_column(Text, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    signature_status: Mapped[str] = mapped_column(String(32), nullable=False)
    object_count: Mapped[int] = mapped_column(default=0, nullable=False)
    indicator_count: Mapped[int] = mapped_column(default=0, nullable=False)
    skipped_count: Mapped[int] = mapped_column(default=0, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    active: Mapped[bool] = mapped_column(default=False, nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    imported_by: Mapped[str] = mapped_column(String(255), nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    indicators: Mapped[list["IntelIndicator"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_intel_snapshots_imported_at", "imported_at"),
        Index("ix_intel_snapshots_active", "active"),
    )


class IntelIndicator(Base):
    """One indicator parsed from an offline snapshot."""

    __tablename__ = "intel_indicators"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("intel_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    stix_id: Mapped[str] = mapped_column(String(128), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_subtype: Mapped[str | None] = mapped_column(String(32), nullable=True)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    value_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    pattern: Mapped[str] = mapped_column(String(4096), nullable=False)
    name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[int | None] = mapped_column(nullable=True)
    labels: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(default=False, nullable=False)
    external_references: Mapped[list[dict]] = mapped_column(JSONB, default=list, nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    snapshot: Mapped["IntelSnapshot"] = relationship(back_populates="indicators")

    __table_args__ = (
        UniqueConstraint("snapshot_id", "stix_id", name="uq_intel_indicator_stix_id"),
        Index("ix_intel_indicators_snapshot_id", "snapshot_id"),
        Index("ix_intel_indicators_value_digest", "value_digest"),
        Index("ix_intel_indicators_type_digest", "indicator_type", "value_digest"),
        Index("ix_intel_indicators_valid_until", "valid_until"),
    )


class IntelProviderConfig(Base):
    """Deployment policy for one fixed-URL external provider."""

    __tablename__ = "intel_provider_configs"

    provider: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(default=False, nullable=False)
    terms_url: Mapped[str] = mapped_column(String(512), nullable=False)
    terms_version: Mapped[str] = mapped_column(String(64), nullable=False)
    license: Mapped[str] = mapped_column(String(512), nullable=False)
    supported_query_types: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    config_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)


class IntelProviderQuery(Base):
    """One provider lookup attempt.

    The raw query value is not stored: only its type and digest. That keeps
    a sensitive URL or hostname out of the query history while preserving
    the ability to audit exactly what was asked (the digest is reproducible
    by the caller).
    """

    __tablename__ = "intel_provider_queries"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    query_type: Mapped[str] = mapped_column(String(32), nullable=False)
    query_value_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    http_status: Mapped[int | None] = mapped_column(nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(nullable=True)
    response_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cache_hit: Mapped[bool] = mapped_column(default=False, nullable=False)
    stale: Mapped[bool] = mapped_column(default=False, nullable=False)
    consent_recorded: Mapped[bool] = mapped_column(default=False, nullable=False)
    consent_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    source_record: Mapped[str | None] = mapped_column(String(512), nullable=True)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    searched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_intel_provider_queries_case_id", "case_id"),
        Index("ix_intel_provider_queries_provider", "provider"),
        Index("ix_intel_provider_queries_searched_at", "searched_at"),
    )


class IntelProviderCache(Base):
    """A case-scoped, encrypted provider response cache.

    The cache is scoped to a case on purpose. A global cache keyed only by
    digest would let a caller learn that another principal had looked up the
    same sample, which is exactly the existence leak the phase forbids.
    """

    __tablename__ = "intel_provider_cache"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    query_type: Mapped[str] = mapped_column(String(32), nullable=False)
    query_value_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    response_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    source_record: Mapped[str | None] = mapped_column(String(512), nullable=True)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "provider",
            "query_type",
            "query_value_digest",
            name="uq_intel_cache_scope",
        ),
        Index("ix_intel_provider_cache_case_id", "case_id"),
        Index("ix_intel_provider_cache_expires_at", "expires_at"),
    )


class YaraPack(Base):
    """A versioned, licensable YARA rule pack.

    The API stores the rule source and its digest; it never compiles or runs
    YARA. Compilation and scanning happen in the worker's isolated process.
    """

    __tablename__ = "yara_packs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    pack_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    license: Mapped[str] = mapped_column(String(512), nullable=False)
    rules_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    rules_text: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="inactive")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (Index("ix_yara_packs_status", "status"),)


class DataTombstone(Base):
    """A durable record that data was deliberately destroyed.

    Tombstones deliberately carry no foreign key to the case: the case row is
    gone, and the tombstone must survive it. A backup restore consults this
    table so that an old bundle cannot resurrect evidence that was
    permanently deleted.
    """

    __tablename__ = "data_tombstones"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID | None] = mapped_column(nullable=True, index=True)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str] = mapped_column(String(128), nullable=False)
    digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        Index("ix_data_tombstones_case_id", "case_id"),
        Index("ix_data_tombstones_object_type", "object_type"),
        Index("ix_data_tombstones_created_at", "created_at"),
    )
