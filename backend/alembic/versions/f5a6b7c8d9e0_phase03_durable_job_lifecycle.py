"""Phase 03: durable job lifecycle (leases, attempts, heartbeats, transitions).

Revision ID: f5a6b7c8d9e0
Revises: e4f5a6b7c8d9
Create Date: 2026-10-19

Creates:
  * ``engine_run_attempts``   — append-only execution history per task
  * ``worker_heartbeats``     — worker liveness evidence
  * ``job_state_transitions`` — append-only state transition log

Extends:
  * ``engine_runs``   — outcome, error category, lease, fencing token, attempts
  * ``analysis_runs`` — idempotency key, cancellation, retry counter
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "f5a6b7c8d9e0"
down_revision: Union[str, None] = "e4f5a6b7c8d9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


engine_outcome = postgresql.ENUM(
    "NOT_STARTED",
    "SUCCEEDED_WITH_FINDINGS",
    "SUCCEEDED_NO_FINDINGS",
    "PARTIAL",
    "UNSUPPORTED_INPUT",
    "UNSUPPORTED_CAPABILITY",
    "TIMEOUT",
    "CANCELLED",
    "TOOL_UNAVAILABLE",
    "TOOL_FAILURE",
    "INVALID_OUTPUT",
    "INFRASTRUCTURE_FAILURE",
    name="engineoutcome",
    create_type=False,
)

error_category = postgresql.ENUM(
    "NONE",
    "TRANSIENT",
    "PERMANENT",
    "TIMEOUT",
    "CANCELLED",
    "TOOL_MISSING",
    "INVALID_OUTPUT",
    "INFRASTRUCTURE",
    name="errorcategory",
    create_type=False,
)


def upgrade() -> None:
    engine_outcome.create(op.get_bind(), checkfirst=True)
    error_category.create(op.get_bind(), checkfirst=True)

    # --- engine_runs: lease, attempts and honest outcome ---------------------
    op.add_column(
        "engine_runs",
        sa.Column(
            "outcome",
            engine_outcome,
            nullable=False,
            server_default=sa.text("'NOT_STARTED'"),
        ),
    )
    op.add_column(
        "engine_runs",
        sa.Column(
            "error_category",
            error_category,
            nullable=False,
            server_default=sa.text("'NONE'"),
        ),
    )
    op.add_column("engine_runs", sa.Column("error_detail", sa.Text(), nullable=True))
    op.add_column(
        "engine_runs", sa.Column("attempts", sa.Integer(), nullable=False, server_default="0")
    )
    op.add_column(
        "engine_runs",
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
    )
    op.add_column(
        "engine_runs", sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "engine_runs", sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("engine_runs", sa.Column("dispatch_token", sa.String(length=64), nullable=True))
    op.add_column(
        "engine_runs", sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("engine_runs", sa.Column("cancel_reason", sa.String(length=512), nullable=True))
    op.add_column(
        "engine_runs", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("engine_runs", sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "engine_runs", sa.Column("queue_published_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "engine_runs",
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_engine_runs_lease_expires_at", "engine_runs", ["lease_expires_at"], unique=False
    )
    op.create_index(
        "ix_engine_runs_queue_published_at", "engine_runs", ["queue_published_at"], unique=False
    )
    op.create_index("ix_engine_runs_created_at", "engine_runs", ["created_at"], unique=False)

    # --- analysis_runs: idempotency and cancellation ------------------------
    op.add_column("analysis_runs", sa.Column("idempotency_key", sa.String(length=128), nullable=True))
    op.add_column("analysis_runs", sa.Column("requested_by", sa.String(length=255), nullable=True))
    op.add_column(
        "analysis_runs", sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("analysis_runs", sa.Column("cancel_reason", sa.String(length=512), nullable=True))
    op.add_column(
        "analysis_runs", sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0")
    )
    op.add_column(
        "analysis_runs",
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_analysis_runs_idempotency_key",
        "analysis_runs",
        ["idempotency_key"],
        unique=True,
    )
    op.create_index(
        "ix_analysis_runs_created_at", "analysis_runs", ["created_at"], unique=False
    )

    # --- engine_run_attempts -------------------------------------------------
    op.create_table(
        "engine_run_attempts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("engine_run_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("worker_id", sa.String(length=255), nullable=True),
        sa.Column(
            "status",
            postgresql.ENUM(
                "QUEUED",
                "RUNNING",
                "CANCEL_REQUESTED",
                "RETRY_SCHEDULED",
                "SUCCEEDED",
                "PARTIAL",
                "FAILED",
                "SKIPPED",
                "CANCELLED",
                "TIMED_OUT",
                name="enginerunstatus",
                create_type=False,
            ),
            nullable=False,
            server_default=sa.text("'RUNNING'"),
        ),
        sa.Column(
            "outcome",
            engine_outcome,
            nullable=False,
            server_default=sa.text("'NOT_STARTED'"),
        ),
        sa.Column(
            "error_category",
            error_category,
            nullable=False,
            server_default=sa.text("'NONE'"),
        ),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("stdout_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("stderr_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("stdout_truncated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("stderr_truncated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("tool_path", sa.String(length=512), nullable=True),
        sa.Column("tool_version", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(
            ["engine_run_id"], ["engine_runs.id"], ondelete="CASCADE", name="fk_attempt_engine_run"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "engine_run_id", "attempt_number", name="uq_engine_run_attempt_number"
        ),
    )
    op.create_index(
        "ix_engine_run_attempts_engine_run_id",
        "engine_run_attempts",
        ["engine_run_id"],
        unique=False,
    )

    # --- worker_heartbeats ---------------------------------------------------
    op.create_table(
        "worker_heartbeats",
        sa.Column("worker_id", sa.String(length=255), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("current_engine_run_id", sa.Uuid(), nullable=True),
        sa.Column("jobs_completed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("jobs_failed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("concurrency", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.PrimaryKeyConstraint("worker_id"),
    )
    op.create_index(
        "ix_worker_heartbeats_last_seen_at",
        "worker_heartbeats",
        ["last_seen_at"],
        unique=False,
    )

    # --- job_state_transitions ----------------------------------------------
    op.create_table(
        "job_state_transitions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=True),
        sa.Column("engine_run_id", sa.Uuid(), nullable=True),
        sa.Column("from_state", sa.String(length=50), nullable=False),
        sa.Column("to_state", sa.String(length=50), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.String(length=512), nullable=True),
        sa.Column("attempt_number", sa.Integer(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"],
            ["analysis_runs.id"],
            ondelete="CASCADE",
            name="fk_transition_analysis_run",
        ),
        sa.ForeignKeyConstraint(
            ["engine_run_id"],
            ["engine_runs.id"],
            ondelete="CASCADE",
            name="fk_transition_engine_run",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_job_state_transitions_analysis_run_id",
        "job_state_transitions",
        ["analysis_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_job_state_transitions_engine_run_id",
        "job_state_transitions",
        ["engine_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_job_state_transitions_occurred_at",
        "job_state_transitions",
        ["occurred_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("job_state_transitions")
    op.drop_table("worker_heartbeats")
    op.drop_table("engine_run_attempts")

    op.drop_index("ix_analysis_runs_idempotency_key", table_name="analysis_runs")
    op.drop_column("analysis_runs", "retry_count")
    op.drop_column("analysis_runs", "cancel_reason")
    op.drop_column("analysis_runs", "cancel_requested_at")
    op.drop_column("analysis_runs", "requested_by")
    op.drop_column("analysis_runs", "idempotency_key")
    op.drop_column("analysis_runs", "created_at")

    op.drop_index("ix_engine_runs_queue_published_at", table_name="engine_runs")
    op.drop_index("ix_engine_runs_lease_expires_at", table_name="engine_runs")
    op.drop_index("ix_engine_runs_created_at", table_name="engine_runs")
    for column in (
        # The created_at columns are dropped with the rest: leaving them
        # behind makes the next upgrade fail with a duplicate column, and
        # a rollback that cannot be rolled forward is not a rollback.
        "created_at",
        "queue_published_at",
        "deadline_at",
        "next_attempt_at",
        "cancel_reason",
        "cancel_requested_at",
        "dispatch_token",
        "last_heartbeat_at",
        "lease_expires_at",
        "max_attempts",
        "attempts",
        "error_detail",
        "error_category",
        "outcome",
    ):
        op.drop_column("engine_runs", column)

    error_category.drop(op.get_bind(), checkfirst=True)
    engine_outcome.drop(op.get_bind(), checkfirst=True)
