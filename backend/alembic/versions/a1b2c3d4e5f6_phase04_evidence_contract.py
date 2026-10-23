"""Phase 04: the normalized evidence contract.

Revision ID: a1b2c3d4e5f6
Revises: f5a6b7c8d9e0
Create Date: 2026-10-20

Creates:
  * ``findings``               — the normalized view of an engine observation
  * ``finding_groups``         — duplicate and corroboration groups
  * ``finding_group_members``  — the observations inside a group
  * ``engine_run_reports``     — one preserved raw report per execution attempt
  * ``normalization_runs``     — the history of how a report was normalized

Extends:
  * ``engine_runs`` — the digests, the versions and the coverage of the run
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "f5a6b7c8d9e0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- engine_runs: the idempotency key becomes job-scoped ----------------
    # The key identifies the logical operation inside a job. It was unique
    # across the whole table, which made a second job over the same artifact
    # fail with a uniqueness violation instead of running.
    op.drop_constraint("uq_engine_run_idempotency", "engine_runs", type_="unique")
    op.create_unique_constraint(
        "uq_engine_run_idempotency", "engine_runs", ["analysis_run_id", "idempotency_key"]
    )

    # --- engine_runs: the evidence metadata ---------------------------------
    op.add_column("engine_runs", sa.Column("raw_output_sha256", sa.String(length=64), nullable=True))
    op.add_column("engine_runs", sa.Column("raw_output_size_bytes", sa.Integer(), nullable=True))
    op.add_column("engine_runs", sa.Column("raw_output_format", sa.String(length=128), nullable=True))
    op.add_column("engine_runs", sa.Column("tool_version", sa.String(length=64), nullable=True))
    op.add_column("engine_runs", sa.Column("tool_digest", sa.String(length=128), nullable=True))
    op.add_column("engine_runs", sa.Column("adapter_version", sa.String(length=32), nullable=True))
    op.add_column("engine_runs", sa.Column("normalizer_version", sa.String(length=32), nullable=True))
    op.add_column("engine_runs", sa.Column("ruleset_digest", sa.String(length=64), nullable=True))
    op.add_column("engine_runs", sa.Column("input_type", sa.String(length=64), nullable=True))
    op.add_column(
        "engine_runs",
        sa.Column(
            "execution_config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "engine_runs",
        sa.Column(
            "engine_metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )

    # --- normalization_runs --------------------------------------------------
    op.create_table(
        "normalization_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("engine_run_id", sa.Uuid(), nullable=False),
        sa.Column("raw_output_object_id", sa.String(length=64), nullable=False),
        sa.Column("raw_output_sha256", sa.String(length=64), nullable=False),
        sa.Column("raw_output_format", sa.String(length=128), nullable=False),
        sa.Column("normalizer_version", sa.String(length=32), nullable=False),
        sa.Column("contract_version", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("findings_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["engine_run_id"], ["engine_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_normalization_runs_analysis_run_id", "normalization_runs", ["analysis_run_id"]
    )
    op.create_index(
        "ix_normalization_runs_engine_run_id", "normalization_runs", ["engine_run_id"]
    )
    op.create_index("ix_normalization_runs_created_at", "normalization_runs", ["created_at"])

    # --- engine_run_reports ---------------------------------------------------
    op.create_table(
        "engine_run_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("engine_run_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("raw_output_object_id", sa.String(length=64), nullable=False),
        sa.Column("raw_output_sha256", sa.String(length=64), nullable=False),
        sa.Column("raw_output_size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("raw_output_format", sa.String(length=128), nullable=False),
        sa.Column("raw_output_schema_version", sa.String(length=64), nullable=True),
        sa.Column("engine", sa.String(length=50), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=True),
        sa.Column("tool_digest", sa.String(length=128), nullable=True),
        sa.Column("adapter_version", sa.String(length=32), nullable=True),
        sa.Column("normalizer_version", sa.String(length=32), nullable=True),
        sa.Column("ruleset_version", sa.String(length=128), nullable=True),
        sa.Column("ruleset_digest", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["engine_run_id"], ["engine_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("engine_run_id", "attempt_number", name="uq_engine_run_report_attempt"),
    )
    op.create_index("ix_engine_run_reports_engine_run_id", "engine_run_reports", ["engine_run_id"])
    op.create_index(
        "ix_engine_run_reports_analysis_run_id", "engine_run_reports", ["analysis_run_id"]
    )
    op.create_index("ix_engine_run_reports_created_at", "engine_run_reports", ["created_at"])

    # --- findings -------------------------------------------------------------
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("engine_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("normalization_id", sa.Uuid(), nullable=True),
        sa.Column("contract_version", sa.String(length=16), nullable=False),
        sa.Column("normalizer_version", sa.String(length=32), nullable=False),
        sa.Column("finding_id", sa.String(length=64), nullable=False),
        sa.Column("engine", sa.String(length=50), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("ruleset_version", sa.String(length=128), nullable=True),
        sa.Column("rule_id", sa.String(length=512), nullable=False),
        sa.Column("rule_version", sa.String(length=128), nullable=True),
        sa.Column("rule_title", sa.String(length=512), nullable=True),
        sa.Column("title", sa.String(length=1024), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("native_severity", sa.String(length=128), nullable=True),
        sa.Column("native_score", sa.Float(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("evidence_strength", sa.String(length=32), nullable=False),
        sa.Column("evidence_classification", sa.String(length=32), nullable=False),
        sa.Column("source_artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_location", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("issue_key", sa.String(length=2048), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "provenance",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "mitre_attack",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("triage_status", sa.String(length=32), nullable=False),
        sa.Column("raw_output_object_id", sa.String(length=64), nullable=True),
        sa.Column("raw_output_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["engine_run_id"], ["engine_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["normalization_id"], ["normalization_runs.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "engine_run_id",
            "normalizer_version",
            "finding_id",
            name="uq_finding_engine_run_normalizer",
        ),
    )
    op.create_index("ix_findings_analysis_run_id", "findings", ["analysis_run_id"])
    op.create_index("ix_findings_engine_run_id", "findings", ["engine_run_id"])
    op.create_index("ix_findings_artifact_id", "findings", ["artifact_id"])
    op.create_index("ix_findings_finding_id", "findings", ["finding_id"])
    op.create_index("ix_findings_issue_key", "findings", ["issue_key"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_category", "findings", ["category"])
    op.create_index("ix_findings_created_at", "findings", ["created_at"])

    # --- finding_groups -------------------------------------------------------
    op.create_table(
        "finding_groups",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("issue_key", sa.String(length=2048), nullable=False),
        sa.Column("primary_finding_id", sa.String(length=64), nullable=False),
        sa.Column(
            "distinct_engines",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("member_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "constitutes_confirmation",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("analysis_run_id", "group_id", name="uq_finding_group_run"),
    )
    op.create_index("ix_finding_groups_analysis_run_id", "finding_groups", ["analysis_run_id"])
    op.create_index("ix_finding_groups_artifact_id", "finding_groups", ["artifact_id"])
    op.create_index("ix_finding_groups_kind", "finding_groups", ["kind"])

    # --- finding_group_members ------------------------------------------------
    op.create_table(
        "finding_group_members",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.String(length=64), nullable=False),
        sa.Column("engine", sa.String(length=50), nullable=False),
        sa.Column("relation", sa.String(length=64), nullable=False),
        sa.Column(
            "independently_conclusive",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["group_id"], ["finding_groups.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("group_id", "finding_id", name="uq_finding_group_member"),
    )
    op.create_index("ix_finding_group_members_group_id", "finding_group_members", ["group_id"])
    op.create_index("ix_finding_group_members_finding_id", "finding_group_members", ["finding_id"])


def downgrade() -> None:
    op.drop_constraint("uq_engine_run_idempotency", "engine_runs", type_="unique")
    op.create_unique_constraint("uq_engine_run_idempotency", "engine_runs", ["idempotency_key"])

    op.drop_table("finding_group_members")
    op.drop_table("finding_groups")
    op.drop_table("findings")
    op.drop_table("engine_run_reports")
    op.drop_table("normalization_runs")

    for column in (
        "engine_metadata",
        "execution_config",
        "input_type",
        "ruleset_digest",
        "normalizer_version",
        "adapter_version",
        "tool_digest",
        "tool_version",
        "raw_output_format",
        "raw_output_size_bytes",
        "raw_output_sha256",
    ):
        op.drop_column("engine_runs", column)
