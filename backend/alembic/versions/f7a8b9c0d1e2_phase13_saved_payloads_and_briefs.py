"""Phase 13: saved report payloads and evidence-grounded AI briefs.

Revision ID: f7a8b9c0d1e2
Revises: 13a1b2c3d4e5
Create Date: 2026-10-22

Two changes:

1. ``reports.payload`` stores the exact canonical report that was
   generated. Without it, reading a saved report rebuilt the report from
   evidence that may have changed since — the row's digest would then
   describe bytes that no longer exist. The payload makes the saved
   report reproducible and the digest verifiable.

2. ``ai_briefs`` stores advisory, evidence-grounded narrative output.
   Nothing in this table is read by scoring, graph construction,
   normalization or any other analysis stage. Invalid claims are kept in
   ``rejected_claims`` with their reason rather than silently dropped, so
   a refused claim is visible in the audit trail of the brief.

The downgrade removes both. It refuses to remove report payloads that are
the only copy of a saved report? No: the row and the evidence survive; the
payload column is the derived representation whose loss the downgrade
accepts.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "f7a8b9c0d1e2"
down_revision: Union[str, None] = "13a1b2c3d4e5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _upgrade() -> None:
    op.add_column(
        "reports",
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.alter_column("reports", "payload", server_default=None)

    op.create_table(
        "ai_briefs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("brief_id", sa.String(length=64), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("report_id", sa.String(length=64), nullable=False),
        sa.Column("report_digest", sa.String(length=64), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("prompt_template_version", sa.String(length=16), nullable=False),
        sa.Column("prompt_sha256", sa.String(length=64), nullable=False),
        sa.Column("response_sha256", sa.String(length=64), nullable=True),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "external_transfer",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "consent_recorded",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "claims",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "rejected_claims",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "sections",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "limitations",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("brief_id"),
    )
    op.create_index("ix_ai_briefs_brief_id", "ai_briefs", ["brief_id"], unique=False)
    op.create_index("ix_ai_briefs_case_id", "ai_briefs", ["case_id"], unique=False)
    op.create_index(
        "ix_ai_briefs_analysis_run_id", "ai_briefs", ["analysis_run_id"], unique=False
    )
    op.create_index("ix_ai_briefs_report_id", "ai_briefs", ["report_id"], unique=False)


def _downgrade() -> None:
    op.drop_index("ix_ai_briefs_report_id", table_name="ai_briefs")
    op.drop_index("ix_ai_briefs_analysis_run_id", table_name="ai_briefs")
    op.drop_index("ix_ai_briefs_case_id", table_name="ai_briefs")
    op.drop_index("ix_ai_briefs_brief_id", table_name="ai_briefs")
    op.drop_table("ai_briefs")
    op.drop_column("reports", "payload")


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
