"""Phase 15: the case-scoped AI assessment (ADR-023).

Revision ID: b7c8d9e0f1a2
Revises: a9b0c1d2e3f4
Create Date: 2026-10-25

Two changes:

1. ``ai_assessments`` stores advisory, provenance-labelled analysis output.
   Nothing in this table is read by scoring, graph construction,
   normalization or any other analysis stage. A statement whose citations
   could not be verified is kept in ``withheld`` as a refusal record — the
   reason, the claimed provenance and the citations — rather than as an
   assertion, so a refused statement is visible without ever being rendered
   as analysis output.

2. Two audit actions record the generation and its refusals. PostgreSQL has
   no ``ALTER TYPE ... DROP VALUE``; the values are additive, and a downgrade
   leaves them in the type because removing an enum value would require
   rewriting the append-only audit history, which this project does not do.

The table deliberately duplicates the report identity (``report_id`` and
``report_digest``) instead of joining to ``reports``: an assessment must stay
readable and verifiable after a report row is pruned by retention, and its
digest records exactly which saved report it read.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "b7c8d9e0f1a2"
down_revision: str | None = "a9b0c1d2e3f4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_AUDIT_ACTION_VALUES = (
    "AI_ASSESSMENT_GENERATE",
    "AI_ASSESSMENT_REJECTED",
)


def _upgrade() -> None:
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    op.create_table(
        "ai_assessments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("assessment_id", sa.String(length=64), nullable=False),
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
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "statements",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "withheld",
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
        sa.UniqueConstraint("assessment_id"),
    )
    op.create_index(
        "ix_ai_assessments_assessment_id", "ai_assessments", ["assessment_id"], unique=False
    )
    op.create_index("ix_ai_assessments_case_id", "ai_assessments", ["case_id"], unique=False)
    op.create_index(
        "ix_ai_assessments_analysis_run_id",
        "ai_assessments",
        ["analysis_run_id"],
        unique=False,
    )
    op.create_index("ix_ai_assessments_report_id", "ai_assessments", ["report_id"], unique=False)


def _downgrade() -> None:
    op.drop_index("ix_ai_assessments_report_id", table_name="ai_assessments")
    op.drop_index("ix_ai_assessments_analysis_run_id", table_name="ai_assessments")
    op.drop_index("ix_ai_assessments_case_id", table_name="ai_assessments")
    op.drop_index("ix_ai_assessments_assessment_id", table_name="ai_assessments")
    op.drop_table("ai_assessments")
    # The two audit action values stay in the enum type: PostgreSQL cannot
    # drop a value, and rewriting the append-only audit history to remove one
    # would break the very guarantee the history exists to provide.


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
