"""Phase 13: saved reports, evidence packages, digests and audit actions.

Revision ID: 13a1b2c3d4e5
Revises: f6a7b8c9d0e1
Create Date: 2026-10-22

The ``reports`` table records one generated report per row. Reports are
immutable derived content: regenerating a report over the same saved
evidence snapshot writes a *new* row with the same digest, and a changed
report writes a new digest. Nothing here is ever overwritten.

The ``auditaction`` enum gains the actions Phase 13 records: report
generation, package export, package verification, brief generation and
brief rejection. Each is a read of persisted evidence plus a write of a
derived record, and each is scoped to one authorized case.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "13a1b2c3d4e5"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_AUDIT_ACTION_VALUES = (
    "REPORT_GENERATE",
    "REPORT_EXPORT",
    "PACKAGE_EXPORT",
    "PACKAGE_VERIFY",
    "BRIEF_GENERATE",
    "BRIEF_REJECTED",
)


def _upgrade() -> None:
    # --- New audit actions --------------------------------------------------
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    # --- Saved reports ------------------------------------------------------
    op.create_table(
        "reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("report_id", sa.String(length=64), nullable=False, unique=True),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("export_id", sa.String(length=64), nullable=True),
        sa.Column("export_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pdf_object_id", sa.String(length=64), nullable=True),
        sa.Column("pdf_digest", sa.String(length=64), nullable=True),
        sa.Column("package_id", sa.String(length=64), nullable=True),
        sa.Column("package_digest", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_reports_case_id", "reports", ["case_id"], unique=False)
    op.create_index(
        "ix_reports_analysis_run_id", "reports", ["analysis_run_id"], unique=False
    )
    op.create_index("ix_reports_export_id", "reports", ["export_id"], unique=False)


def _downgrade() -> None:
    op.drop_index("ix_reports_analysis_run_id", table_name="reports")
    op.drop_index("ix_reports_case_id", table_name="reports")
    op.drop_table("reports")

    # --- Remove the Phase 13 audit actions ----------------------------------
    for value in _AUDIT_ACTION_VALUES:
        op.get_bind().execute(
            sa.text('DELETE FROM "audit_events" WHERE "action" = :value'),
            {"value": value},
        )
    op.execute(
        sa.text(
            """
            DO $$
            DECLARE
                original text;
                temporary text := 'auditaction_phase13_rollback';
            BEGIN
                SELECT string_agg(quote_literal(value), ', ' ORDER BY value)
                INTO original
                FROM unnest(enum_range(NULL::auditaction)) AS e(value)
                WHERE e.value NOT IN (
                    'REPORT_GENERATE', 'REPORT_EXPORT', 'PACKAGE_EXPORT',
                    'PACKAGE_VERIFY', 'BRIEF_GENERATE', 'BRIEF_REJECTED'
                );
                EXECUTE format('CREATE TYPE %I AS ENUM (%s)', temporary, original);
                EXECUTE format(
                    'ALTER TABLE audit_events ALTER COLUMN action TYPE %I '
                    'USING (action::text::%I)', temporary, temporary
                );
                EXECUTE 'DROP TYPE auditaction';
                EXECUTE format('ALTER TYPE %I RENAME TO auditaction', temporary);
            END $$;
            """
        )
    )


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
