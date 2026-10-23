"""Phase 11: the analyst's disposition of a finding.

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-10-21

The table records what an analyst concluded about a finding, and it records
it **beside** the finding rather than inside it: the finding is the
engine's observation, and its payload is never rewritten by an analyst.

The history is append-only in the application. A disposition is never
edited, and a change of mind is a *new* row whose ``previous_status``
names the one it replaced. The current status of a finding is therefore
the latest disposition, and the sequence of dispositions reconstructs how
the analyst's view of it evolved.
"""

from pathlib import Path
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, None] = "e5f6a7b8c9d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


#: The same guard the audit trail uses; see
#: ``alembic/sql/append_only_trigger.sql``.
_TRIGGER_SQL = (
    Path(__file__).resolve().parent.parent / "sql" / "append_only_trigger.sql"
).read_text(encoding="utf-8")

#: The statement-level guard, which refuses a TRUNCATE.
_TRUNCATE_TRIGGER_SQL = (
    Path(__file__).resolve().parent.parent / "sql" / "append_only_truncate_trigger.sql"
).read_text(encoding="utf-8")


def _upgrade() -> None:
    op.create_table(
        "finding_dispositions",
        sa.Column("id", sa.Uuid(), nullable=False),
        # The references are nullable and are unlinked rather than
        # cascaded: the append-only guard refuses a DELETE, and a cascade
        # is a DELETE. A case that is removed leaves its disposition
        # history behind, with the reference to the removed case set to
        # NULL, exactly as the audit trail does.
        sa.Column("case_id", sa.Uuid(), nullable=True),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=True),
        sa.Column("finding_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"], ["analysis_runs.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_finding_dispositions_case_id", "finding_dispositions", ["case_id"], unique=False
    )
    op.create_index(
        "ix_finding_dispositions_analysis_run_id",
        "finding_dispositions",
        ["analysis_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_finding_dispositions_finding_id",
        "finding_dispositions",
        ["finding_id"],
        unique=False,
    )
    # The history is append-only: the trigger that the audit table uses
    # protects this one too. The function is (re)created here as well, so
    # that this revision does not depend on the previous one having left
    # a particular definition behind. The downgrade of the previous
    # revision drops the function only after this one dropped its
    # trigger.
    op.execute(sa.text(_TRIGGER_SQL))
    op.execute(sa.text(_TRUNCATE_TRIGGER_SQL))
    op.execute(
        sa.text(
            "CREATE TRIGGER finding_dispositions_append_only "
            "BEFORE UPDATE OR DELETE ON finding_dispositions "
            "FOR EACH ROW EXECUTE FUNCTION droidtrace_refuse_append_only_mutation()"
        )
    )
    # A TRUNCATE fires no row trigger; the statement-level guard refuses
    # it, exactly as it does for the audit trail.
    op.execute(
        sa.text(
            "CREATE TRIGGER finding_dispositions_append_only_truncate "
            "BEFORE TRUNCATE ON finding_dispositions "
            "FOR EACH STATEMENT EXECUTE FUNCTION droidtrace_refuse_append_only_truncate()"
        )
    )


def _downgrade() -> None:
    op.execute(
        sa.text(
            "DROP TRIGGER IF EXISTS finding_dispositions_append_only_truncate "
            "ON finding_dispositions"
        )
    )
    op.execute(
        sa.text("DROP TRIGGER IF EXISTS finding_dispositions_append_only ON finding_dispositions")
    )
    op.drop_index("ix_finding_dispositions_finding_id", table_name="finding_dispositions")
    op.drop_index(
        "ix_finding_dispositions_analysis_run_id", table_name="finding_dispositions"
    )
    op.drop_index("ix_finding_dispositions_case_id", table_name="finding_dispositions")
    op.drop_table("finding_dispositions")


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
