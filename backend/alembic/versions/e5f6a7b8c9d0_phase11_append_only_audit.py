"""Phase 11: the audit trail and the disposition history become append-only.

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-10-21

Two things happen here.

1. The ``auditaction`` enum gains the actions this phase records: a case
   handover, the download of an artifact, a finding disposition, and the
   refusal of a destructive operation.

2. The ``audit_events`` table and the ``finding_dispositions`` table become
   **append-only at the database level**. A trigger refuses every UPDATE
   and every DELETE on them, so no code path — not a route, not a script,
   not a mistake in a service — can alter what the trail says happened.

   The trigger permits exactly one change: the *unlink* that the deletion
   of a case or of an artifact causes. Both foreign keys are ON DELETE SET
   NULL, so removing the parent nulls the reference in its rows, and that
   is an UPDATE. Everything except those references has to be identical,
   and a reference may only go from a value to NULL.

   There is **no escape hatch**. An earlier draft of this migration let a
   session setting switch the trigger off; a session setting is ordinary,
   so the application could have set it and altered the trail. The
   rollback does not need one: it drops the trigger first, and the
   downgrade of an earlier revision always runs after this one.

   This is *not* a cryptographic tamper-proof guarantee, and it is not
   claimed to be: an operator with the database credentials can drop the
   trigger. What it does guarantee is that the application cannot alter
   its own history, which is the guarantee the workflow needs.
"""

from pathlib import Path
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "e5f6a7b8c9d0"
down_revision: Union[str, None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_AUDIT_ACTION_VALUES = (
    "CASE_OWNERSHIP_TRANSFER",
    "ARTIFACT_DOWNLOAD",
    "FINDING_DISPOSITION",
    "DESTRUCTIVE_DENIED",
)

#: The session setting that the *earlier* drafts used to switch the
#: trigger off. It is no longer honoured: a session setting is ordinary,
#: and the application holds the same credentials as the migration.
MAINTENANCE_SETTING = "droidtrace.audit_maintenance"

#: The guard itself lives in ``alembic/sql/append_only_trigger.sql`` so
#: that the audit trail and the disposition history use one definition.
_TRIGGER_SQL = (
    Path(__file__).resolve().parent.parent / "sql" / "append_only_trigger.sql"
).read_text(encoding="utf-8")

#: The statement-level guard, which refuses a TRUNCATE.
_TRUNCATE_TRIGGER_SQL = (
    Path(__file__).resolve().parent.parent / "sql" / "append_only_truncate_trigger.sql"
).read_text(encoding="utf-8")


def _upgrade() -> None:
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    op.execute(sa.text(_TRIGGER_SQL))
    op.execute(sa.text(_TRUNCATE_TRIGGER_SQL))
    op.execute(
        sa.text(
            "CREATE TRIGGER audit_events_append_only "
            "BEFORE UPDATE OR DELETE ON audit_events "
            "FOR EACH ROW EXECUTE FUNCTION droidtrace_refuse_append_only_mutation()"
        )
    )
    # A TRUNCATE fires no row trigger, so the row-level guard does not
    # see it. Without this statement-level trigger, the one statement
    # that empties the table most completely would be the one the
    # append-only guarantee did not cover.
    op.execute(
        sa.text(
            "CREATE TRIGGER audit_events_append_only_truncate "
            "BEFORE TRUNCATE ON audit_events "
            "FOR EACH STATEMENT EXECUTE FUNCTION droidtrace_refuse_append_only_truncate()"
        )
    )


def _downgrade() -> None:
    # The trigger goes first: the rollback below removes the rows that
    # carry a value the earlier enum type does not have, and it does so
    # as a deliberate, reviewed act rather than through a switch that the
    # application could also flip.
    op.execute(sa.text("DROP TRIGGER IF EXISTS audit_events_append_only_truncate ON audit_events"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS droidtrace_refuse_append_only_truncate()"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS droidtrace_refuse_append_only_mutation()"))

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
                temporary text := 'auditaction_phase11_rollback';
            BEGIN
                SELECT string_agg(quote_literal(value), ', ' ORDER BY value)
                INTO original
                FROM unnest(enum_range(NULL::auditaction)) AS e(value)
                WHERE e.value NOT IN (
                    'CASE_OWNERSHIP_TRANSFER', 'ARTIFACT_DOWNLOAD',
                    'FINDING_DISPOSITION', 'DESTRUCTIVE_DENIED'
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
