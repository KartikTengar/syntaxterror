"""Phase 03: add job lifecycle enum values.

Revision ID: e4f5a6b7c8d9
Revises: ba49f47eac2e
Create Date: 2026-10-19

PostgreSQL cannot use a value that was added to an enum type in the same
transaction, so the enum values are added in their own revision. The tables and
columns that use the new values are created by the next revision.

The downgrade is reversible: PostgreSQL cannot *remove* a value from an enum
type, so the type is rebuilt from the original value list and the columns that
use it are cast back and forth. This keeps the migration chain reversible,
which the Phase 02 plan requires ("Create reversible database migrations").
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "e4f5a6b7c8d9"
down_revision: Union[str, None] = "ba49f47eac2e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_ANALYSIS_RUN_VALUES = ("QUEUED", "CANCEL_REQUESTED", "RETRY_SCHEDULED", "CANCELLED", "TIMED_OUT")
_ENGINE_RUN_VALUES = ("CANCEL_REQUESTED", "RETRY_SCHEDULED", "CANCELLED", "TIMED_OUT")
_AUDIT_ACTION_VALUES = ("ANALYSIS_CANCEL", "ANALYSIS_RETRY")

# The value lists as they were before this revision.
_ORIGINAL_ANALYSIS_RUN_VALUES = ("PENDING", "RUNNING", "SUCCEEDED", "PARTIAL", "FAILED", "SKIPPED")
_ORIGINAL_ENGINE_RUN_VALUES = (
    "QUEUED",
    "RUNNING",
    "SUCCEEDED",
    "PARTIAL",
    "FAILED",
    "SKIPPED",
)
_ORIGINAL_AUDIT_ACTION_VALUES = (
    "CASE_CREATE",
    "CASE_UPDATE",
    "CASE_DELETE",
    "CASE_SOFT_DELETE",
    "ARTIFACT_UPLOAD",
    "ARTIFACT_COMMIT",
    "ARTIFACT_VERIFY",
    "ARTIFACT_DELETE",
    "ANALYSIS_START",
    "ANALYSIS_COMPLETE",
    "ENGINE_RUN_START",
    "ENGINE_RUN_COMPLETE",
    "MANIFEST_EXPORT",
    "BACKUP_CREATE",
    "BACKUP_RESTORE",
)


def _add_values(type_name: str, values: Sequence[str]) -> None:
    for value in values:
        op.execute(
            sa.text(f"ALTER TYPE {type_name} ADD VALUE IF NOT EXISTS '{value}'")  # noqa: S608
        )


def _rebuild_enum(
    type_name: str, values: Sequence[str], columns: Sequence[tuple[str, str]]
) -> None:
    """Rebuild an enum type without the values this revision added.

    PostgreSQL has no ``ALTER TYPE ... DROP VALUE``, so the type is recreated
    and every column that uses it is cast through ``text``.
    """
    literal = ", ".join(f"'{value}'" for value in values)
    for table, column in columns:
        op.execute(
            sa.text(
                f"ALTER TABLE {table} ALTER COLUMN {column} TYPE text "
                f"USING {column}::text"  # noqa: S608
            )
        )
    op.execute(sa.text(f"DROP TYPE {type_name}"))  # noqa: S608
    op.execute(sa.text(f"CREATE TYPE {type_name} AS ENUM ({literal})"))  # noqa: S608
    for table, column in columns:
        op.execute(
            sa.text(
                f"ALTER TABLE {table} ALTER COLUMN {column} TYPE {type_name} "
                f"USING {column}::{type_name}"  # noqa: S608
            )
        )


def upgrade() -> None:
    _add_values("analysisrunstatus", _ANALYSIS_RUN_VALUES)
    _add_values("enginerunstatus", _ENGINE_RUN_VALUES)
    _add_values("auditaction", _AUDIT_ACTION_VALUES)


def downgrade() -> None:
    _rebuild_enum(
        "analysisrunstatus",
        _ORIGINAL_ANALYSIS_RUN_VALUES,
        [("analysis_runs", "status")],
    )
    _rebuild_enum(
        "enginerunstatus",
        _ORIGINAL_ENGINE_RUN_VALUES,
        [("engine_runs", "status")],
    )
    _rebuild_enum(
        "auditaction",
        _ORIGINAL_AUDIT_ACTION_VALUES,
        [("audit_events", "action")],
    )
