"""Phase 11: case ownership, so that authorization has something to check.

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-10-21

A case gains a ``created_by`` column: the principal that created it, and
the only principal that may act on it without holding the admin role.

The column is added with a server default of ``local-user``, the identity
of the implicit local principal. That default is what the existing rows
receive, and it is deliberate:

* a **local workstation** has one implicit user, and that user owns the
  cases it created before this revision. Nothing changes for it;
* a **hosted deployment** that has cases from before this revision now has
  cases owned by ``local-user``, which no API key principal matches. They
  are reachable by an admin and by nobody else until they are handed over.

The alternative — leaving the legacy rows unowned and letting every
principal reach them — would keep the old behaviour exactly, and the old
behaviour is the one this phase exists to close. Failing closed is the
safe direction: a case that becomes temporarily unreachable is a workflow
problem, and a case that stays reachable to everyone is a disclosure.

A case created through the API always records the *actual* principal, so
the default only ever applies to rows that no principal claimed.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "d4e5f6a7b8c9"
down_revision: Union[str, None] = "c3d4e5f6a7b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The identity of the implicit local principal. It is the owner of every
#: case that no principal has claimed.
LOCAL_PRINCIPAL_ID = "local-user"


#: The name the ownership column keeps while the revision is rolled back.
#:
#: The column is *renamed* rather than dropped, so a rollback and a
#: roll-forward do not silently hand every case to the local principal:
#: the owners are still there when the revision comes back.
ROLLED_BACK_COLUMN = "created_by_phase11_owner"


def _upgrade() -> None:
    # A rollback left the owners under the rolled-back name: they are
    # restored rather than replaced.
    exists = op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM information_schema.columns "
            "WHERE table_name = 'cases' AND column_name = :name"
        ),
        {"name": ROLLED_BACK_COLUMN},
    ).first()
    if exists is not None:
        op.execute(
            sa.text(
                f'ALTER TABLE cases RENAME COLUMN "{ROLLED_BACK_COLUMN}" TO "created_by"'
            )
        )
        op.get_bind().execute(
            sa.text("UPDATE cases SET created_by = :owner WHERE created_by IS NULL"),
            {"owner": LOCAL_PRINCIPAL_ID},
        )
    else:
        op.add_column(
            "cases",
            sa.Column(
                "created_by",
                sa.String(length=255),
                nullable=False,
                server_default=LOCAL_PRINCIPAL_ID,
            ),
        )
    op.create_index("ix_cases_created_by", "cases", ["created_by"], unique=False)


def _downgrade() -> None:
    op.drop_index("ix_cases_created_by", table_name="cases")
    # The column is renamed rather than dropped: a rollback that threw the
    # ownership away would hand every case to the local principal when it
    # was rolled forward again.
    op.execute(
        sa.text(f'ALTER TABLE cases RENAME COLUMN "created_by" TO "{ROLLED_BACK_COLUMN}"')
    )


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
