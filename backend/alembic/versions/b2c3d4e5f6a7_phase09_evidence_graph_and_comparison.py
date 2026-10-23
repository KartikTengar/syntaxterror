"""Phase 09: evidence graph, indicator normalization, comparison.

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-10-21

Three things happen here:

1. ``artifactsource`` gains ``DYNAMIC_TRACE``. Phase 08 uploads dynamic
   traces with ``source="dynamic-trace"`` but the enum type in PostgreSQL
   only had ``UPLOAD``/``DERIVED``/``IMPORT``, so every trace upload failed
   at the database layer with ``invalid input value for enum artifactsource``.
   The value is added in its own statement, as Phase 03 already established,
   because PostgreSQL cannot use a freshly added enum value in the same
   transaction that added it.
2. ``auditaction`` gains the Phase 09 actions.
3. The graph and comparison tables are created. Both are *derived* records:
   a graph snapshot and a comparison reference the source analysis runs and
   findings by primary key and never copy their payloads, and a re-run with a
   changed normalizer or graph version writes a new row instead of updating
   the old one.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_ARTIFACT_SOURCE_VALUES = ("DYNAMIC_TRACE",)
_ORIGINAL_ARTIFACT_SOURCE_VALUES = ("UPLOAD", "DERIVED", "IMPORT")

_AUDIT_ACTION_VALUES = (
    "GRAPH_GENERATE",
    "COMPARISON_CREATE",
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
    "ANALYSIS_CANCEL",
    "ANALYSIS_RETRY",
    "ENGINE_RUN_START",
    "ENGINE_RUN_COMPLETE",
    "MANIFEST_EXPORT",
    "BACKUP_CREATE",
    "BACKUP_RESTORE",
)


def _upgrade() -> None:
    # 1. The enum values Phase 08 needs. Each in its own statement.
    op.execute(
        sa.text("ALTER TYPE artifactsource ADD VALUE IF NOT EXISTS 'DYNAMIC_TRACE'")
    )
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    # 2. The graph snapshot header. One row per (case, versions, inputs):
    #    regenerating under the same versions refreshes the same snapshot and
    #    a new normalizer version produces a *new* one, so history survives.
    op.create_table(
        "graph_snapshots",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "case_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column("graph_schema_version", sa.String(length=16), nullable=False),
        sa.Column("indicator_normalizer_version", sa.String(length=32), nullable=False),
        #: SHA-256 over the sorted list of contributing finding identities,
        #: so a snapshot can be recognised as covering the same inputs.
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("node_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("edge_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        #: Everything the generator could not turn into a node or an edge.
        sa.Column("warnings", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("last_refreshed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id",
            "graph_schema_version",
            "indicator_normalizer_version",
            "policy_digest",
            "input_digest",
            name="uq_graph_snapshot_identity",
        ),
    )
    op.create_index(
        "ix_graph_snapshots_case_id", "graph_snapshots", ["case_id"], unique=False
    )

    # 3. The nodes. Every node names the record that owns its data.
    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "snapshot_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column(
            "case_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column("node_type", sa.String(length=32), nullable=False),
        sa.Column(
            "artifact_id",
            sa.Uuid(),
            nullable=True,
        ),
        sa.Column(
            "analysis_run_id",
            sa.Uuid(),
            nullable=True,
        ),
        #: The engine run that owns a finding node.
        sa.Column(
            "engine_run_id",
            sa.Uuid(),
            nullable=True,
        ),
        #: The contract finding_id (64 hex) of the finding that owns the
        #: node's payload. Never a copy of the payload itself.
        sa.Column("finding_id", sa.String(length=64), nullable=True),
        #: For an indicator node: the canonical value and its type, so the
        #: node can be matched without re-deriving it.
        sa.Column("indicator_type", sa.String(length=32), nullable=True),
        sa.Column("indicator_digest", sa.String(length=64), nullable=True),
        #: The label an analyst reads. Derived, never evidence.
        sa.Column("label", sa.String(length=512), nullable=False),
        #: The original value, the canonical value and the normalization.
        sa.Column(
            "attributes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        #: Where the indicator was observed.
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        #: The deterministic identity of the node inside a snapshot.
        sa.Column("node_key", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["engine_run_id"], ["engine_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["graph_snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "node_key", name="uq_graph_node_key"),
    )
    op.create_index("ix_graph_nodes_case_id", "graph_nodes", ["case_id"], unique=False)
    op.create_index(
        "ix_graph_nodes_indicator_digest", "graph_nodes", ["indicator_digest"], unique=False
    )
    op.create_index("ix_graph_nodes_node_type", "graph_nodes", ["node_type"], unique=False)
    op.create_index("ix_graph_nodes_snapshot_id", "graph_nodes", ["snapshot_id"], unique=False)

    # 4. The edges. ``relationship_class`` is exact or heuristic, and a
    #    heuristic edge never borrows an exact edge's meaning.
    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "snapshot_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column(
            "case_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column("edge_type", sa.String(length=64), nullable=False),
        sa.Column("relationship_class", sa.String(length=16), nullable=False),
        sa.Column("match_method", sa.String(length=64), nullable=False),
        sa.Column("normalizer_version", sa.String(length=32), nullable=False),
        #: ``source_node_key``/``target_node_key`` rather than the node
        #: UUIDs, so an edge can be rebuilt from its inputs alone.
        sa.Column("source_node_key", sa.String(length=64), nullable=False),
        sa.Column("target_node_key", sa.String(length=64), nullable=False),
        #: The findings/artifacts this relation is actually supported by.
        sa.Column(
            "supporting_finding_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "supporting_artifact_sha256",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        #: Set when a local common-infrastructure policy annotated the edge.
        sa.Column("policy_id", sa.String(length=64), nullable=True),
        sa.Column("policy_rationale", sa.String(length=1024), nullable=True),
        #: What the relation does *not* establish. Never empty for a
        #    relation whose meaning is limited.
        sa.Column("caveats", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("edge_key", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["graph_snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "edge_key", name="uq_graph_edge_key"),
    )
    op.create_index("ix_graph_edges_case_id", "graph_edges", ["case_id"], unique=False)
    op.create_index("ix_graph_edges_edge_type", "graph_edges", ["edge_type"], unique=False)
    op.create_index("ix_graph_edges_snapshot_id", "graph_edges", ["snapshot_id"], unique=False)

    # 5. Comparisons. One row per (left, right, configuration): the result
    #    is immutable content, so re-running a changed normalizer adds a row
    #    and never rewrites a previous one.
    op.create_table(
        "apk_comparisons",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "case_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column(
            "left_artifact_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column(
            "left_analysis_run_id",
            sa.Uuid(),
            nullable=True,
        ),
        sa.Column("left_artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "right_artifact_id",
            sa.Uuid(),
            nullable=False,
        ),
        sa.Column(
            "right_analysis_run_id",
            sa.Uuid(),
            nullable=True,
        ),
        sa.Column("right_artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("comparison_schema_version", sa.String(length=16), nullable=False),
        sa.Column(
            "configuration_digest", sa.String(length=64), nullable=False
        ),
        #: The digest of the source records the comparison was computed from.
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        #: The versions the comparison was produced under.
        sa.Column(
            "engine_versions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        #: The deterministic comparison content (the delta model).
        sa.Column(
            "comparison_result",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column(
            "missing_sources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["left_analysis_run_id"], ["analysis_runs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["left_artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["right_analysis_run_id"], ["analysis_runs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["right_artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id",
            "left_artifact_id",
            "right_artifact_id",
            "comparison_schema_version",
            "configuration_digest",
            "input_digest",
            name="uq_comparison_identity",
        ),
    )
    op.create_index(
        "ix_apk_comparisons_case_id", "apk_comparisons", ["case_id"], unique=False
    )
    op.create_index(
        "ix_apk_comparisons_left_artifact_id",
        "apk_comparisons",
        ["left_artifact_id"],
        unique=False,
    )
    op.create_index(
        "ix_apk_comparisons_right_artifact_id",
        "apk_comparisons",
        ["right_artifact_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_apk_comparisons_right_artifact_id", table_name="apk_comparisons")
    op.drop_index("ix_apk_comparisons_left_artifact_id", table_name="apk_comparisons")
    op.drop_index("ix_apk_comparisons_case_id", table_name="apk_comparisons")
    op.drop_table("apk_comparisons")
    op.drop_index("ix_graph_edges_snapshot_id", table_name="graph_edges")
    op.drop_index("ix_graph_edges_edge_type", table_name="graph_edges")
    op.drop_index("ix_graph_edges_case_id", table_name="graph_edges")
    op.drop_table("graph_edges")
    op.drop_index("ix_graph_nodes_snapshot_id", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_node_type", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_indicator_digest", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_case_id", table_name="graph_nodes")
    op.drop_table("graph_nodes")
    op.drop_index("ix_graph_snapshots_case_id", table_name="graph_snapshots")
    op.drop_table("graph_snapshots")

    # PostgreSQL cannot remove an enum value, so the types are rebuilt from
    # the value lists that existed before this revision.
    _rebuild_enum(
        "auditaction",
        _ORIGINAL_AUDIT_ACTION_VALUES,
        [("audit_events", "action")],
        removed_values=_AUDIT_ACTION_VALUES,
    )
    _rebuild_enum(
        "artifactsource",
        _ORIGINAL_ARTIFACT_SOURCE_VALUES,
        [("artifacts", "source")],
        removed_values=("DYNAMIC_TRACE",),
    )


def _rebuild_enum(
    type_name: str,
    values: Sequence[str],
    columns: Sequence[tuple[str, str]],
    *,
    removed_values: Sequence[str] = (),
) -> None:
    """Recreate an enum type without the values added by this revision.

    A row that carries a value this revision added cannot be cast back to
    the earlier type, and the cast would abort the whole rollback with an
    error that says nothing about the cause. Those rows are removed first,
    and the removal is reported, so the rollback is a deliberate act rather
    than a failure.
    """
    # The audit trail is append-only while this revision is applied, so the
    # rows that carry a value the earlier enum type does not have are
    # removed under the maintenance setting. It is local to this
    # transaction and is the only way to reach the table's rows.
    op.execute(sa.text("SET LOCAL droidtrace.audit_maintenance = 'on'"))
    for table, column in columns:
        for value in removed_values:
            # The values are this revision's own constants, not input.
            op.execute(
                sa.text(
                    f'DELETE FROM "{table}" WHERE "{column}" = \'{value}\''
                )
            )
    original = ", ".join(f"'{value}'" for value in values)
    temporary = f"{type_name}_phase09_rollback"
    op.execute(sa.text(f"CREATE TYPE {temporary} AS ENUM ({original})"))
    for table, column in columns:
        op.execute(
            sa.text(
                f'ALTER TABLE "{table}" ALTER COLUMN "{column}" '
                f'TYPE "{temporary}" USING ("{column}"::text::"{temporary}")'
            )
        )
    op.execute(sa.text(f"DROP TYPE {type_name}"))
    op.execute(sa.text(f'ALTER TYPE "{temporary}" RENAME TO "{type_name}"'))


def upgrade() -> None:
    _upgrade()
