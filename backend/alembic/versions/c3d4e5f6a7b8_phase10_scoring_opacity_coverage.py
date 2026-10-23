"""Phase 10: triage score, analysis opacity and analysis coverage.

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-10-21

Four tables are created, one for each of the three outputs plus the
explanation of the score:

1. ``triage_scores`` — one row per (analysis run, policy digest, input
   digest). The score, the band, the policy that gave it its meaning and
   the counters of what was included, capped, suppressed and refused. The
   identity is the point: recomputing under the same policy over the same
   findings is the same question, and a changed policy writes a *new* row
   instead of rewriting a previous conclusion.
2. ``score_contributions`` — one row per grouped finding, holding the
   weights, the factors, the caps and the sentence that explains the
   contribution. It names the findings it came from and never copies their
   payloads.
3. ``opacity_results`` — the extent to which behaviour could not be
   observed, with its two components kept apart: what the artifact itself
   concealed, and what the analysis could not do.
4. ``coverage_results`` — the matrix of intended modules against what each
   of them actually did.

The ``auditaction`` enum gains the three actions this phase writes.

None of the four tables copies a finding payload. They reference the
findings, the groups and the engine runs that hold the evidence, so the
evidence stays in one place and the raw report stays where it was
preserved.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_AUDIT_ACTION_VALUES = (
    "SCORE_COMPUTE",
    "OPACITY_COMPUTE",
    "COVERAGE_COMPUTE",
)

#: The audit actions that existed before this revision.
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
    "GRAPH_GENERATE",
    "COMPARISON_CREATE",
)


def _upgrade() -> None:
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    # 1. The triage score itself.
    op.create_table(
        "triage_scores",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_schema_version", sa.String(length=16), nullable=False),
        sa.Column("service_version", sa.String(length=32), nullable=False),
        sa.Column("evidence_schema_version", sa.String(length=16), nullable=False),
        sa.Column("normalizer_version", sa.String(length=32), nullable=False),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("band", sa.String(length=32), nullable=False),
        sa.Column("band_meaning", sa.Text(), nullable=False),
        sa.Column("interpretation", sa.Text(), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=False),
        sa.Column("contribution_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("included_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("capped_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("suppressed_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("not_scored_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "truncated_group_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "applied_fallbacks",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "warnings",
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
        sa.ForeignKeyConstraint(["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_run_id",
            "policy_digest",
            "input_digest",
            name="uq_triage_score_identity",
        ),
    )
    op.create_index("ix_triage_scores_case_id", "triage_scores", ["case_id"], unique=False)
    op.create_index(
        "ix_triage_scores_analysis_run_id", "triage_scores", ["analysis_run_id"], unique=False
    )

    # 2. The explanation: one row per grouped finding.
    op.create_table(
        "score_contributions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("triage_score_id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("contribution_id", sa.String(length=64), nullable=False),
        sa.Column("group_id", sa.String(length=64), nullable=True),
        sa.Column("issue_key", sa.String(length=2048), nullable=False),
        sa.Column("rule_id", sa.String(length=512), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column(
            "engines",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "supporting_finding_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("contribution_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("severity_source", sa.Text(), nullable=False),
        sa.Column("evidence_strength", sa.String(length=32), nullable=False),
        sa.Column("evidence_strength_source", sa.Text(), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("classification_source", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("confidence_source", sa.Text(), nullable=False),
        sa.Column("confidence_was_fallback", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("severity_weight", sa.Float(), nullable=False),
        sa.Column("strength_factor", sa.Float(), nullable=False),
        sa.Column("confidence_factor", sa.Float(), nullable=False),
        sa.Column("classification_factor", sa.Float(), nullable=False),
        sa.Column("corroboration_factor", sa.Float(), nullable=False),
        sa.Column("corroboration_source", sa.Text(), nullable=False),
        sa.Column("suppression_factor", sa.Float(), nullable=False),
        sa.Column("suppression_source", sa.Text(), nullable=False),
        sa.Column("raw_amount", sa.Float(), nullable=False),
        sa.Column("applied_cap", sa.Float(), nullable=True),
        sa.Column("amount", sa.Float(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("exclusion_reason", sa.String(length=64), nullable=True),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column(
            "evidence_references",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "native_scores",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.ForeignKeyConstraint(["triage_score_id"], ["triage_scores.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "triage_score_id", "contribution_id", name="uq_score_contribution"
        ),
    )
    op.create_index(
        "ix_score_contributions_triage_score_id", "score_contributions", ["triage_score_id"]
    )
    op.create_index("ix_score_contributions_case_id", "score_contributions", ["case_id"])

    # 3. The analysis opacity, with its two components kept apart.
    op.create_table(
        "opacity_results",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("opacity_schema_version", sa.String(length=16), nullable=False),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("concealment_score", sa.Float(), nullable=False),
        sa.Column("limit_score", sa.Float(), nullable=False),
        sa.Column(
            "dimension_scores",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column(
            "signals",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "contributing_finding_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "contributing_engine_run_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("interpretation", sa.Text(), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=False),
        sa.Column(
            "warnings",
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
        sa.ForeignKeyConstraint(["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_run_id",
            "opacity_schema_version",
            "input_digest",
            name="uq_opacity_result_identity",
        ),
    )
    op.create_index("ix_opacity_results_case_id", "opacity_results", ["case_id"], unique=False)
    op.create_index(
        "ix_opacity_results_analysis_run_id", "opacity_results", ["analysis_run_id"], unique=False
    )

    # 4. The coverage matrix.
    op.create_table(
        "coverage_results",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("coverage_schema_version", sa.String(length=16), nullable=False),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "modules",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("intended_module_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("succeeded_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("partial_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("skipped_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "not_applicable_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("not_started_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "completed_module_percent", sa.Float(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "covered_regions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "gaps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "not_integrated_engines",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("interpretation", sa.Text(), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=False),
        sa.Column(
            "warnings",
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
        sa.ForeignKeyConstraint(["analysis_run_id"], ["analysis_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_run_id",
            "coverage_schema_version",
            "input_digest",
            name="uq_coverage_result_identity",
        ),
    )
    op.create_index("ix_coverage_results_case_id", "coverage_results", ["case_id"], unique=False)
    op.create_index(
        "ix_coverage_results_analysis_run_id", "coverage_results", ["analysis_run_id"], unique=False
    )


def _downgrade() -> None:
    op.drop_index("ix_coverage_results_analysis_run_id", table_name="coverage_results")
    op.drop_index("ix_coverage_results_case_id", table_name="coverage_results")
    op.drop_table("coverage_results")

    op.drop_index("ix_opacity_results_analysis_run_id", table_name="opacity_results")
    op.drop_index("ix_opacity_results_case_id", table_name="opacity_results")
    op.drop_table("opacity_results")

    op.drop_index("ix_score_contributions_case_id", table_name="score_contributions")
    op.drop_index("ix_score_contributions_triage_score_id", table_name="score_contributions")
    op.drop_table("score_contributions")

    op.drop_index("ix_triage_scores_analysis_run_id", table_name="triage_scores")
    op.drop_index("ix_triage_scores_case_id", table_name="triage_scores")
    op.drop_table("triage_scores")

    # PostgreSQL cannot remove an enum value, so the type is rebuilt from
    # the value list that existed before this revision. The audit rows that
    # carry one of this revision's actions are removed first, because they
    # cannot be cast back to the earlier type; the removal is deliberate
    # rather than a failure.
    _rebuild_enum(
        "auditaction",
        _ORIGINAL_AUDIT_ACTION_VALUES,
        [("audit_events", "action")],
        removed_values=_AUDIT_ACTION_VALUES,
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
    and **the removal is reported**: an audit trail that loses rows
    silently is not an audit trail, so the number of removed rows is
    printed to the migration log before the type is rebuilt.
    """
    # The audit trail is append-only while this revision is applied, so the
    # rows that carry a value the earlier enum type does not have are
    # removed under the maintenance setting. It is local to this
    # transaction and is the only way to reach the table's rows.
    op.execute(sa.text("SET LOCAL droidtrace.audit_maintenance = 'on'"))
    for table, column in columns:
        for value in removed_values:
            # The values are this revision's own constants, not input.
            result = op.get_bind().execute(
                sa.text(f"DELETE FROM \"{table}\" WHERE \"{column}\" = :value"),
                {"value": value},
            )
            removed = result.rowcount or 0
            if removed:
                print(
                    f"phase 10 rollback: removed {removed} row(s) from "
                    f'"{table}" whose "{column}" was {value}'
                )
    original = ", ".join(f"'{value}'" for value in values)
    temporary = f"{type_name}_phase10_rollback"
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


def downgrade() -> None:
    _downgrade()
