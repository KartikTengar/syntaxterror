"""Phase 14: offline threat intelligence, provider cache and lifecycle tombstones.

Revision ID: a9b0c1d2e3f4
Revises: f7a8b9c0d1e2
Create Date: 2026-10-23

The tables added here keep intelligence separate from evidence:

* an offline STIX snapshot is versioned and activated explicitly;
* provider responses are cached per case and encrypted at rest;
* YARA packs are stored, never compiled, by the API;
* a tombstone survives the case row so a restored backup cannot bring
  deliberately destroyed data back.

The provider rows are seeded disabled. Enabling one is an audited product
decision, not a migration side effect.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "a9b0c1d2e3f4"
down_revision: str | None = "f7a8b9c0d1e2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_AUDIT_ACTION_VALUES = (
    "INTEL_SNAPSHOT_IMPORT",
    "INTEL_SNAPSHOT_ACTIVATE",
    "INTEL_LOOKUP",
    "INTEL_PROVIDER_CONFIG",
    "INTEL_CACHE_PURGE",
    "INTEL_EXPORT",
    "YARA_PACK_CREATE",
    "YARA_PACK_ACTIVATE",
    "RETENTION_PRUNED",
    "DATA_TOMBSTONE",
)

_PROVIDERS = (
    (
        "malwarebazaar",
        "https://bazaar.abuse.ch/",
        "community-terms-2026-10",
        "Provider dataset terms apply; no redistribution is implied.",
        '["sha256"]',
        "646ca3e5c7d98dac07fe94139c9d5458d9a69a965daee821e876d557e0f41f38",
    ),
    (
        "urlhaus",
        "https://urlhaus.abuse.ch/",
        "community-terms-2026-10",
        "Provider dataset terms apply; no redistribution is implied.",
        '["url","domain","ipv4","ipv6"]',
        "a6aca4c1e887cc9ccbf9788b2454c281ee8c7209629d46e421c4af9b2dac39cd",
    ),
)


def _upgrade() -> None:
    for value in _AUDIT_ACTION_VALUES:
        op.execute(sa.text(f"ALTER TYPE auditaction ADD VALUE IF NOT EXISTS '{value}'"))

    op.create_table(
        "intel_snapshots",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("source", sa.String(length=512), nullable=False),
        sa.Column("source_version", sa.String(length=128), nullable=False),
        sa.Column("license", sa.String(length=512), nullable=False),
        sa.Column("redistribution_notes", sa.Text(), nullable=False),
        sa.Column("schema_version", sa.String(length=32), nullable=False),
        sa.Column("bundle_sha256", sa.String(length=64), nullable=False),
        sa.Column("signature_status", sa.String(length=32), nullable=False),
        sa.Column("object_count", sa.Integer(), nullable=False),
        sa.Column("indicator_count", sa.Integer(), nullable=False),
        sa.Column("skipped_count", sa.Integer(), nullable=False),
        sa.Column("warnings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("imported_by", sa.String(length=255), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id"),
        sa.UniqueConstraint("bundle_sha256"),
    )
    op.create_index("ix_intel_snapshots_snapshot_id", "intel_snapshots", ["snapshot_id"])
    op.create_index("ix_intel_snapshots_bundle_sha256", "intel_snapshots", ["bundle_sha256"])
    op.create_index("ix_intel_snapshots_imported_at", "intel_snapshots", ["imported_at"])
    op.create_index("ix_intel_snapshots_active", "intel_snapshots", ["active"])
    op.execute(
        sa.text(
            "CREATE UNIQUE INDEX uq_intel_snapshots_one_active "
            "ON intel_snapshots (active) WHERE active"
        )
    )

    op.create_table(
        "intel_indicators",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("stix_id", sa.String(length=128), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("indicator_subtype", sa.String(length=32), nullable=True),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("value_digest", sa.String(length=64), nullable=False),
        sa.Column("pattern", sa.String(length=4096), nullable=False),
        sa.Column("name", sa.String(length=512), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("labels", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("external_references", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id"], ["intel_snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "stix_id", name="uq_intel_indicator_stix_id"),
    )
    op.create_index("ix_intel_indicators_snapshot_id", "intel_indicators", ["snapshot_id"])
    op.create_index("ix_intel_indicators_value_digest", "intel_indicators", ["value_digest"])
    op.create_index(
        "ix_intel_indicators_type_digest", "intel_indicators", ["indicator_type", "value_digest"]
    )
    op.create_index("ix_intel_indicators_valid_until", "intel_indicators", ["valid_until"])

    op.create_table(
        "intel_provider_configs",
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("terms_url", sa.String(length=512), nullable=False),
        sa.Column("terms_version", sa.String(length=64), nullable=False),
        sa.Column("license", sa.String(length=512), nullable=False),
        sa.Column("supported_query_types", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("config_digest", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("provider"),
    )
    op.get_bind().execute(
        sa.text(
            "INSERT INTO intel_provider_configs "
            "(provider, enabled, terms_url, terms_version, license, "
            " supported_query_types, config_digest, updated_at, updated_by) "
            "VALUES (:provider, false, :terms_url, :terms_version, :license, "
            " CAST(:types AS jsonb), :digest, now(), 'migration')"
        ),
        [
            {
                "provider": provider,
                "terms_url": terms_url,
                "terms_version": terms_version,
                "license": license,
                "types": types,
                "digest": digest,
            }
            for provider, terms_url, terms_version, license, types, digest in _PROVIDERS
        ],
    )

    op.create_table(
        "intel_provider_queries",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("query_type", sa.String(length=32), nullable=False),
        sa.Column("query_value_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("response_sha256", sa.String(length=64), nullable=True),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False),
        sa.Column("consent_recorded", sa.Boolean(), nullable=False),
        sa.Column("consent_reference", sa.String(length=255), nullable=True),
        sa.Column("error_detail", sa.String(length=1024), nullable=True),
        sa.Column("source_record", sa.String(length=512), nullable=True),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("searched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intel_provider_queries_case_id", "intel_provider_queries", ["case_id"])
    op.create_index("ix_intel_provider_queries_provider", "intel_provider_queries", ["provider"])
    op.create_index(
        "ix_intel_provider_queries_searched_at", "intel_provider_queries", ["searched_at"]
    )

    op.create_table(
        "intel_provider_cache",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("query_type", sa.String(length=32), nullable=False),
        sa.Column("query_value_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("response_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("source_record", sa.String(length=512), nullable=True),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id",
            "provider",
            "query_type",
            "query_value_digest",
            name="uq_intel_cache_scope",
        ),
    )
    op.create_index("ix_intel_provider_cache_case_id", "intel_provider_cache", ["case_id"])
    op.create_index("ix_intel_provider_cache_expires_at", "intel_provider_cache", ["expires_at"])

    op.create_table(
        "yara_packs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("pack_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=512), nullable=False),
        sa.Column("license", sa.String(length=512), nullable=False),
        sa.Column("rules_sha256", sa.String(length=64), nullable=False),
        sa.Column("rules_text", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pack_id"),
        sa.UniqueConstraint("rules_sha256"),
    )
    op.create_index("ix_yara_packs_pack_id", "yara_packs", ["pack_id"])
    op.create_index("ix_yara_packs_rules_sha256", "yara_packs", ["rules_sha256"])
    op.create_index("ix_yara_packs_status", "yara_packs", ["status"])
    op.execute(
        sa.text(
            "CREATE UNIQUE INDEX uq_yara_packs_one_active "
            "ON yara_packs (status) WHERE status = 'active'"
        )
    )

    op.create_table(
        "data_tombstones",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=True),
        sa.Column("object_type", sa.String(length=64), nullable=False),
        sa.Column("object_id", sa.String(length=128), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_data_tombstones_case_id", "data_tombstones", ["case_id"])
    op.create_index("ix_data_tombstones_object_type", "data_tombstones", ["object_type"])
    op.create_index("ix_data_tombstones_created_at", "data_tombstones", ["created_at"])


def _downgrade() -> None:
    op.drop_index("ix_data_tombstones_created_at", table_name="data_tombstones")
    op.drop_index("ix_data_tombstones_object_type", table_name="data_tombstones")
    op.drop_index("ix_data_tombstones_case_id", table_name="data_tombstones")
    op.drop_table("data_tombstones")

    op.execute(sa.text("DROP INDEX IF EXISTS uq_yara_packs_one_active"))
    op.drop_index("ix_yara_packs_status", table_name="yara_packs")
    op.drop_index("ix_yara_packs_rules_sha256", table_name="yara_packs")
    op.drop_index("ix_yara_packs_pack_id", table_name="yara_packs")
    op.drop_table("yara_packs")

    op.drop_index("ix_intel_provider_cache_expires_at", table_name="intel_provider_cache")
    op.drop_index("ix_intel_provider_cache_case_id", table_name="intel_provider_cache")
    op.drop_table("intel_provider_cache")

    op.drop_index("ix_intel_provider_queries_searched_at", table_name="intel_provider_queries")
    op.drop_index("ix_intel_provider_queries_provider", table_name="intel_provider_queries")
    op.drop_index("ix_intel_provider_queries_case_id", table_name="intel_provider_queries")
    op.drop_table("intel_provider_queries")

    op.drop_table("intel_provider_configs")

    op.drop_index("ix_intel_indicators_valid_until", table_name="intel_indicators")
    op.drop_index("ix_intel_indicators_type_digest", table_name="intel_indicators")
    op.drop_index("ix_intel_indicators_value_digest", table_name="intel_indicators")
    op.drop_index("ix_intel_indicators_snapshot_id", table_name="intel_indicators")
    op.drop_table("intel_indicators")

    op.execute(sa.text("DROP INDEX IF EXISTS uq_intel_snapshots_one_active"))
    op.drop_index("ix_intel_snapshots_active", table_name="intel_snapshots")
    op.drop_index("ix_intel_snapshots_imported_at", table_name="intel_snapshots")
    op.drop_index("ix_intel_snapshots_bundle_sha256", table_name="intel_snapshots")
    op.drop_index("ix_intel_snapshots_snapshot_id", table_name="intel_snapshots")
    op.drop_table("intel_snapshots")

    # The audit trail is append-only. Removing these values would require
    # deleting audit rows (which the Phase 11 trigger refuses) or rewriting
    # the enum (which would lose the values already recorded). A downgrade
    # therefore drops the Phase 14 tables and leaves the enum a superset.
    # That is deliberately non-destructive: an audit value with no writer is
    # harmless, while a deleted audit row is not.


def upgrade() -> None:
    _upgrade()


def downgrade() -> None:
    _downgrade()
