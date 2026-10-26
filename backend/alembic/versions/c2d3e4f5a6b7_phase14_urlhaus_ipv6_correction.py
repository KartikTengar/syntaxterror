"""Phase 14 correction: URLhaus does not advertise IPv6 host lookups.

Revision ID: c2d3e4f5a6b7
Revises: b7c8d9e0f1a2
Create Date: 2026-10-26

URLhaus's ``/v1/host/`` endpoint rejects IPv6 literals with ``invalid_host``.
Advertising ``ipv6`` as a supported query type made the service send a query
the provider cannot answer and made the adapter map a format rejection to a
false negative. The provider now advertises and accepts only URL, domain, and
IPv4 lookups. Existing rows are corrected in place; the configuration digest
is recomputed from the row's current enablement, terms and licence so it stays
consistent with the service's digest function.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c2d3e4f5a6b7"
down_revision: str | None = "b7c8d9e0f1a2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PROVIDER = "urlhaus"
_URL_QUERY_TYPES = ["url", "domain", "ipv4"]
_LEGACY_QUERY_TYPES = ["url", "domain", "ipv4", "ipv6"]


def _digest(
    enabled: bool,
    terms_version: str,
    license_text: str,
    query_types: list[str],
) -> str:
    material = json.dumps(
        {
            "provider": _PROVIDER,
            "enabled": enabled,
            "terms_version": terms_version,
            "license": license_text,
            "supported_query_types": sorted(query_types),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _replace_query_types(query_types: list[str]) -> None:
    bind = op.get_bind()
    row = (
        bind.execute(
            sa.text(
                "SELECT enabled, terms_version, license FROM intel_provider_configs "
                "WHERE provider = :provider"
            ),
            {"provider": _PROVIDER},
        )
        .mappings()
        .first()
    )
    if row is None:
        return
    digest = _digest(
        bool(row["enabled"]),
        str(row["terms_version"]),
        str(row["license"]),
        query_types,
    )
    bind.execute(
        sa.text(
            "UPDATE intel_provider_configs SET supported_query_types = "
            "CAST(:query_types AS jsonb), config_digest = :digest, "
            "updated_at = now(), updated_by = 'migration:urlhaus-ipv6' "
            "WHERE provider = :provider"
        ),
        {
            "query_types": json.dumps(query_types),
            "digest": digest,
            "provider": _PROVIDER,
        },
    )


def upgrade() -> None:
    _replace_query_types(_URL_QUERY_TYPES)


def downgrade() -> None:
    _replace_query_types(_LEGACY_QUERY_TYPES)
