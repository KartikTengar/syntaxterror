"""Offline intelligence snapshots and consented provider lookups (Phase 14).

The rules this module implements:

* A snapshot is imported whole and activated explicitly. Importing a new
  bundle never changes what existing cases are matched against.
* A provider is disabled unless a deployment administrator has enabled it,
  accepted its terms and configured a credential. A lookup additionally
  requires per-request consent.
* A cache entry belongs to one case. Looking up the same value in another
  case is a different operation, so the cache cannot reveal that another
  principal asked the same question.
* "No result", "provider disabled", "provider failed", "rate limited" and
  "stale cached answer" are different outcomes. A failed lookup is never a
  clean result.
* No raw provider response and no raw cached answer is stored in the clear.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    AuditAction,
    AuditEvent,
    Case,
    Finding,
    GraphNode,
    GraphSnapshot,
    IntelIndicator,
    IntelProviderCache,
    IntelProviderConfig,
    IntelProviderQuery,
    IntelSnapshot,
    YaraPack,
)
from droidtrace.services.authorization import (
    Action,
    Principal,
    Role,
    enforce_case_access,
)
from droidtrace.services.errors import (
    OperationNotPermittedError,
    ResourceConflictError,
    ResourceNotFoundError,
    ServiceError,
)
from droidtrace.services.intel_crypto import IntelEncryptionError, seal, unseal
from droidtrace.services.intel_providers import (
    HIT,
    MISS,
    RATE_LIMITED,
    SUPPORTED_PROVIDERS,
    ProviderError,
    query_provider,
)
from droidtrace.services.intel_stix import (
    SUPPORTED_SCHEMA_VERSION,
    ParsedBundle,
    StixImportError,
    canonical_value,
    indicator_digest,
    parse_bundle,
)
from droidtrace.services.intel_stix_export import (
    StixExport,
    StixExportError,
    export_case_bundle,
    export_snapshot_bundle,
)

logger = get_logger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Provider outcomes exposed by the API. ``not_queried`` is not stored as a
#: provider answer; it describes a lookup that was never attempted.
LOOKUP_STATUSES = frozenset(
    {"hit", "miss", "not_queried", "disabled", "stale", "rate_limited", "error"}
)


class IntelConsentRequiredError(ServiceError):
    """A lookup that would leave the deployment was not consented to."""

    status_code = 403

    def __init__(
        self,
    ) -> None:
        super().__init__(
            "This provider lookup sends an indicator to a third party. "
            "Explicit consent and a consent reference are required."
        )


class IntelLookupError(ServiceError):
    """The lookup could not be performed as requested."""

    status_code = 400


@dataclass(frozen=True)
class LookupResult:
    provider: str
    query_type: str
    status: str
    summary: dict[str, Any]
    cache_hit: bool
    stale: bool
    expires_at: datetime | None
    detail: str | None
    provider_version: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "query_type": self.query_type,
            "status": self.status,
            "summary": self.summary,
            "cache_hit": self.cache_hit,
            "stale": self.stale,
            "expires_at": self.expires_at,
            "detail": self.detail,
            "provider_version": self.provider_version,
        }


@dataclass(frozen=True)
class SnapshotImportResult:
    snapshot: IntelSnapshot
    created: bool


def _audit(
    db: AsyncSession,
    *,
    action: AuditAction,
    actor: str,
    case_id: UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEvent(
            case_id=case_id,
            action=action,
            actor=actor,
            details=details or {},
            **attribution_columns(),
        )
    )


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _normalize_query(query_type: str, value: str) -> tuple[str, str]:
    """Return the canonical value and indicator digest for a lookup."""
    query_type = query_type.strip().lower()
    if query_type == "sha256":
        digest = value.strip().lower()
        if not _SHA256_RE.match(digest):
            raise IntelLookupError("A SHA-256 lookup requires 64 hexadecimal characters.")
        return digest, indicator_digest("artifact_hash", digest)
    if query_type in {"url", "domain", "ipv4", "ipv6"}:
        try:
            canonical, _ = canonical_value(query_type, value)
        except ValueError as exc:
            raise IntelLookupError(str(exc)) from exc
        return canonical, indicator_digest(query_type, canonical)
    raise IntelLookupError("Supported lookup types are sha256, url, domain, ipv4 and ipv6.")


def _cache_context(case_id: UUID, provider: str, query_type: str, digest: str) -> str:
    """The scope an encrypted cache token is bound to.

    The associated data is not a secret; it stops a ciphertext from being
    moved to another case, provider or query row and silently decrypted.
    """
    return "\x1f".join((str(case_id), provider, query_type, digest))


def _provider_api_key(provider: str) -> str:
    settings = get_settings()
    if provider == "malwarebazaar":
        return settings.INTEL_MALWAREBAZAAR_API_KEY
    if provider == "urlhaus":
        return settings.INTEL_URLHAUS_API_KEY
    return ""


def _external_blocker(provider_config: IntelProviderConfig | None, provider: str) -> str | None:
    settings = get_settings()
    if not settings.EXTERNAL_CALLS_ENABLED:
        return "External calls are disabled on this deployment."
    if not settings.THREAT_INTEL_ENABLED:
        return "Threat-intelligence lookups are disabled on this deployment."
    if provider_config is None or not provider_config.enabled:
        return f"The {provider} provider is disabled."
    if not _provider_api_key(provider):
        return f"The {provider} provider has no configured credential."
    return None


# ── Offline snapshots ──────────────────────────────────────────────────


async def import_snapshot(
    db: AsyncSession,
    principal: Principal,
    *,
    name: str,
    source: str,
    source_version: str,
    license: str,
    redistribution_notes: str,
    raw: bytes,
    expected_sha256: str | None = None,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
    activate: bool = False,
) -> SnapshotImportResult:
    """Import one STIX bundle, idempotently by bundle digest."""
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError(
            "Importing an intelligence snapshot is an administrator operation."
        )
    if valid_from and valid_until and valid_from > valid_until:
        raise IntelLookupError("The snapshot validity window ends before it starts.")
    settings = get_settings()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256:
        if expected_sha256.lower() != digest:
            raise IntelLookupError("The supplied SHA-256 does not match the uploaded bundle.")
        signature_status = "checksum_verified"
    else:
        signature_status = "not_provided"

    existing = (
        await db.execute(select(IntelSnapshot).where(IntelSnapshot.bundle_sha256 == digest))
    ).scalar_one_or_none()
    if existing is not None:
        return SnapshotImportResult(snapshot=existing, created=False)

    try:
        parsed: ParsedBundle = parse_bundle(
            raw,
            max_bytes=settings.INTEL_SNAPSHOT_MAX_BYTES,
            max_objects=settings.INTEL_SNAPSHOT_MAX_OBJECTS,
        )
    except StixImportError as exc:
        raise IntelLookupError(str(exc)) from exc

    snapshot = IntelSnapshot(
        snapshot_id=f"snap_{digest[:24]}",
        name=name.strip(),
        source=source.strip(),
        source_version=source_version.strip(),
        license=license.strip(),
        redistribution_notes=redistribution_notes.strip(),
        schema_version=SUPPORTED_SCHEMA_VERSION,
        bundle_sha256=digest,
        signature_status=signature_status,
        object_count=parsed.object_count,
        indicator_count=parsed.indicator_count,
        skipped_count=parsed.skipped_count,
        warnings=list(parsed.warnings),
        active=False,
        valid_from=valid_from,
        valid_until=valid_until,
        imported_by=principal.user_id,
    )
    db.add(snapshot)
    await db.flush()
    db.add_all(
        [
            IntelIndicator(
                snapshot_id=snapshot.id,
                stix_id=indicator.stix_id,
                indicator_type=indicator.indicator_type,
                indicator_subtype=indicator.indicator_subtype,
                value=indicator.value,
                value_digest=indicator.value_digest,
                pattern=indicator.pattern,
                name=indicator.name,
                description=indicator.description,
                confidence=indicator.confidence,
                labels=list(indicator.labels),
                valid_from=indicator.valid_from,
                valid_until=indicator.valid_until,
                revoked=indicator.revoked,
                external_references=list(indicator.external_references),
                details=indicator.details,
            )
            for indicator in parsed.indicators
        ]
    )
    _audit(
        db,
        action=AuditAction.INTEL_SNAPSHOT_IMPORT,
        actor=principal.user_id,
        details={
            "snapshot_id": snapshot.snapshot_id,
            "bundle_sha256": digest,
            "object_count": parsed.object_count,
            "indicator_count": parsed.indicator_count,
            "skipped_count": parsed.skipped_count,
            "signature_status": signature_status,
        },
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        # A concurrent identical import won the race. It is the same
        # snapshot; return the durable one rather than a second copy.
        existing = (
            await db.execute(select(IntelSnapshot).where(IntelSnapshot.bundle_sha256 == digest))
        ).scalar_one_or_none()
        if existing is not None:
            return SnapshotImportResult(snapshot=existing, created=False)
        raise ResourceConflictError("The snapshot could not be recorded.") from exc
    await db.refresh(snapshot)
    if activate:
        await activate_snapshot(db, principal, snapshot.snapshot_id)
    return SnapshotImportResult(snapshot=snapshot, created=True)


async def activate_snapshot(
    db: AsyncSession, principal: Principal, snapshot_id: str
) -> IntelSnapshot:
    """Make one snapshot the active offline source, explicitly and atomically."""
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError(
            "Activating an intelligence snapshot is an administrator operation."
        )
    snapshot = (
        await db.execute(
            select(IntelSnapshot).where(IntelSnapshot.snapshot_id == snapshot_id).with_for_update()
        )
    ).scalar_one_or_none()
    if snapshot is None:
        raise ResourceNotFoundError(f"Unknown intelligence snapshot {snapshot_id!r}.")
    await db.execute(
        update(IntelSnapshot)
        .where(IntelSnapshot.id != snapshot.id, IntelSnapshot.active.is_(True))
        .values(active=False)
    )
    snapshot.active = True
    snapshot.activated_at = _utcnow()
    _audit(
        db,
        action=AuditAction.INTEL_SNAPSHOT_ACTIVATE,
        actor=principal.user_id,
        details={
            "snapshot_id": snapshot.snapshot_id,
            "bundle_sha256": snapshot.bundle_sha256,
        },
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ResourceConflictError(
            "Another snapshot was activated concurrently; retry the request."
        ) from exc
    await db.refresh(snapshot)
    return snapshot


async def list_snapshots(
    db: AsyncSession, *, limit: int = 50, offset: int = 0
) -> tuple[int, list[IntelSnapshot]]:
    total = (await db.execute(select(func.count()).select_from(IntelSnapshot))).scalar_one()
    rows = (
        (
            await db.execute(
                select(IntelSnapshot)
                .order_by(IntelSnapshot.imported_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return total, list(rows)


async def active_snapshot(db: AsyncSession) -> IntelSnapshot | None:
    return (
        await db.execute(select(IntelSnapshot).where(IntelSnapshot.active.is_(True)).limit(1))
    ).scalar_one_or_none()


async def snapshot_indicators(
    db: AsyncSession, snapshot_id: str, *, limit: int = 200, offset: int = 0
) -> tuple[int, list[IntelIndicator]]:
    snapshot = (
        await db.execute(select(IntelSnapshot).where(IntelSnapshot.snapshot_id == snapshot_id))
    ).scalar_one_or_none()
    if snapshot is None:
        raise ResourceNotFoundError(f"Unknown intelligence snapshot {snapshot_id!r}.")
    total = (
        await db.execute(
            select(func.count())
            .select_from(IntelIndicator)
            .where(IntelIndicator.snapshot_id == snapshot.id)
        )
    ).scalar_one()
    rows = (
        (
            await db.execute(
                select(IntelIndicator)
                .where(IntelIndicator.snapshot_id == snapshot.id)
                .order_by(IntelIndicator.indicator_type, IntelIndicator.value)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return total, list(rows)


async def match_case(db: AsyncSession, principal: Principal, case_id: UUID) -> dict[str, Any]:
    """Match the latest graph's indicator digests against the active snapshot."""
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.READ)
    snapshot = await active_snapshot(db)
    if snapshot is None:
        return {
            "snapshot": None,
            "matches": [],
            "status": "not_queried",
            "detail": "No offline intelligence snapshot is active.",
        }

    latest_snapshot_id = (
        select(GraphSnapshot.id)
        .where(GraphSnapshot.case_id == case_id)
        .order_by(GraphSnapshot.created_at.desc(), GraphSnapshot.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    # Artifact nodes carry the artifact's SHA-256 in their attributes rather
    # than in ``indicator_digest``. They are still observations a file-hash
    # indicator must be able to match; otherwise the importer's hash support
    # would be unreachable for every real case.
    nodes = (
        (
            await db.execute(
                select(GraphNode)
                .where(
                    GraphNode.snapshot_id == latest_snapshot_id,
                    or_(
                        GraphNode.indicator_digest.is_not(None),
                        GraphNode.node_type == "artifact",
                    ),
                )
                .order_by(GraphNode.node_key)
            )
        )
        .scalars()
        .all()
    )
    digests = {node.indicator_digest for node in nodes if node.indicator_digest}
    artifact_hashes: dict[UUID, str] = {}
    for node in nodes:
        if node.node_type != "artifact":
            continue
        attributes = node.attributes if isinstance(node.attributes, dict) else {}
        raw_sha256 = attributes.get("sha256")
        if not isinstance(raw_sha256, str):
            continue
        sha256 = raw_sha256.strip().lower()
        if not _SHA256_RE.match(sha256):
            continue
        artifact_hashes[node.id] = sha256
        digests.add(indicator_digest("artifact_hash", sha256))
    if not digests:
        return {
            "snapshot": _snapshot_view(snapshot),
            "matches": [],
            "status": "not_queried",
            "detail": (
                "The case has no graph indicator digests or artifact SHA-256 values to match. "
                "No comparison was performed; this is not a negative result."
            ),
        }
    indicators = (
        (
            await db.execute(
                select(IntelIndicator)
                .where(
                    IntelIndicator.snapshot_id == snapshot.id,
                    IntelIndicator.value_digest.in_(digests),
                    IntelIndicator.revoked.is_(False),
                )
                .order_by(IntelIndicator.value_digest, IntelIndicator.stix_id)
            )
        )
        .scalars()
        .all()
    )
    by_digest: dict[str, list[IntelIndicator]] = {}
    for indicator in indicators:
        by_digest.setdefault(indicator.value_digest, []).append(indicator)

    now = _utcnow()
    stale_reasons: list[str] = []
    if snapshot.valid_from is not None and snapshot.valid_from > now:
        stale_reasons.append(
            f"The active snapshot is not valid until {snapshot.valid_from.isoformat()}."
        )
    if snapshot.valid_until is not None and snapshot.valid_until <= now:
        stale_reasons.append(f"The active snapshot expired at {snapshot.valid_until.isoformat()}.")

    matches: list[dict[str, Any]] = []

    def _append_match(node: GraphNode, indicator: IntelIndicator) -> None:
        if indicator.valid_from is not None and indicator.valid_from > now:
            stale_reasons.append(
                f"Indicator {indicator.stix_id} is not valid until "
                f"{indicator.valid_from.isoformat()}."
            )
        if indicator.valid_until is not None and indicator.valid_until <= now:
            stale_reasons.append(
                f"Indicator {indicator.stix_id} expired at {indicator.valid_until.isoformat()}."
            )
        matches.append(
            {
                "node_id": str(node.id),
                "artifact_id": str(node.artifact_id) if node.artifact_id else None,
                "finding_id": node.finding_id,
                "observed_label": node.label,
                "indicator_type": indicator.indicator_type,
                "indicator_subtype": indicator.indicator_subtype,
                "indicator_value": indicator.value,
                "indicator_name": indicator.name,
                "confidence": indicator.confidence,
                "labels": indicator.labels,
                "valid_until": indicator.valid_until,
                "stix_id": indicator.stix_id,
                "snapshot_id": snapshot.snapshot_id,
            }
        )

    for node in nodes:
        if node.indicator_digest:
            for indicator in by_digest.get(node.indicator_digest, []):
                # The digest domain already makes a cross-type collision
                # impractical. This second check keeps the provenance honest
                # if a future importer changes the canonical form.
                if node.indicator_type and indicator.indicator_type != node.indicator_type:
                    continue
                _append_match(node, indicator)
            continue
        artifact_hash = artifact_hashes.get(node.id)
        if artifact_hash is None:
            continue
        hash_digest = indicator_digest("artifact_hash", artifact_hash)
        for indicator in by_digest.get(hash_digest, []):
            if indicator.indicator_type == "artifact_hash":
                _append_match(node, indicator)

    reasons = list(dict.fromkeys(stale_reasons))
    return {
        "snapshot": _snapshot_view(snapshot),
        "matches": matches,
        "status": "stale" if reasons else ("hit" if matches else "miss"),
        "detail": " ".join(reasons) if reasons else None,
    }


def _snapshot_view(snapshot: IntelSnapshot) -> dict[str, Any]:
    return {
        "snapshot_id": snapshot.snapshot_id,
        "name": snapshot.name,
        "source": snapshot.source,
        "source_version": snapshot.source_version,
        "license": snapshot.license,
        "redistribution_notes": snapshot.redistribution_notes,
        "schema_version": snapshot.schema_version,
        "bundle_sha256": snapshot.bundle_sha256,
        "signature_status": snapshot.signature_status,
        "indicator_count": snapshot.indicator_count,
        "skipped_count": snapshot.skipped_count,
        "valid_from": snapshot.valid_from,
        "valid_until": snapshot.valid_until,
        "activated_at": snapshot.activated_at,
    }


# ── Providers ──────────────────────────────────────────────────────────


async def list_providers(db: AsyncSession) -> list[IntelProviderConfig]:
    return list(
        (await db.execute(select(IntelProviderConfig).order_by(IntelProviderConfig.provider)))
        .scalars()
        .all()
    )


def _config_digest(
    provider: str,
    *,
    enabled: bool,
    terms_version: str,
    license: str,
    supported_query_types: list[str],
) -> str:
    material = json.dumps(
        {
            "provider": provider,
            "enabled": enabled,
            "terms_version": terms_version,
            "license": license,
            "supported_query_types": sorted(supported_query_types),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


async def configure_provider(
    db: AsyncSession,
    principal: Principal,
    provider: str,
    *,
    enabled: bool,
    terms_accepted: bool,
) -> IntelProviderConfig:
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError(
            "Changing a provider policy is an administrator operation."
        )
    if provider not in SUPPORTED_PROVIDERS:
        raise ResourceNotFoundError(f"Unknown intelligence provider {provider!r}.")
    config = await db.get(IntelProviderConfig, provider)
    if config is None:
        raise ResourceNotFoundError(f"Unknown intelligence provider {provider!r}.")
    if enabled:
        if not terms_accepted:
            raise IntelLookupError("The provider terms must be accepted before enabling it.")
        settings = get_settings()
        if not settings.INTEL_CACHE_ENCRYPTION_KEY:
            raise IntelLookupError(
                "Configure INTEL_CACHE_ENCRYPTION_KEY before enabling an external provider."
            )
        if not _provider_api_key(provider):
            raise IntelLookupError(
                f"Configure the {provider} API key before enabling the provider."
            )
    config.enabled = enabled
    config.updated_at = _utcnow()
    config.updated_by = principal.user_id
    config.config_digest = _config_digest(
        provider,
        enabled=enabled,
        terms_version=config.terms_version,
        license=config.license,
        supported_query_types=list(config.supported_query_types),
    )
    _audit(
        db,
        action=AuditAction.INTEL_PROVIDER_CONFIG,
        actor=principal.user_id,
        details={
            "provider": provider,
            "enabled": enabled,
            "terms_version": config.terms_version,
            "config_digest": config.config_digest,
        },
    )
    await db.commit()
    await db.refresh(config)
    return config


async def lookup(
    db: AsyncSession,
    principal: Principal,
    case_id: UUID,
    *,
    provider: str,
    query_type: str,
    value: str,
    consent: bool,
    consent_reference: str | None,
    transport: Any = None,
) -> LookupResult:
    """Perform one case-scoped lookup with the full state vocabulary."""
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.READ)
    if provider not in SUPPORTED_PROVIDERS:
        raise ResourceNotFoundError(f"Unknown intelligence provider {provider!r}.")
    config = await db.get(IntelProviderConfig, provider)
    if config and query_type.strip().lower() not in config.supported_query_types:
        raise IntelLookupError(
            f"Provider {provider!r} does not support query type {query_type!r}. "
            f"Supported types: {config.supported_query_types}"
        )
    canonical, digest = _normalize_query(query_type, value)
    query_type = query_type.strip().lower()
    cache_context = _cache_context(case_id, provider, query_type, digest)
    settings = get_settings()
    now = _utcnow()

    cache = (
        await db.execute(
            select(IntelProviderCache).where(
                IntelProviderCache.case_id == case_id,
                IntelProviderCache.provider == provider,
                IntelProviderCache.query_type == query_type,
                IntelProviderCache.query_value_digest == digest,
            )
        )
    ).scalar_one_or_none()

    cached_payload: dict[str, Any] | None = None
    if cache is not None:
        cached_payload = unseal(cache.ciphertext, context=cache_context)
        if cache.expires_at > now:
            await _record_query(
                db,
                case_id=case_id,
                actor=principal.user_id,
                provider=provider,
                query_type=query_type,
                digest=digest,
                status=cache.status,
                provider_version=cache.provider_version,
                response_sha256=cache.response_sha256,
                cache_hit=True,
                stale=False,
                consent_recorded=False,
                consent_reference=None,
                expires_at=cache.expires_at,
                source_record=cache.source_record,
            )
            await db.commit()
            return LookupResult(
                provider=provider,
                query_type=query_type,
                status=cache.status,
                summary=cached_payload.get("summary", {}),
                cache_hit=True,
                stale=False,
                expires_at=cache.expires_at,
                detail=None,
                provider_version=cache.provider_version,
            )

    blocker = _external_blocker(config, provider)
    if blocker is not None:
        if cached_payload is not None:
            # The last answer is still the last answer. It is reported as
            # stale, never as a current miss.
            await _record_query(
                db,
                case_id=case_id,
                actor=principal.user_id,
                provider=provider,
                query_type=query_type,
                digest=digest,
                status="stale",
                provider_version=cache.provider_version if cache else "unknown",
                response_sha256=cache.response_sha256 if cache else None,
                cache_hit=True,
                stale=True,
                consent_recorded=False,
                consent_reference=None,
                error_detail=blocker,
                expires_at=cache.expires_at if cache else None,
                source_record=cache.source_record if cache else None,
            )
            await db.commit()
            return LookupResult(
                provider=provider,
                query_type=query_type,
                status="stale",
                summary=cached_payload.get("summary", {}),
                cache_hit=True,
                stale=True,
                expires_at=cache.expires_at if cache else None,
                detail=f"{blocker} Showing the last cached answer.",
                provider_version=cache.provider_version if cache else "unknown",
            )
        await _record_query(
            db,
            case_id=case_id,
            actor=principal.user_id,
            provider=provider,
            query_type=query_type,
            digest=digest,
            status="disabled",
            provider_version="unknown",
            cache_hit=False,
            stale=False,
            consent_recorded=False,
            consent_reference=None,
            error_detail=blocker,
        )
        await db.commit()
        return LookupResult(
            provider=provider,
            query_type=query_type,
            status="disabled",
            summary={},
            cache_hit=False,
            stale=False,
            expires_at=None,
            detail=blocker,
            provider_version="unknown",
        )

    if not settings.INTEL_CACHE_ENCRYPTION_KEY:
        raise IntelEncryptionError(
            "External intelligence lookups require INTEL_CACHE_ENCRYPTION_KEY."
        )
    if not consent:
        raise IntelConsentRequiredError()
    reference = (consent_reference or "").strip()
    if len(reference) < 8 or len(reference) > 255:
        raise IntelConsentRequiredError()

    adapter_type = "artifact_hash" if query_type == "sha256" else query_type
    started = time.monotonic()
    try:
        answer = await query_provider(
            provider,
            adapter_type,
            canonical,
            _provider_api_key(provider),
            transport=transport,
        )
    except ProviderError as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        if cached_payload is not None and cache is not None:
            await _record_query(
                db,
                case_id=case_id,
                actor=principal.user_id,
                provider=provider,
                query_type=query_type,
                digest=digest,
                status="stale",
                provider_version=cache.provider_version,
                http_status=exc.http_status,
                duration_ms=duration_ms,
                response_sha256=cache.response_sha256,
                cache_hit=True,
                stale=True,
                consent_recorded=True,
                consent_reference=reference,
                error_detail=exc.detail,
                expires_at=cache.expires_at,
                source_record=cache.source_record,
            )
            await db.commit()
            return LookupResult(
                provider=provider,
                query_type=query_type,
                status="stale",
                summary=cached_payload.get("summary", {}),
                cache_hit=True,
                stale=True,
                expires_at=cache.expires_at,
                detail=f"{exc.detail} Showing the last cached answer.",
                provider_version=cache.provider_version,
            )
        status = "rate_limited" if exc.status == RATE_LIMITED else "error"
        await _record_query(
            db,
            case_id=case_id,
            actor=principal.user_id,
            provider=provider,
            query_type=query_type,
            digest=digest,
            status=status,
            provider_version="unknown",
            http_status=exc.http_status,
            duration_ms=duration_ms,
            cache_hit=False,
            stale=False,
            consent_recorded=True,
            consent_reference=reference,
            error_detail=exc.detail,
        )
        await db.commit()
        return LookupResult(
            provider=provider,
            query_type=query_type,
            status=status,
            summary={},
            cache_hit=False,
            stale=False,
            expires_at=None,
            detail=exc.detail,
            provider_version="unknown",
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    expires_at = now + timedelta(seconds=settings.INTEL_CACHE_TTL_SECONDS)
    if answer.status in {HIT, MISS}:
        payload = {
            "provider": answer.provider,
            "provider_version": answer.provider_version,
            "status": answer.status,
            "summary": answer.summary,
            "source_record": answer.source_record,
        }
        try:
            ciphertext = seal(payload, context=cache_context)
        except IntelEncryptionError:
            await db.rollback()
            raise
        source_json = json.dumps(answer.source_record, sort_keys=True, separators=(",", ":"))[:512]
        if cache is None:
            cache = IntelProviderCache(
                case_id=case_id,
                provider=provider,
                query_type=query_type,
                query_value_digest=digest,
                status=answer.status,
                response_sha256=answer.response_digest,
                ciphertext=ciphertext,
                source_record=source_json or None,
                provider_version=answer.provider_version,
                fetched_at=now,
                expires_at=expires_at,
            )
            db.add(cache)
        else:
            cache.status = answer.status
            cache.response_sha256 = answer.response_digest
            cache.ciphertext = ciphertext
            cache.source_record = source_json or None
            cache.provider_version = answer.provider_version
            cache.fetched_at = now
            cache.expires_at = expires_at
        await _record_query(
            db,
            case_id=case_id,
            actor=principal.user_id,
            provider=provider,
            query_type=query_type,
            digest=digest,
            status=answer.status,
            provider_version=answer.provider_version,
            http_status=answer.http_status,
            duration_ms=duration_ms,
            response_sha256=answer.response_digest,
            cache_hit=False,
            stale=False,
            consent_recorded=True,
            consent_reference=reference,
            expires_at=expires_at,
            source_record=source_json or None,
        )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            raise ResourceConflictError(
                "The same lookup was cached concurrently; retry the request."
            ) from None
        return LookupResult(
            provider=provider,
            query_type=query_type,
            status=answer.status,
            summary=answer.summary,
            cache_hit=False,
            stale=False,
            expires_at=expires_at,
            detail=None,
            provider_version=answer.provider_version,
        )

    # Non-definitive answers are recorded but never cached.
    await _record_query(
        db,
        case_id=case_id,
        actor=principal.user_id,
        provider=provider,
        query_type=query_type,
        digest=digest,
        status=answer.status,
        provider_version=answer.provider_version,
        http_status=answer.http_status,
        duration_ms=duration_ms,
        cache_hit=False,
        stale=False,
        consent_recorded=True,
        consent_reference=reference,
        expires_at=None,
        source_record=None,
    )
    await db.commit()
    return LookupResult(
        provider=provider,
        query_type=query_type,
        status="error",
        summary={},
        cache_hit=False,
        stale=False,
        expires_at=None,
        detail="The provider returned an unrecognized answer.",
        provider_version=answer.provider_version,
    )


async def _record_query(
    db: AsyncSession,
    *,
    case_id: UUID,
    actor: str,
    provider: str,
    query_type: str,
    digest: str,
    status: str,
    provider_version: str,
    http_status: int | None = None,
    duration_ms: int | None = None,
    response_sha256: str | None = None,
    cache_hit: bool = False,
    stale: bool = False,
    consent_recorded: bool = False,
    consent_reference: str | None = None,
    error_detail: str | None = None,
    source_record: str | None = None,
    expires_at: datetime | None = None,
) -> None:
    db.add(
        IntelProviderQuery(
            case_id=case_id,
            provider=provider,
            query_type=query_type,
            query_value_digest=digest,
            status=status,
            http_status=http_status,
            duration_ms=duration_ms,
            response_sha256=response_sha256,
            cache_hit=cache_hit,
            stale=stale,
            consent_recorded=consent_recorded,
            consent_reference=consent_reference,
            error_detail=(error_detail or None) and error_detail[:1024],
            source_record=source_record,
            provider_version=provider_version,
            searched_at=_utcnow(),
            expires_at=expires_at,
        )
    )
    db.add(
        AuditEvent(
            case_id=case_id,
            action=AuditAction.INTEL_LOOKUP,
            actor=actor,
            details={
                "provider": provider,
                "query_type": query_type,
                "query_value_digest": digest,
                "status": status,
                "cache_hit": cache_hit,
                "stale": stale,
                "consent_recorded": consent_recorded,
            },
            **attribution_columns(),
        )
    )


async def lookup_history(
    db: AsyncSession,
    principal: Principal,
    case_id: UUID,
    *,
    limit: int = 100,
    offset: int = 0,
) -> tuple[int, list[IntelProviderQuery]]:
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.READ)
    total = (
        await db.execute(
            select(func.count())
            .select_from(IntelProviderQuery)
            .where(IntelProviderQuery.case_id == case_id)
        )
    ).scalar_one()
    rows = (
        (
            await db.execute(
                select(IntelProviderQuery)
                .where(IntelProviderQuery.case_id == case_id)
                .order_by(IntelProviderQuery.searched_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return total, list(rows)


async def purge_cache(db: AsyncSession, principal: Principal, case_id: UUID, reason: str) -> int:
    """Delete cache rows for one case without deleting query history."""
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.WRITE)
    rows = (
        (await db.execute(select(IntelProviderCache).where(IntelProviderCache.case_id == case_id)))
        .scalars()
        .all()
    )
    for row in rows:
        await db.delete(row)
    _audit(
        db,
        action=AuditAction.INTEL_CACHE_PURGE,
        actor=principal.user_id,
        case_id=case_id,
        details={"purged": len(rows), "reason": reason[:500]},
    )
    await db.commit()
    return len(rows)


async def build_export(db: AsyncSession, principal: Principal, case_id: UUID) -> dict[str, Any]:
    """A JSON intelligence context export with licences and provenance."""
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.EXPORT)
    matched = await match_case(db, principal, case_id)
    _, history = await lookup_history(db, principal, case_id, limit=500, offset=0)
    yara_observations = await _case_yara_observations(db, case_id)
    _audit(
        db,
        action=AuditAction.INTEL_EXPORT,
        actor=principal.user_id,
        case_id=case_id,
        details={
            "format": "json",
            "matches": len(matched["matches"]),
            "queries": len(history),
            "yara_observations": len(yara_observations),
        },
    )
    await db.commit()
    return {
        "case_id": str(case_id),
        "generated_at": _utcnow(),
        "advisory_notice": (
            "Threat-intelligence matches are advisory context. They do not modify "
            "evidence, findings or scores. Provider answers may be incomplete or stale."
        ),
        "yara_advisory_notice": (
            "A YARA rule match is a heuristic observation supplied by a rule pack. "
            "It is not a confirmed indicator, not a malware verdict and not proof "
            "that the artifact is clean when no rule matches."
        ),
        "snapshot": matched["snapshot"],
        "matches": matched["matches"],
        "yara_observations": yara_observations,
        "provider_queries": [
            {
                "provider": row.provider,
                "query_type": row.query_type,
                "query_value_digest": row.query_value_digest,
                "status": row.status,
                "cache_hit": row.cache_hit,
                "stale": row.stale,
                "response_sha256": row.response_sha256,
                "provider_version": row.provider_version,
                "searched_at": row.searched_at,
                "expires_at": row.expires_at,
            }
            for row in history
        ],
    }


def _isoformat(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


async def _case_yara_observations(db: AsyncSession, case_id: UUID) -> list[dict[str, Any]]:
    """Return bounded, evidence-preserving YARA observations for one case.

    A match is never promoted to an indicator. The pack is resolved by its
    rule digest when a matching pack row exists; an unavailable pack row
    leaves the pack fields null instead of guessing at provenance.
    """
    settings = get_settings()
    limit = settings.INTEL_STIX_EXPORT_MAX_YARA_OBSERVATIONS
    rows = (
        (
            await db.execute(
                select(Finding)
                .join(AnalysisRun, Finding.analysis_run_id == AnalysisRun.id)
                .where(
                    AnalysisRun.case_id == case_id,
                    Finding.engine == "yara",
                )
                .order_by(Finding.observed_at, Finding.finding_id)
                .limit(limit + 1)
            )
        )
        .scalars()
        .all()
    )
    if len(rows) > limit:
        raise IntelLookupError(
            f"The case has more than {limit} YARA observations; the export was refused "
            "rather than truncated."
        )
    digests = {
        str((row.provenance or {}).get("ruleset_digest"))
        for row in rows
        if isinstance((row.provenance or {}).get("ruleset_digest"), str)
        and len(str((row.provenance or {}).get("ruleset_digest"))) == 64
    }
    packs: dict[str, YaraPack] = {}
    if digests:
        pack_rows = (
            (await db.execute(select(YaraPack).where(YaraPack.rules_sha256.in_(sorted(digests)))))
            .scalars()
            .all()
        )
        packs = {pack.rules_sha256: pack for pack in pack_rows}
    observations: list[dict[str, Any]] = []
    for row in rows:
        provenance = row.provenance or {}
        rules_sha256 = provenance.get("ruleset_digest")
        if not isinstance(rules_sha256, str):
            rules_sha256 = None
        pack = packs.get(rules_sha256) if rules_sha256 else None
        observations.append(
            {
                "case_id": str(case_id),
                "finding_id": row.finding_id,
                "analysis_run_id": str(row.analysis_run_id),
                "artifact_id": str(row.artifact_id),
                "artifact_sha256": row.source_artifact_sha256,
                "engine": row.engine,
                "engine_version": row.engine_version,
                "rule_id": row.rule_id,
                "rule_title": row.rule_title,
                "rule_version": row.rule_version,
                "pack_id": pack.pack_id if pack is not None else None,
                "pack_name": pack.name if pack is not None else None,
                "pack_version": pack.version if pack is not None else None,
                "pack_source": pack.source if pack is not None else None,
                "pack_license": pack.license if pack is not None else None,
                "rules_sha256": rules_sha256,
                "severity": row.severity,
                "native_severity": row.native_severity,
                "confidence": row.confidence,
                "evidence_classification": row.evidence_classification,
                "evidence_strength": row.evidence_strength,
                "observed_at": _isoformat(row.observed_at),
                "tags": list(row.tags or []),
                "source_location": row.source_location,
                "evidence": list(row.evidence or []),
                "raw_output_object_id": row.raw_output_object_id,
                "raw_output_sha256": row.raw_output_sha256,
                "triage_status": row.triage_status,
            }
        )
    return observations


async def _all_snapshot_indicators(
    db: AsyncSession, snapshot: IntelSnapshot
) -> list[IntelIndicator]:
    settings = get_settings()
    limit = settings.INTEL_SNAPSHOT_MAX_OBJECTS
    rows = (
        (
            await db.execute(
                select(IntelIndicator)
                .where(IntelIndicator.snapshot_id == snapshot.id)
                .order_by(
                    IntelIndicator.indicator_type, IntelIndicator.value, IntelIndicator.stix_id
                )
                .limit(limit + 1)
            )
        )
        .scalars()
        .all()
    )
    if len(rows) > limit:
        raise IntelLookupError(
            f"The snapshot has more than {limit} indicators; the export was refused "
            "rather than truncated."
        )
    return list(rows)


async def export_snapshot_stix(
    db: AsyncSession, principal: Principal, snapshot_id: str
) -> StixExport:
    """Export one snapshot as a deterministic STIX 2.1 bundle.

    Exporting a complete licensed snapshot is a redistribution action, not a
    per-case read, so it is administrator-only. The audit event records the
    snapshot identity, counts and bundle digest; it does not copy indicator
    values into the audit log.
    """
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError(
            "Exporting a complete intelligence snapshot is an administrator operation."
        )
    snapshot = (
        await db.execute(select(IntelSnapshot).where(IntelSnapshot.snapshot_id == snapshot_id))
    ).scalar_one_or_none()
    if snapshot is None:
        raise ResourceNotFoundError(f"Unknown intelligence snapshot {snapshot_id!r}.")
    indicators = await _all_snapshot_indicators(db, snapshot)
    try:
        result = export_snapshot_bundle(snapshot, indicators)
    except StixExportError as exc:
        raise IntelLookupError(str(exc)) from exc
    if len(result.content) > get_settings().INTEL_STIX_EXPORT_MAX_BYTES:
        raise IntelLookupError("The STIX export exceeds the configured response size limit.")
    _audit(
        db,
        action=AuditAction.INTEL_EXPORT,
        actor=principal.user_id,
        details={
            "format": "stix",
            "export_kind": "snapshot",
            "snapshot_id": snapshot.snapshot_id,
            "bundle_sha256": snapshot.bundle_sha256,
            "indicator_count": result.indicator_count,
            "bundle_id": result.bundle_id,
            "export_sha256": result.digest,
            "size_bytes": len(result.content),
        },
    )
    await db.commit()
    return result


async def export_case_stix(db: AsyncSession, principal: Principal, case_id: UUID) -> StixExport:
    """Export a case's advisory matches and YARA observations as STIX 2.1."""
    case = await db.get(Case, case_id)
    enforce_case_access(principal, case, Action.EXPORT)
    matched = await match_case(db, principal, case_id)
    # Bind the export to the same snapshot the matches were computed against.
    # Re-reading the active snapshot here could pair old matches with a newly
    # activated snapshot's indicators and row metadata.
    matched_snapshot_id = (
        matched["snapshot"]["snapshot_id"] if matched["snapshot"] is not None else None
    )
    snapshot = (
        (
            await db.execute(
                select(IntelSnapshot).where(IntelSnapshot.snapshot_id == matched_snapshot_id)
            )
        ).scalar_one_or_none()
        if matched_snapshot_id is not None
        else None
    )
    indicators: list[IntelIndicator] = []
    if snapshot is not None:
        stix_ids = sorted({str(match["stix_id"]) for match in matched["matches"]})
        if stix_ids:
            indicators = list(
                (
                    await db.execute(
                        select(IntelIndicator)
                        .where(
                            IntelIndicator.snapshot_id == snapshot.id,
                            IntelIndicator.stix_id.in_(stix_ids),
                        )
                        .order_by(IntelIndicator.stix_id)
                    )
                )
                .scalars()
                .all()
            )
    observations = await _case_yara_observations(db, case_id)
    try:
        result = export_case_bundle(
            case_id=str(case_id),
            matches=matched["matches"],
            indicators=indicators,
            yara_observations=observations,
            snapshot=snapshot,
            match_status=str(matched["status"]),
        )
    except StixExportError as exc:
        raise IntelLookupError(str(exc)) from exc
    if len(result.content) > get_settings().INTEL_STIX_EXPORT_MAX_BYTES:
        raise IntelLookupError("The STIX export exceeds the configured response size limit.")
    _audit(
        db,
        action=AuditAction.INTEL_EXPORT,
        actor=principal.user_id,
        case_id=case_id,
        details={
            "format": "stix",
            "export_kind": "case",
            "snapshot_id": snapshot.snapshot_id if snapshot is not None else None,
            "indicator_count": result.indicator_count,
            "match_count": result.match_count,
            "yara_observation_count": result.yara_observation_count,
            "bundle_id": result.bundle_id,
            "export_sha256": result.digest,
            "size_bytes": len(result.content),
        },
    )
    await db.commit()
    return result


__all__ = [
    "IntelConsentRequiredError",
    "IntelLookupError",
    "LOOKUP_STATUSES",
    "LookupResult",
    "SnapshotImportResult",
    "activate_snapshot",
    "active_snapshot",
    "build_export",
    "configure_provider",
    "export_case_stix",
    "export_snapshot_stix",
    "import_snapshot",
    "list_providers",
    "list_snapshots",
    "lookup",
    "lookup_history",
    "match_case",
    "purge_cache",
    "snapshot_indicators",
]
