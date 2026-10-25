"""Versioned YARA rule packs (Phase 14).

The API process validates and stores rule text; it never imports the YARA
module, compiles a rule or scans a file. Compilation is deferred to the
worker's isolated runner, where a rule that exceeds the engine's limits
fails that engine run instead of the API process.

Validation here is deliberately structural, not a second YARA parser. It
checks size, encoding and the presence of a rule declaration, and it stores
the exact source so the worker compiles exactly what an analyst reviewed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.config import get_settings
from droidtrace.db.models import AuditAction, AuditEvent, YaraPack
from droidtrace.services.authorization import Principal, Role
from droidtrace.services.errors import (
    OperationNotPermittedError,
    ResourceConflictError,
    ResourceNotFoundError,
)
from droidtrace.services.intel_service import IntelLookupError


@dataclass(frozen=True)
class PackCreateResult:
    pack: YaraPack
    created: bool


def _utcnow() -> datetime:
    return datetime.now(UTC)


def validate_rules(rules_text: str) -> bytes:
    """Refuse input that is not plausible YARA source before storing it."""
    if not isinstance(rules_text, str):
        raise IntelLookupError("The YARA pack is not text.")
    if not rules_text or not rules_text.strip():
        raise IntelLookupError("The YARA pack is empty.")
    if "\x00" in rules_text:
        raise IntelLookupError("The YARA pack contains a NUL byte.")
    try:
        encoded = rules_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise IntelLookupError("The YARA pack is not valid UTF-8 text.") from exc
    limit = get_settings().YARA_MAX_RULES_BYTES
    if len(encoded) > limit:
        raise IntelLookupError(f"The YARA pack exceeds the {limit} byte limit.")
    lowered = rules_text.lower()
    if "rule " not in lowered:
        raise IntelLookupError("The YARA pack does not contain a rule declaration.")
    return encoded


def _audit(
    db: AsyncSession,
    *,
    action: AuditAction,
    actor: str,
    details: dict[str, object],
) -> None:
    db.add(
        AuditEvent(
            action=action,
            actor=actor,
            details=details,
            **attribution_columns(),
        )
    )


async def create_pack(
    db: AsyncSession,
    principal: Principal,
    *,
    name: str,
    version: str,
    source: str,
    license: str,
    rules_text: str,
) -> PackCreateResult:
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError("Creating a YARA pack is an administrator operation.")
    encoded = validate_rules(rules_text)
    digest = hashlib.sha256(encoded).hexdigest()
    existing = (
        await db.execute(select(YaraPack).where(YaraPack.rules_sha256 == digest))
    ).scalar_one_or_none()
    if existing is not None:
        return PackCreateResult(pack=existing, created=False)
    pack = YaraPack(
        pack_id=f"yara_{digest[:24]}",
        name=name.strip(),
        version=version.strip(),
        source=source.strip(),
        license=license.strip(),
        rules_sha256=digest,
        rules_text=rules_text,
        status="inactive",
        created_by=principal.user_id,
    )
    db.add(pack)
    _audit(
        db,
        action=AuditAction.YARA_PACK_CREATE,
        actor=principal.user_id,
        details={
            "pack_id": pack.pack_id,
            "rules_sha256": digest,
            "bytes": len(encoded),
        },
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        existing = (
            await db.execute(select(YaraPack).where(YaraPack.rules_sha256 == digest))
        ).scalar_one_or_none()
        if existing is not None:
            return PackCreateResult(pack=existing, created=False)
        raise ResourceConflictError("The YARA pack could not be recorded.") from exc
    await db.refresh(pack)
    return PackCreateResult(pack=pack, created=True)


async def activate_pack(db: AsyncSession, principal: Principal, pack_id: str) -> YaraPack:
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError("Activating a YARA pack is an administrator operation.")
    pack = (
        await db.execute(select(YaraPack).where(YaraPack.pack_id == pack_id).with_for_update())
    ).scalar_one_or_none()
    if pack is None:
        raise ResourceNotFoundError(f"Unknown YARA pack {pack_id!r}.")
    await db.execute(
        update(YaraPack)
        .where(YaraPack.id != pack.id, YaraPack.status == "active")
        .values(status="inactive")
    )
    pack.status = "active"
    pack.activated_at = _utcnow()
    _audit(
        db,
        action=AuditAction.YARA_PACK_ACTIVATE,
        actor=principal.user_id,
        details={"pack_id": pack.pack_id, "rules_sha256": pack.rules_sha256},
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ResourceConflictError(
            "Another YARA pack was activated concurrently; retry the request."
        ) from exc
    await db.refresh(pack)
    return pack


async def active_pack(db: AsyncSession) -> YaraPack | None:
    return (
        await db.execute(select(YaraPack).where(YaraPack.status == "active").limit(1))
    ).scalar_one_or_none()


async def list_packs(
    db: AsyncSession, *, limit: int = 50, offset: int = 0
) -> tuple[int, list[YaraPack]]:
    total = (await db.execute(select(func.count()).select_from(YaraPack))).scalar_one()
    rows = (
        (
            await db.execute(
                select(YaraPack).order_by(YaraPack.created_at.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return total, list(rows)


async def get_pack(db: AsyncSession, pack_id: str) -> YaraPack:
    pack = (
        await db.execute(select(YaraPack).where(YaraPack.pack_id == pack_id))
    ).scalar_one_or_none()
    if pack is None:
        raise ResourceNotFoundError(f"Unknown YARA pack {pack_id!r}.")
    return pack


__all__ = [
    "PackCreateResult",
    "activate_pack",
    "active_pack",
    "create_pack",
    "get_pack",
    "list_packs",
    "validate_rules",
]
