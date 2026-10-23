"""Retention and authorized-deletion service (Phase 02).

Design rules enforced here:

* Soft deletion never removes bytes; it only marks the case.
* Permanent deletion requires the destructive-operation policy decision
  (:func:`droidtrace.services.authorization.require_destructive_permission`),
  which is checked here and again at the route boundary.
* Permanent deletion never removes bytes that another artifact record still
  references.
* Permanent deletion records an audit event that *survives* the deletion of
  the case row (the ``audit_events.case_id`` foreign key is ``ON DELETE SET
  NULL`` and the ORM relationship no longer cascades the delete).
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.artifact_store.interface import ArtifactStore, NotFoundError
from droidtrace.core.logging import get_logger
from droidtrace.db.models import Artifact, AuditAction, AuditEvent, Case, DataTombstone
from droidtrace.services.authorization import (
    Principal,
    Role,
    require_destructive_permission,
)
from droidtrace.services.errors import (
    OperationConflictError,
    OperationNotPermittedError,
    PartialDeletionError,
    ResourceNotFoundError,
    ServiceError,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class PermanentDeletionOutcome:
    """Summary of an authorized permanent deletion."""

    case_id: UUID
    artifacts_deleted: int
    bytes_preserved_shared: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class RetentionCandidate:
    """A case whose retention window has elapsed."""

    case_id: UUID
    name: str
    retention_policy: str
    deleted_at: datetime
    expires_at: datetime
    artifact_count: int
    total_size_bytes: int


@dataclass(frozen=True)
class RetentionPreview:
    """A dry-run: what a retention run would delete, and what it would keep."""

    evaluated_cases: int
    candidates: tuple[RetentionCandidate, ...]
    skipped_legal_hold: int
    skipped_missing_window: int

    @property
    def total_bytes(self) -> int:
        return sum(candidate.total_size_bytes for candidate in self.candidates)


@dataclass(frozen=True)
class RetentionRun:
    """The result of an authorized retention run."""

    preview: RetentionPreview
    deleted_case_ids: tuple[UUID, ...]
    failures: tuple[dict[str, str], ...] = field(default_factory=tuple)


def _retention_days(policy: str | None) -> int | None:
    if not policy or not policy.endswith("d"):
        return None
    try:
        days = int(policy[:-1])
    except ValueError:
        return None
    return days if days > 0 else None


async def preview_retention(
    db: AsyncSession,
    principal: Principal,
    *,
    now: datetime | None = None,
    limit: int = 100,
) -> RetentionPreview:
    """Report what retention would remove; this function changes nothing."""
    if not principal.has_role(Role.ADMIN):
        raise OperationNotPermittedError("Retention preview requires the 'admin' role.")
    current = now or datetime.now(UTC)
    cases = list((await db.execute(select(Case).order_by(Case.deleted_at))).scalars().all())
    candidates: list[RetentionCandidate] = []
    skipped_legal_hold = 0
    skipped_missing_window = 0
    for case in cases:
        if case.legal_hold:
            skipped_legal_hold += 1
            continue
        days = _retention_days(case.retention_policy)
        if days is None or case.deleted_at is None:
            skipped_missing_window += 1
            continue
        expires_at = case.deleted_at + timedelta(days=days)
        if expires_at > current:
            continue
        count, size = (
            await db.execute(
                select(
                    func.count(Artifact.id), func.coalesce(func.sum(Artifact.size_bytes), 0)
                ).where(Artifact.case_id == case.id)
            )
        ).one()
        candidates.append(
            RetentionCandidate(
                case_id=case.id,
                name=case.name,
                retention_policy=case.retention_policy or "",
                deleted_at=case.deleted_at,
                expires_at=expires_at,
                artifact_count=int(count),
                total_size_bytes=int(size),
            )
        )
        if len(candidates) >= limit:
            break
    return RetentionPreview(
        evaluated_cases=len(cases),
        candidates=tuple(candidates),
        skipped_legal_hold=skipped_legal_hold,
        skipped_missing_window=skipped_missing_window,
    )


async def get_case_or_404(db: AsyncSession, case_id: UUID) -> Case:
    """Load a case or raise :class:`ResourceNotFoundError`."""
    case = await db.get(Case, case_id)
    if case is None:
        raise ResourceNotFoundError("Case not found")
    return case


async def set_retention_policy(
    db: AsyncSession,
    case_id: UUID,
    retention_days: int,
    legal_hold: bool,
    principal: Principal,
) -> Case:
    """Set the retention policy of a case and record the change."""
    case = await get_case_or_404(db, case_id)

    if case.deleted_at:
        raise OperationConflictError("Cannot set retention on deleted case")

    case.retention_policy = f"{retention_days}d"
    case.legal_hold = legal_hold

    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_UPDATE,
            actor=principal.user_id,
            details={
                "retention_policy": case.retention_policy,
                "legal_hold": case.legal_hold,
                "auth_method": principal.auth_method,
            },
        )
    )

    await db.commit()
    await db.refresh(case)
    return case


async def soft_delete_case(
    db: AsyncSession,
    case_id: UUID,
    reason: str,
    principal: Principal,
) -> Case:
    """Mark a case as deleted. No bytes are removed."""
    case = await get_case_or_404(db, case_id)

    if case.deleted_at:
        raise OperationConflictError("Case already deleted")

    if case.legal_hold:
        raise OperationConflictError("Case has legal hold; cannot delete")

    case.deleted_at = datetime.now(UTC)

    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_SOFT_DELETE,
            actor=principal.user_id,
            details={"reason": reason, "auth_method": principal.auth_method},
        )
    )

    await db.commit()
    await db.refresh(case)
    return case


async def restore_case(
    db: AsyncSession,
    case_id: UUID,
    principal: Principal,
) -> Case:
    """Restore a soft-deleted case."""
    case = await get_case_or_404(db, case_id)

    if not case.deleted_at:
        raise OperationConflictError("Case not deleted")

    case.deleted_at = None

    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_UPDATE,
            actor=principal.user_id,
            details={"restored": True, "auth_method": principal.auth_method},
        )
    )

    await db.commit()
    await db.refresh(case)
    return case


async def digest_referenced_elsewhere(db: AsyncSession, artifact: Artifact) -> bool:
    """True when another artifact record still points at the same bytes.

    The check is made against the database, not only against the artifact
    store, so shared content is protected even when two cases ingested the
    same bytes under different object ids.
    """
    stmt = (
        select(func.count())
        .select_from(Artifact)
        .where(
            Artifact.sha256 == artifact.sha256,
            Artifact.id != artifact.id,
        )
    )
    return bool((await db.execute(stmt)).scalar_one())


def _add_tombstone(
    db: AsyncSession,
    *,
    case_id: UUID | None,
    object_type: str,
    object_id: str,
    digest: str | None,
    reason: str,
    actor: str,
) -> None:
    """Record a durable deletion marker that survives the case row."""
    db.add(
        DataTombstone(
            case_id=case_id,
            object_type=object_type,
            object_id=object_id,
            digest=digest,
            reason=reason[:500],
            actor=actor,
        )
    )


async def permanently_delete_case(
    db: AsyncSession,
    case_id: UUID,
    reason: str,
    principal: Principal,
    artifact_store: ArtifactStore,
) -> PermanentDeletionOutcome:
    """Permanently delete a case, its artifacts and their bytes.

    Refuses unless the destructive-operation policy allows it. Bytes that are
    still referenced by another artifact record are preserved.
    """
    require_destructive_permission(principal, "Case permanent deletion")

    case = await get_case_or_404(db, case_id)

    if case.legal_hold:
        raise OperationConflictError("Case has legal hold; cannot delete")

    artifacts = list(
        (await db.execute(select(Artifact).where(Artifact.case_id == case_id))).scalars().all()
    )

    deleted_object_ids: list[str] = []
    preserved_object_ids: list[str] = []
    failures: list[dict[str, str]] = []

    for artifact in artifacts:
        shared = await digest_referenced_elsewhere(db, artifact)
        try:
            artifact_store.delete(
                artifact.object_id,
                force=True,
                preserve_bytes=shared,
            )
        except NotFoundError:
            # The bytes are already gone: the record is stale. Removing the
            # row repairs the dangling reference instead of failing.
            logger.warning(
                "artifact_bytes_already_absent",
                object_id=artifact.object_id,
            )
        except Exception as exc:  # noqa: BLE001 - reported as a partial failure
            logger.warning(
                "artifact_store_delete_failed",
                object_id=artifact.object_id,
                error=str(exc),
            )
            failures.append({"object_id": artifact.object_id, "error": str(exc)})
            continue

        deleted_object_ids.append(artifact.object_id)
        if shared:
            preserved_object_ids.append(artifact.object_id)

    if failures:
        # Keep the database consistent with the store: rows of objects whose
        # bytes were removed are dropped, rows of objects whose bytes are
        # still present are kept. The case itself stays so the operator can
        # retry the operation.
        removed = set(deleted_object_ids)
        for artifact in artifacts:
            if artifact.object_id in removed:
                _add_tombstone(
                    db,
                    case_id=case_id,
                    object_type="artifact",
                    object_id=artifact.object_id,
                    digest=artifact.sha256,
                    reason=f"partial case deletion: {reason}",
                    actor=principal.user_id,
                )
                await db.delete(artifact)
        await db.commit()
        raise PartialDeletionError(
            f"Permanent deletion failed for {len(failures)} artifact(s); "
            f"{len(deleted_object_ids)} artifact(s) were removed.",
            failures,
        )

    for artifact in artifacts:
        _add_tombstone(
            db,
            case_id=case.id,
            object_type="artifact",
            object_id=artifact.object_id,
            digest=artifact.sha256,
            reason=reason,
            actor=principal.user_id,
        )
    _add_tombstone(
        db,
        case_id=case.id,
        object_type="case",
        object_id=str(case.id),
        digest=None,
        reason=reason,
        actor=principal.user_id,
    )
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_DELETE,
            actor=principal.user_id,
            details={
                "reason": reason,
                "artifacts_deleted": len(deleted_object_ids),
                "bytes_preserved_shared": preserved_object_ids,
                "auth_method": principal.auth_method,
                "case_id": str(case.id),
                "tombstones": len(artifacts) + 1,
            },
        )
    )
    await db.flush()

    await db.delete(case)
    await db.commit()

    logger.info(
        "case_permanently_deleted",
        case_id=str(case_id),
        actor=principal.user_id,
        artifacts_deleted=len(deleted_object_ids),
        bytes_preserved_shared=len(preserved_object_ids),
    )

    return PermanentDeletionOutcome(
        case_id=case_id,
        artifacts_deleted=len(deleted_object_ids),
        bytes_preserved_shared=tuple(preserved_object_ids),
    )


async def run_retention(
    db: AsyncSession,
    principal: Principal,
    artifact_store: ArtifactStore,
    *,
    now: datetime | None = None,
    limit: int = 100,
) -> RetentionRun:
    """Permanently delete cases whose retention window has elapsed.

    This is a destructive operation: the policy is checked before the
    preview, and again by each permanent deletion. A case under legal hold is
    never a candidate, and a failure on one case does not delete the rest
    silently: the failure is reported with the case id.
    """
    require_destructive_permission(principal, "Retention pruning")
    preview = await preview_retention(db, principal, now=now, limit=limit)
    deleted: list[UUID] = []
    failures: list[dict[str, str]] = []
    for candidate in preview.candidates:
        try:
            await permanently_delete_case(
                db,
                candidate.case_id,
                f"retention policy {candidate.retention_policy} elapsed",
                principal,
                artifact_store,
            )
        except ServiceError as exc:
            await db.rollback()
            failures.append({"case_id": str(candidate.case_id), "error": exc.detail})
            continue
        except Exception as exc:  # noqa: BLE001 - one case must not stop the run
            await db.rollback()
            logger.warning(
                "retention_case_failed",
                case_id=str(candidate.case_id),
                error=str(exc),
            )
            failures.append({"case_id": str(candidate.case_id), "error": str(exc)})
            continue
        deleted.append(candidate.case_id)
        db.add(
            AuditEvent(
                case_id=None,
                action=AuditAction.RETENTION_PRUNED,
                actor=principal.user_id,
                details={
                    "case_id": str(candidate.case_id),
                    "retention_policy": candidate.retention_policy,
                    "artifacts": candidate.artifact_count,
                    "bytes": candidate.total_size_bytes,
                },
            )
        )
        await db.commit()
    return RetentionRun(
        preview=preview,
        deleted_case_ids=tuple(deleted),
        failures=tuple(failures),
    )
