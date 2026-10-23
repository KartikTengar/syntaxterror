"""Artifact lifecycle service (Phase 02).

Original evidence is immutable (AGENTS.md 1.1): deleting an *original*
artifact through the API destroys raw evidence, so it is treated as a
destructive operation and requires the same policy decision as permanent case
deletion. Derived artifacts are re-derivable scratch output and may be removed
by an ordinary analyst.

Bytes that another artifact record still references are never removed.
"""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.artifact_store.interface import ArtifactStore, NotFoundError
from droidtrace.core.logging import get_logger
from droidtrace.db.models import Artifact, ArtifactSource, AuditAction, AuditEvent, Case
from droidtrace.services.authorization import (
    Action,
    Principal,
    enforce_case_access,
    require_destructive_permission,
)
from droidtrace.services.errors import OperationConflictError, ResourceNotFoundError
from droidtrace.services.retention_service import digest_referenced_elsewhere

logger = get_logger(__name__)

ORIGINAL_SOURCES = frozenset({ArtifactSource.UPLOAD, ArtifactSource.IMPORT})


async def get_artifact_or_404(db: AsyncSession, artifact_id: UUID) -> Artifact:
    """Load an artifact or raise :class:`ResourceNotFoundError`."""
    artifact = await db.get(Artifact, artifact_id)
    if artifact is None:
        raise ResourceNotFoundError("Artifact not found")
    return artifact


async def _descendants(db: AsyncSession, artifact: Artifact) -> list[Artifact]:
    """All derived artifacts below ``artifact`` (deepest last)."""
    stmt = select(Artifact).where(Artifact.parent_object_id == artifact.object_id)
    children = list((await db.execute(stmt)).scalars().all())

    collected: list[Artifact] = []
    for child in children:
        collected.extend(await _descendants(db, child))
        collected.append(child)
    return collected


def _is_original(artifact: Artifact) -> bool:
    """True when the artifact is original evidence rather than derived output."""
    source = artifact.source
    if isinstance(source, str):
        source = ArtifactSource(source)
    return source in ORIGINAL_SOURCES


async def delete_artifact(
    db: AsyncSession,
    artifact_id: UUID,
    principal: Principal,
    artifact_store: ArtifactStore,
    *,
    force: bool = False,
) -> int:
    """Delete an artifact and, when ``force`` is set, its derived children.

    Returns the number of artifact records removed.
    """
    artifact = await get_artifact_or_404(db, artifact_id)

    # The ownership is checked for **every** artifact, derived ones
    # included. A derived artifact holds the preserved engine reports, and
    # deleting one removes evidence: it is a write on the case, and it is
    # authorized like one.
    case = await db.get(Case, artifact.case_id)
    enforce_case_access(principal, case, Action.WRITE)

    if _is_original(artifact):
        require_destructive_permission(principal, "Deletion of original evidence")

    derived = await _descendants(db, artifact)
    if derived and not force:
        raise OperationConflictError(
            f"Artifact has {len(derived)} derived children; use force=true to delete"
        )

    targets = [artifact, *derived]

    removed: list[tuple[Artifact, bool]] = []
    preserved: list[str] = []
    for target in reversed(targets):
        shared = await digest_referenced_elsewhere(db, target)
        try:
            artifact_store.delete(
                target.object_id,
                force=True,
                preserve_bytes=shared,
            )
        except NotFoundError:
            # The bytes are already gone: the record is stale. Removing the
            # row repairs the dangling reference instead of failing.
            logger.warning(
                "artifact_bytes_already_absent",
                object_id=target.object_id,
            )
        removed.append((target, shared))
        if shared:
            preserved.append(target.object_id)

    for target, shared in removed:
        db.add(
            AuditEvent(
                case_id=target.case_id,
                artifact_id=target.id,
                action=AuditAction.ARTIFACT_DELETE,
                actor=principal.user_id,
                details={
                    "object_id": target.object_id,
                    "source": str(target.source),
                    "bytes_preserved_shared": shared,
                    "auth_method": principal.auth_method,
                },
            )
        )

    for target, _shared in removed:
        await db.delete(target)

    await db.commit()

    logger.info(
        "artifact_deleted",
        artifact_id=str(artifact_id),
        actor=principal.user_id,
        removed=len(removed),
        bytes_preserved_shared=len(preserved),
    )

    return len(removed)
