"""The analyst's disposition of a finding (Phase 11, Slice J).

An analyst reaches a conclusion about a finding — *this is real*, *this is
a false positive*, *this is accepted risk* — and the conclusion has to be
recorded, attributed, explained and reconstructable.

The rules that shape this service:

* **The finding is never rewritten.** The engine's observation and its
  payload stay exactly as they were. The decision is a separate record
  that points at the finding. An analyst who *could* edit the engine's
  finding would be able to change the evidence, and the evidence is not
  the analyst's to change.
* **The history is append-only.** A disposition is never edited and never
  deleted. A change of mind is a *new* disposition whose
  ``previous_status`` names the one it replaced, so the sequence of
  dispositions reconstructs how the analyst's view evolved. Nothing is
  erased, including a decision that was later reversed.
* **A rejection or an acceptance has to be justified.** Confirming a
  finding needs no argument; calling it a false positive does, because a
  false positive that nobody can explain is a false positive that hides
  real evidence.
* **The decision is scoped to the case.** A finding of another case is
  not found, exactly like the finding itself.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.db.models import (
    AuditAction,
    AuditEvent,
    Finding,
    FindingDisposition,
)

#: The conclusions an analyst may reach.
DISPOSITION_STATUSES = ("confirmed", "rejected", "accepted_risk", "reopened")

#: The conclusions that have to be justified.
STATUSES_REQUIRING_A_REASON = ("rejected", "accepted_risk")

#: The maximum length of an analyst's note.
NOTE_MAX_LENGTH = 4000

#: The maximum length of the justification.
REASON_MAX_LENGTH = 2000


class DispositionError(ValueError):
    """A disposition that is not acceptable."""


async def current_disposition(db: AsyncSession, *, finding_id: str) -> FindingDisposition | None:
    """The latest disposition of a finding, when it has one.

    The latest is the current one: a later disposition supersedes an
    earlier one and says so in its ``previous_status``.
    """
    result = await db.execute(
        select(FindingDisposition)
        .where(FindingDisposition.finding_id == finding_id)
        .order_by(FindingDisposition.created_at.desc(), FindingDisposition.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def disposition_history(
    db: AsyncSession, *, analysis_run_id: UUID
) -> list[FindingDisposition]:
    """Every disposition of a run, oldest first."""
    result = await db.execute(
        select(FindingDisposition)
        .where(FindingDisposition.analysis_run_id == analysis_run_id)
        .order_by(FindingDisposition.created_at, FindingDisposition.id)
    )
    return list(result.scalars().all())


async def record_disposition(
    db: AsyncSession,
    *,
    analysis_run_id: UUID,
    case_id: UUID,
    finding_id: str,
    status: str,
    actor: str,
    note: str | None = None,
    reason: str | None = None,
) -> FindingDisposition:
    """Record one analyst decision about one finding.

    The finding is looked up in the run, so a decision cannot be attached
    to a finding that does not exist, and it is never modified.
    """
    if status not in DISPOSITION_STATUSES:
        raise DispositionError(
            f"'{status}' is not a disposition. The accepted values are: "
            + ", ".join(DISPOSITION_STATUSES)
            + "."
        )
    if note and len(note) > NOTE_MAX_LENGTH:
        raise DispositionError(
            f"The note is longer than the {NOTE_MAX_LENGTH} characters a note may be."
        )
    if reason and len(reason) > REASON_MAX_LENGTH:
        raise DispositionError(
            f"The reason is longer than the {REASON_MAX_LENGTH} characters it may be."
        )
    if status in STATUSES_REQUIRING_A_REASON and not (reason and reason.strip()):
        raise DispositionError(
            f"A '{status}' disposition needs a reason: a false positive that nobody "
            "can explain is a false positive that hides real evidence."
        )

    finding = await db.execute(
        select(Finding).where(
            Finding.analysis_run_id == analysis_run_id, Finding.finding_id == finding_id
        )
    )
    if finding.scalars().first() is None:
        raise DispositionError("The finding does not exist in this analysis run.")

    previous = await current_disposition(db, finding_id=finding_id)
    disposition = FindingDisposition(
        case_id=case_id,
        analysis_run_id=analysis_run_id,
        finding_id=finding_id,
        status=status,
        previous_status=previous.status if previous is not None else None,
        note=note,
        reason=reason,
        actor=actor,
        created_at=datetime.now(UTC),
    )
    db.add(disposition)
    db.add(
        AuditEvent(
            case_id=case_id,
            action=AuditAction.FINDING_DISPOSITION,
            actor=actor,
            details={
                "finding_id": finding_id,
                "status": status,
                "previous_status": disposition.previous_status,
                "has_reason": bool(reason),
                "has_note": bool(note),
            },
        )
    )
    await db.flush()
    return disposition


__all__ = [
    "DISPOSITION_STATUSES",
    "NOTE_MAX_LENGTH",
    "REASON_MAX_LENGTH",
    "STATUSES_REQUIRING_A_REASON",
    "DispositionError",
    "current_disposition",
    "disposition_history",
    "record_disposition",
]
