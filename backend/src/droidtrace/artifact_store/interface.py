"""ArtifactStore interface (Abstract Base Class) per ADR-003."""

import os
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any, BinaryIO


@dataclass(frozen=True)
class ArtifactMetadata:
    object_id: str  # UUID v7 (timestamp-ordered)
    sha256: str  # 64 hex chars
    size_bytes: int
    mime_type: str | None
    original_filename: str  # User-provided, not used as path
    acquired_at: datetime
    acquired_by: str  # User ID / "system"
    source: str  # "upload", "derived", "import"
    parent_object_id: str | None = None
    transform: str | None = None  # e.g., "androguard-decompile:v1.2.3"
    validation_warnings: tuple[str, ...] = ()
    storage_path: str | None = None
    storage_backend: str = "local"


@dataclass(frozen=True)
class StagedArtifact:
    """Returned from stage(); caller writes to stream, then commit()."""

    staging_id: str
    stream: BinaryIO
    expected_sha256: str | None  # If provided, verified on commit


class ArtifactStore(ABC):
    @abstractmethod
    def stage(self, metadata_hint: ArtifactMetadata) -> StagedArtifact:
        """Allocate staging area; return writable stream."""

    @abstractmethod
    def commit(self, staging_id: str, actual_sha256: str) -> ArtifactMetadata:
        """Verify hash, move to permanent storage, return final metadata."""

    @abstractmethod
    def open_read_only(self, object_id: str) -> BinaryIO:
        """Return read-only stream; raises NotFound if missing."""

    @abstractmethod
    def get_metadata(self, object_id: str) -> ArtifactMetadata:
        """Return metadata without reading bytes."""

    @abstractmethod
    def verify_integrity(self, object_id: str) -> bool:
        """Recompute SHA-256; return True if matches stored metadata."""

    @abstractmethod
    def delete(self, object_id: str, force: bool = False, preserve_bytes: bool = False) -> None:
        """Delete artifact and derived children if force=True.

        When ``preserve_bytes`` is True the object bytes are kept even if no
        other metadata file references them. This is used when another
        artifact record still points at the same content: the record is
        removed, the shared bytes are not.
        """

    @abstractmethod
    def list_derived(self, parent_object_id: str) -> list[ArtifactMetadata]:
        """List all artifacts derived from a parent."""

    @abstractmethod
    def manifest(self) -> list[ArtifactMetadata]:
        """Detached manifest: all committed artifacts with digests."""

    @abstractmethod
    def health_check(self) -> bool:
        """Whether the backing store is reachable and usable.

        This is an availability check, not an integrity scan. It must not
        raise, and it must not return True when the store cannot be written.
        """

    def capacity(self) -> dict[str, int] | None:
        """Free/total bytes when the backend can report them honestly."""
        return None

    def reconciliation_report(self) -> dict[str, Any]:
        """A non-destructive consistency report for operators.

        A backend that cannot enumerate its own storage must say so rather
        than return an empty report that looks healthy. Reconciliation never
        deletes evidence: orphan bytes are retained for an operator to
        investigate, because bytes without a metadata row may be the only
        surviving copy of evidence after a partial failure.
        """
        return {"supported": False}


class NotFoundError(Exception):
    """Raised when an artifact is not found."""

    pass


class IntegrityError(Exception):
    """Raised when SHA-256 verification fails."""

    pass


def generate_object_id() -> str:
    """Generate a timestamp-ordered UUID v7 (RFC 9562) as 32 hex chars."""
    unix_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand_a = int.from_bytes(os.urandom(2), "big") & 0x0FFF
    rand_b = int.from_bytes(os.urandom(8), "big") & ((1 << 62) - 1)
    value = (unix_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return format(value, "032x")


def generate_staging_id() -> str:
    """Generate a random staging ID."""
    return uuid.uuid4().hex
