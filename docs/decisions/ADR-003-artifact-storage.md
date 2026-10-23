# ADR-003: Artifact Storage Abstraction and Local Filesystem Adapter

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 02 — Artifact Store

## Context

DroidTrace must handle uploaded APKs and derived artifacts with:
- **Immutability**: Original artifacts never modified after commit
- **Integrity**: SHA-256 verified on write and read
- **Provenance**: Every artifact knows its parent, transform, and acquisition metadata
- **Storage flexibility**: Local filesystem for Phase 2; S3/MinIO for hosted/air-gapped parity
- **Security**: No path traversal; staging area not web-accessible; safe object keys
- **Backup/restore**: Database + artifact files restorable as atomic unit

## Decision

### 1. ArtifactStore Interface (Abstract Base Class)

```python
# backend/src/droidtrace/artifact_store/interface.py
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import BinaryIO, Optional
import datetime

@dataclass(frozen=True)
class ArtifactMetadata:
    object_id: str              # UUID v7 (timestamp-ordered)
    sha256: str                 # 64 hex chars
    size_bytes: int
    mime_type: Optional[str]
    original_filename: str      # User-provided, not used as path
    acquired_at: datetime.datetime
    acquired_by: str            # User ID / "system"
    source: str                 # "upload", "derived", "import"
    parent_object_id: Optional[str] = None
    transform: Optional[str] = None  # e.g., "androguard-decompile:v1.2.3"
    validation_warnings: tuple[str, ...] = ()

@dataclass(frozen=True)
class StagedArtifact:
    """Returned from stage(); caller writes to stream, then commit()."""
    staging_id: str
    stream: BinaryIO
    expected_sha256: Optional[str]  # If provided, verified on commit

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
    def delete(self, object_id: str, force: bool = False) -> None:
        """Delete artifact and derived children if force=True."""

    @abstractmethod
    def list_derived(self, parent_object_id: str) -> list[ArtifactMetadata]:
        """List all artifacts derived from a parent."""

    @abstractmethod
    def manifest(self) -> list[ArtifactMetadata]:
        """Detached manifest: all committed artifacts with digests."""
```

### 2. Local Filesystem Adapter Implementation

**Storage Layout:**
```
/var/lib/droidtrace/artifacts/
├── staging/                    # Temporary, cleaned on startup
│   └── {staging_id}.bin
├── objects/                    # Immutable, content-addressed (first 2 chars / next 2 / rest)
│   └── ab/cd/ef1234567890...bin
├── metadata/                   # JSON metadata per object_id
│   └── {object_id}.json
└── derived_index/              # Parent → [child object_ids] (optional, for fast lookup)
    └── {parent_object_id}.json
```

**Key Properties:**
- **Staging**: Random UUID staging IDs; stream writes to `/staging/{id}.bin`; `commit()` verifies hash, moves to `objects/` via `sha256[:2]/sha256[2:4]/sha256[4:]`, writes metadata JSON
- **Immutability**: `objects/` is write-once; `commit()` fails if target exists with different hash
- **Derived artifacts**: Store `parent_object_id` and `transform` in metadata; `derived_index` enables fast listing
- **No user filenames in paths**: Object keys are SHA-256 based; original filename only in metadata
- **Web-inaccessible**: Storage root outside web root; served via authenticated API endpoint only

### 3. Future S3/MinIO Adapter

Same interface; `stage()` → presigned PUT URL or multipart upload; `commit()` → verify ETag/Checksum; `open_read_only()` → presigned GET or stream from S3. Metadata in DynamoDB or PostgreSQL (preferred: keep metadata in PG, only bytes in S3).

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Database BLOBs** | ACID, single backup | Large objects bloat DB; streaming hard; no CDN/s3 parity | Rejected |
| **GridFS (MongoDB)** | Native chunking | Adds MongoDB dependency; overkill | Rejected |
| **Direct S3 only** | Cloud-native | No local dev parity without MinIO; Phase 2 needs local-first | Rejected — interface-first with local adapter |
| **Content-addressed only (no DB metadata)** | Simple | No provenance, transforms, RBAC, derived indexing | Rejected — metadata essential |

## Consequences

### Positive
- **Testable**: In-memory adapter for unit tests; FS adapter for integration
- **Extensible**: S3 adapter drops in without business logic changes
- **Forensic integrity**: Content-addressed storage + detached manifest = tamper evidence
- **Derived tracking**: Parent/transform metadata enables full lineage

### Negative
- **Two-phase write**: Stage → commit adds latency (mitigated: streaming, not buffering)
- **Metadata duplication**: JSON files + PostgreSQL — *PG is source of truth; JSON is backup/manifest aid*
- **Staging cleanup**: Orphaned staging files on crash — *cleanup on startup + TTL janitor job*

### Risks
- **Filesystem limits**: Millions of files in `objects/` — *sharding by hash prefix (2+2) handles scale*
- **Cross-device moves**: `commit()` may cross filesystem boundaries — *use `shutil.move` with fallback copy+unlink*
- **Concurrent commits**: Two stages with same hash — *idempotent: second commit verifies existing file matches*

## Validation

- [ ] Unit tests: InMemoryArtifactStore passes all interface contracts
- [ ] Integration test: FS adapter — upload → stage → commit → verify → read → manifest
- [ ] Tamper test: Modify file in `objects/` → `verify_integrity()` returns False
- [ ] Derived test: Commit derived artifact → `list_derived(parent)` returns child
- [ ] Restart test: Container restart → all committed artifacts present, manifest valid
- [ ] Traversal test: Malicious filename `../../etc/passwd` → stored safely under hash key

## References

- Phase 02 plan: `PHASE-02-CASES_ARTIFACT_STORE_PROVENANCE.md` §3–6
- ADR-001: Monorepo Structure (worker/backend share this interface)
- ADR-007: External Network Policy (storage never exposes keys)

---

*Decision recorded during Phase 00. Implementation in Phase 02.*