"""Local Filesystem Adapter for ArtifactStore per ADR-003."""

import hashlib
import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from droidtrace.artifact_store.interface import (
    ArtifactMetadata,
    ArtifactStore,
    IntegrityError,
    NotFoundError,
    StagedArtifact,
    generate_staging_id,
)

_STAGING_SUFFIX = ".bin"
_HINT_SUFFIX = ".hint.json"


class LocalArtifactStore(ArtifactStore):
    """Local filesystem implementation of ArtifactStore.

    Storage Layout:
    /var/lib/droidtrace/artifacts/
    ├── staging/                    # Temporary, purged on startup
    │   ├── {staging_id}.bin
    │   └── {staging_id}.hint.json
    ├── objects/                    # Immutable, content-addressed (sha[:2]/sha[2:4]/sha[4:])
    ├── metadata/                   # JSON metadata per object_id
    └── derived_index/              # parent_object_id -> [child object_ids]
    """

    def __init__(self, root_path: str = "/var/lib/droidtrace/artifacts") -> None:
        self.root = Path(root_path)
        self.staging_dir = self.root / "staging"
        self.objects_dir = self.root / "objects"
        self.metadata_dir = self.root / "metadata"
        self.derived_index_dir = self.root / "derived_index"

        for dir_path in (
            self.staging_dir,
            self.objects_dir,
            self.metadata_dir,
            self.derived_index_dir,
        ):
            dir_path.mkdir(parents=True, exist_ok=True)

        self._purge_staging()

    def _purge_staging(self) -> None:
        """Drop orphaned staging data; staged bytes are never evidence."""
        if not self.staging_dir.exists():
            return
        for path in self.staging_dir.iterdir():
            if path.is_file():
                path.unlink(missing_ok=True)

    def _object_path(self, sha256: str) -> Path:
        """Content-addressed path from SHA-256."""
        return self.objects_dir / sha256[:2] / sha256[2:4] / f"{sha256[4:]}{_STAGING_SUFFIX}"

    def _metadata_path(self, object_id: str) -> Path:
        return self.metadata_dir / f"{object_id}.json"

    def _derived_index_path(self, parent_object_id: str) -> Path:
        return self.derived_index_dir / f"{parent_object_id}.json"

    def _staging_path(self, staging_id: str) -> Path:
        return self.staging_dir / f"{staging_id}{_STAGING_SUFFIX}"

    def _hint_path(self, staging_id: str) -> Path:
        return self.staging_dir / f"{staging_id}{_HINT_SUFFIX}"

    @staticmethod
    def _deterministic_object_id(sha256: str) -> str:
        """Stable ID when the caller did not supply one (idempotent re-ingest)."""
        return f"obj-{sha256[:32]}"

    def _write_json(self, path: Path, payload: dict | list) -> None:
        """Atomic JSON write so metadata is never observed half-written."""
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        tmp_path.parent.mkdir(parents=True, exist_ok=True)
        with tmp_path.open("w") as handle:
            json.dump(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)

    def stage(self, metadata_hint: ArtifactMetadata) -> StagedArtifact:
        """Allocate staging area; return writable stream."""
        staging_id = generate_staging_id()
        stream = self._staging_path(staging_id).open("wb")

        acquired_at = metadata_hint.acquired_at or datetime.now(UTC)
        self._write_json(
            self._hint_path(staging_id),
            {
                "object_id": metadata_hint.object_id,
                "sha256": metadata_hint.sha256,
                "mime_type": metadata_hint.mime_type,
                "original_filename": metadata_hint.original_filename,
                "acquired_at": acquired_at.isoformat(),
                "acquired_by": metadata_hint.acquired_by,
                "source": metadata_hint.source,
                "parent_object_id": metadata_hint.parent_object_id,
                "transform": metadata_hint.transform,
                "validation_warnings": list(metadata_hint.validation_warnings),
            },
        )

        return StagedArtifact(
            staging_id=staging_id,
            stream=stream,
            expected_sha256=metadata_hint.sha256 or None,
        )

    def _read_hint(self, staging_id: str) -> dict:
        hint_path = self._hint_path(staging_id)
        if not hint_path.exists():
            return {}
        try:
            with hint_path.open("r") as handle:
                payload = json.load(handle)
        except json.JSONDecodeError:
            return {}
        return payload if isinstance(payload, dict) else {}

    def _discard_staging(self, staging_id: str) -> None:
        self._staging_path(staging_id).unlink(missing_ok=True)
        self._hint_path(staging_id).unlink(missing_ok=True)

    def commit(self, staging_id: str, actual_sha256: str) -> ArtifactMetadata:
        """Verify hash, move to permanent storage, return final metadata."""
        staging_path = self._staging_path(staging_id)
        if not staging_path.exists():
            raise NotFoundError(f"Staging file not found: {staging_id}")

        computed = self._compute_sha256(staging_path)
        if actual_sha256 and computed != actual_sha256:
            self._discard_staging(staging_id)
            raise IntegrityError(f"SHA-256 mismatch: expected {actual_sha256}, got {computed}")

        sha256 = computed
        hint = self._read_hint(staging_id)
        object_id = str(hint.get("object_id") or "").strip() or self._deterministic_object_id(
            sha256
        )

        existing_meta_path = self._metadata_path(object_id)
        if existing_meta_path.exists():
            existing = self._read_metadata(object_id)
            if existing.sha256 == sha256:
                self._discard_staging(staging_id)
                return existing
            raise IntegrityError(
                f"object_id {object_id} already committed with digest {existing.sha256}"
            )

        object_path = self._object_path(sha256)
        object_path.parent.mkdir(parents=True, exist_ok=True)
        if object_path.exists():
            # Identical bytes already stored; drop the duplicate staged copy.
            self._discard_staging(staging_id)
        else:
            shutil.move(str(staging_path), str(object_path))
            self._hint_path(staging_id).unlink(missing_ok=True)

        acquired_at_raw = hint.get("acquired_at")
        try:
            acquired_at = (
                datetime.fromisoformat(acquired_at_raw) if acquired_at_raw else datetime.now(UTC)
            )
        except (TypeError, ValueError):
            acquired_at = datetime.now(UTC)

        metadata = ArtifactMetadata(
            object_id=object_id,
            sha256=sha256,
            size_bytes=object_path.stat().st_size,
            mime_type=hint.get("mime_type"),
            original_filename=hint.get("original_filename", ""),
            acquired_at=acquired_at,
            acquired_by=hint.get("acquired_by", "system"),
            source=hint.get("source", "upload"),
            parent_object_id=hint.get("parent_object_id"),
            transform=hint.get("transform"),
            validation_warnings=tuple(hint.get("validation_warnings", [])),
            storage_path=str(object_path),
            storage_backend="local",
        )

        self._write_metadata(metadata)

        if metadata.parent_object_id:
            self._add_derived(metadata.parent_object_id, object_id)

        return metadata

    def _compute_sha256(self, path: Path) -> str:
        sha256 = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _write_metadata(self, metadata: ArtifactMetadata) -> None:
        self._write_json(
            self._metadata_path(metadata.object_id),
            {
                "object_id": metadata.object_id,
                "sha256": metadata.sha256,
                "size_bytes": metadata.size_bytes,
                "mime_type": metadata.mime_type,
                "original_filename": metadata.original_filename,
                "acquired_at": metadata.acquired_at.isoformat(),
                "acquired_by": metadata.acquired_by,
                "source": metadata.source,
                "parent_object_id": metadata.parent_object_id,
                "transform": metadata.transform,
                "validation_warnings": list(metadata.validation_warnings),
                "storage_path": metadata.storage_path,
                "storage_backend": metadata.storage_backend,
            },
        )

    def _read_metadata(self, object_id: str) -> ArtifactMetadata:
        meta_path = self._metadata_path(object_id)
        if not meta_path.exists():
            raise NotFoundError(f"Metadata not found for object_id: {object_id}")

        with meta_path.open("r") as handle:
            data = json.load(handle)

        return ArtifactMetadata(
            object_id=data["object_id"],
            sha256=data["sha256"],
            size_bytes=data["size_bytes"],
            mime_type=data.get("mime_type"),
            original_filename=data.get("original_filename", ""),
            acquired_at=datetime.fromisoformat(data["acquired_at"]),
            acquired_by=data["acquired_by"],
            source=data["source"],
            parent_object_id=data.get("parent_object_id"),
            transform=data.get("transform"),
            validation_warnings=tuple(data.get("validation_warnings", [])),
            storage_path=data.get("storage_path"),
            storage_backend=data.get("storage_backend", "local"),
        )

    def open_read_only(self, object_id: str) -> BinaryIO:
        """Return read-only stream; raises NotFound if missing."""
        metadata = self.get_metadata(object_id)
        object_path = self._object_path(metadata.sha256)
        if not object_path.exists():
            raise NotFoundError(f"Object file not found: {object_id}")
        return object_path.open("rb")

    def get_metadata(self, object_id: str) -> ArtifactMetadata:
        """Return metadata without reading bytes."""
        return self._read_metadata(object_id)

    def verify_integrity(self, object_id: str) -> bool:
        """Recompute SHA-256; return True if it matches stored metadata."""
        metadata = self.get_metadata(object_id)
        object_path = self._object_path(metadata.sha256)
        if not object_path.exists():
            return False
        return self._compute_sha256(object_path) == metadata.sha256

    def _sha_referenced(self, sha256: str) -> bool:
        """True when another committed object still points at these bytes."""
        for meta_path in self.metadata_dir.glob("*.json"):
            try:
                with meta_path.open("r") as handle:
                    if json.load(handle).get("sha256") == sha256:
                        return True
            except (json.JSONDecodeError, OSError):
                continue
        return False

    def delete(self, object_id: str, force: bool = False, preserve_bytes: bool = False) -> None:
        """Delete artifact and derived children if force=True."""
        metadata = self.get_metadata(object_id)

        derived = self.list_derived(object_id)
        if derived and not force:
            raise ValueError(
                f"Artifact has {len(derived)} derived children; use force=True to delete"
            )

        for child in derived:
            self.delete(child.object_id, force=True)

        if metadata.parent_object_id:
            self._remove_derived(metadata.parent_object_id, object_id)

        self._metadata_path(object_id).unlink(missing_ok=True)
        self._derived_index_path(object_id).unlink(missing_ok=True)

        object_path = self._object_path(metadata.sha256)
        if preserve_bytes:
            return
        if object_path.exists() and not self._sha_referenced(metadata.sha256):
            object_path.unlink(missing_ok=True)

    def _add_derived(self, parent_object_id: str, child_object_id: str) -> None:
        index_path = self._derived_index_path(parent_object_id)
        child_ids: list[str] = []
        if index_path.exists():
            try:
                with index_path.open("r") as handle:
                    child_ids = list(json.load(handle))
            except (json.JSONDecodeError, OSError):
                child_ids = []
        if child_object_id not in child_ids:
            child_ids.append(child_object_id)
        self._write_json(index_path, child_ids)

    def _remove_derived(self, parent_object_id: str, child_object_id: str) -> None:
        index_path = self._derived_index_path(parent_object_id)
        if not index_path.exists():
            return
        try:
            with index_path.open("r") as handle:
                child_ids = list(json.load(handle))
        except (json.JSONDecodeError, OSError):
            return
        child_ids = [cid for cid in child_ids if cid != child_object_id]
        if child_ids:
            self._write_json(index_path, child_ids)
        else:
            index_path.unlink(missing_ok=True)

    def list_derived(self, parent_object_id: str) -> list[ArtifactMetadata]:
        """List all artifacts derived from a parent."""
        index_path = self._derived_index_path(parent_object_id)
        if not index_path.exists():
            return []

        try:
            with index_path.open("r") as handle:
                child_ids = json.load(handle)
        except (json.JSONDecodeError, OSError):
            return []

        result: list[ArtifactMetadata] = []
        for child_id in child_ids:
            try:
                result.append(self.get_metadata(child_id))
            except NotFoundError:
                continue
        return result

    def health_check(self) -> bool:
        """The local store is healthy when its directories are readable/writable."""
        try:
            for directory in (
                self.root,
                self.staging_dir,
                self.objects_dir,
                self.metadata_dir,
                self.derived_index_dir,
            ):
                if not directory.is_dir():
                    return False
            probe = self.staging_dir / ".healthcheck"
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    def capacity(self) -> dict[str, int] | None:
        """Filesystem capacity available to the local artifact store."""
        try:
            usage = shutil.disk_usage(self.root)
            return {"free_bytes": usage.free, "total_bytes": usage.total}
        except OSError:
            return None

    def reconciliation_report(self) -> dict[str, object]:
        """Compare metadata, content-addressed bytes and lineage indexes.

        This is deliberately observational. A missing object is evidence
        loss and an orphan object may be the only remaining copy after a
        partial commit; neither is silently deleted to make the report look
        clean.
        """
        metadata_shas: set[str] = set()
        missing_objects = 0
        corrupt_metadata = 0
        for meta_path in self.metadata_dir.glob("*.json"):
            try:
                with meta_path.open("r") as handle:
                    payload = json.load(handle)
                sha256 = str(payload["sha256"])
                metadata_shas.add(sha256)
                if not self._object_path(sha256).is_file():
                    missing_objects += 1
            except (json.JSONDecodeError, KeyError, TypeError, OSError):
                corrupt_metadata += 1

        object_shas: set[str] = set()
        for object_path in self.objects_dir.rglob(f"*{_STAGING_SUFFIX}"):
            try:
                relative = object_path.relative_to(self.objects_dir)
                parts = relative.parts
                if len(parts) != 3:
                    continue
                object_shas.add(parts[0] + parts[1] + object_path.stem)
            except (ValueError, OSError):
                continue

        orphan_derived_entries = 0
        for index_path in self.derived_index_dir.glob("*.json"):
            try:
                with index_path.open("r") as handle:
                    children = list(json.load(handle))
            except (json.JSONDecodeError, TypeError, OSError):
                orphan_derived_entries += 1
                continue
            for child_id in children:
                if not self._metadata_path(str(child_id)).is_file():
                    orphan_derived_entries += 1

        staging_entries = sum(
            1
            for path in self.staging_dir.iterdir()
            if path.is_file() and path.name != ".healthcheck"
        )

        return {
            "supported": True,
            "backend": "local",
            "metadata_count": len(metadata_shas),
            "object_count": len(object_shas),
            "missing_objects": missing_objects,
            "orphan_objects": len(object_shas - metadata_shas),
            "corrupt_metadata": corrupt_metadata,
            "orphan_derived_entries": orphan_derived_entries,
            "staging_entries": staging_entries,
            "healthy": (
                missing_objects == 0 and corrupt_metadata == 0 and orphan_derived_entries == 0
            ),
        }

    def manifest(self) -> list[ArtifactMetadata]:
        """Detached manifest: all committed artifacts with digests."""
        result: list[ArtifactMetadata] = []
        for meta_path in sorted(self.metadata_dir.glob("*.json")):
            try:
                result.append(self.get_metadata(meta_path.stem))
            except (NotFoundError, json.JSONDecodeError, OSError):
                continue
        return result
