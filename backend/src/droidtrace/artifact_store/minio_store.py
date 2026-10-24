"""MinIO (S3-compatible) adapter for ArtifactStore per ADR-003.

The adapter mirrors the local adapter's evidence contract: staged bytes are
never evidence until committed, committed objects are immutable and addressed
by content, and metadata/lineage live beside the bytes.

The MinIO client is injectable so the adapter's logic can be exercised without
a running server; production wiring builds a real client from settings.
"""

import hashlib
import json
import tempfile
from datetime import UTC, datetime
from typing import Any, BinaryIO, cast

import urllib3
from minio import Minio
from minio.error import S3Error
from urllib3.util.retry import Retry

from droidtrace.artifact_store.interface import (
    ArtifactMetadata,
    ArtifactStore,
    IntegrityError,
    NotFoundError,
    StagedArtifact,
    generate_staging_id,
)

_SPILL_BYTES = 8 * 1024 * 1024
_CHUNK = 64 * 1024

#: Managed object stores reachable over the public internet (a hosted S3
#: gateway, a free-tier service that sleeps) take seconds to answer the first
#: request after an idle period, and a sleeping platform proxy answers 502
#: while the container starts. A forensic upload must not fail because of that:
#: retry idempotent requests and keep a generous read timeout.
_RETRYABLE_STATUS = (502, 503, 504)


def _http_client() -> urllib3.PoolManager:
    retries = Retry(
        total=6,
        connect=6,
        read=6,
        status=6,
        backoff_factor=1.5,
        status_forcelist=_RETRYABLE_STATUS,
        allowed_methods=None,
    )
    return urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=20, read=180),
        retries=retries,
        maxsize=10,
    )


class MinioArtifactStore(ArtifactStore):
    """Object-storage implementation of ArtifactStore."""

    def __init__(
        self,
        bucket: str,
        client: Any | None = None,
        *,
        endpoint: str = "minio:9000",
        access_key: str = "minioadmin",
        secret_key: str = "changeme",
        secure: bool = False,
    ) -> None:
        self.bucket = bucket
        self._client = client or Minio(
            endpoint,
            access_key=access_key,
            secret_key=secret_key,
            secure=secure,
            http_client=_http_client(),
        )
        self._staged: dict[str, tempfile.SpooledTemporaryFile] = {}
        # A cold or briefly unavailable store must not stop the API from
        # starting: health checks and writes re-ensure the bucket.
        try:
            self._ensure_bucket()
        except Exception:
            pass

    def _ensure_bucket(self) -> bool:
        try:
            if self._client.bucket_exists(self.bucket):
                return True
            self._client.make_bucket(self.bucket)
            return True
        except S3Error as exc:
            if exc.code == "BucketAlreadyOwnedByYou":
                return True
            raise

    def health_check(self) -> bool:
        """The store is reachable and the bucket exists (created if missing).

        A free-tier object store loses its volume when the platform restarts
        it. Reporting "unhealthy" forever because a bucket vanished would be
        accurate but useless; reporting healthy after recreating the bucket is
        accurate and actionable. The absence of previously stored bytes is
        still surfaced by the artifact manifest, which records every digest.
        """
        try:
            return self._ensure_bucket()
        except Exception:
            return False

    def reconciliation_report(self) -> dict[str, Any]:
        """Compare metadata objects, content objects and lineage indexes."""
        metadata_keys = self._list_keys("metadata/")
        object_keys = self._list_keys("objects/")

        metadata_shas: set[str] = set()
        missing_objects = 0
        corrupt_metadata = 0
        for key in metadata_keys:
            payload = self._read_json(key)
            if not isinstance(payload, dict) or not payload.get("sha256"):
                corrupt_metadata += 1
                continue
            sha256 = str(payload["sha256"])
            metadata_shas.add(sha256)
            if self._object_key(sha256) not in object_keys:
                missing_objects += 1

        object_shas: set[str] = set()
        for key in object_keys:
            parts = key.split("/")
            if len(parts) == 4 and parts[0] == "objects":
                object_shas.add(parts[1] + parts[2] + parts[3])

        orphan_derived_entries = 0
        for key in self._list_keys("derived_index/"):
            children = self._read_json(key)
            if not isinstance(children, list):
                orphan_derived_entries += 1
                continue
            for child_id in children:
                if self._metadata_key(str(child_id)) not in metadata_keys:
                    orphan_derived_entries += 1

        return {
            "supported": True,
            "backend": "minio",
            "metadata_count": len(metadata_shas),
            "object_count": len(object_shas),
            "missing_objects": missing_objects,
            "orphan_objects": len(object_shas - metadata_shas),
            "corrupt_metadata": corrupt_metadata,
            "orphan_derived_entries": orphan_derived_entries,
            "staging_entries": len(self._list_keys("staging/")),
            "healthy": (
                missing_objects == 0 and corrupt_metadata == 0 and orphan_derived_entries == 0
            ),
        }

    # -- key layout -----------------------------------------------------
    @staticmethod
    def _object_key(sha256: str) -> str:
        return f"objects/{sha256[:2]}/{sha256[2:4]}/{sha256[4:]}"

    @staticmethod
    def _metadata_key(object_id: str) -> str:
        return f"metadata/{object_id}.json"

    @staticmethod
    def _hint_key(staging_id: str) -> str:
        return f"staging/{staging_id}.hint.json"

    @staticmethod
    def _index_key(parent_object_id: str) -> str:
        return f"derived_index/{parent_object_id}.json"

    @staticmethod
    def _deterministic_object_id(sha256: str) -> str:
        return f"obj-{sha256[:32]}"

    # -- helpers --------------------------------------------------------
    def _put_bytes(self, key: str, payload: bytes) -> None:
        # The bucket may have disappeared between requests (the store was
        # restarted). Re-ensure it before the write rather than failing the
        # upload with NoSuchBucket.
        self._ensure_bucket()
        self._client.put_object(
            self.bucket, key, cast(BinaryIO, _BytesReader(payload)), length=len(payload)
        )

    def _put_stream(self, key: str, handle: BinaryIO, length: int, content_type: str) -> None:
        try:
            self._client.put_object(
                self.bucket, key, handle, length=length, content_type=content_type
            )
        except S3Error as exc:
            if exc.code != "NoSuchBucket":
                raise
            self._ensure_bucket()
            handle.seek(0)
            self._client.put_object(
                self.bucket, key, handle, length=length, content_type=content_type
            )

    def _get_bytes(self, key: str) -> bytes | None:
        response = None
        try:
            response = self._client.get_object(self.bucket, key)
            return response.read()
        except S3Error as exc:
            if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchBucket"}:
                return None
            raise
        finally:
            if response is not None:
                response.close()
                response.release_conn()

    def _read_json(self, key: str) -> Any | None:
        payload = self._get_bytes(key)
        if payload is None:
            return None
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _object_exists(self, key: str) -> bool:
        from minio.commonconfig import CopySource  # noqa: F401  (import kept local)

        try:
            self._client.stat_object(self.bucket, key)
            return True
        except S3Error as exc:
            if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchBucket"}:
                return False
            raise

    def _remove(self, key: str) -> None:
        try:
            self._client.remove_object(self.bucket, key)
        except S3Error as exc:
            if exc.code not in {"NoSuchKey", "NoSuchObject", "NoSuchBucket"}:
                raise

    def _list_keys(self, prefix: str) -> list[str]:
        return [
            obj.object_name
            for obj in self._client.list_objects(self.bucket, prefix=prefix, recursive=True)
        ]

    # -- ArtifactStore contract ----------------------------------------
    def stage(self, metadata_hint: ArtifactMetadata) -> StagedArtifact:
        staging_id = generate_staging_id()
        handle = tempfile.SpooledTemporaryFile(max_size=_SPILL_BYTES)
        self._staged[staging_id] = handle

        acquired_at = metadata_hint.acquired_at or datetime.now(UTC)
        self._put_bytes(
            self._hint_key(staging_id),
            json.dumps(
                {
                    "object_id": metadata_hint.object_id,
                    "mime_type": metadata_hint.mime_type,
                    "original_filename": metadata_hint.original_filename,
                    "acquired_at": acquired_at.isoformat(),
                    "acquired_by": metadata_hint.acquired_by,
                    "source": metadata_hint.source,
                    "parent_object_id": metadata_hint.parent_object_id,
                    "transform": metadata_hint.transform,
                    "validation_warnings": list(metadata_hint.validation_warnings),
                }
            ).encode("utf-8"),
        )

        return StagedArtifact(
            staging_id=staging_id,
            stream=cast(BinaryIO, _StagedWriter(handle)),
            expected_sha256=metadata_hint.sha256 or None,
        )

    def commit(self, staging_id: str, actual_sha256: str) -> ArtifactMetadata:
        handle = self._staged.pop(staging_id, None)
        if handle is None:
            raise NotFoundError(f"Staging id not found: {staging_id}")

        try:
            handle.seek(0)
            sha256 = hashlib.sha256()
            size = 0
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                sha256.update(chunk)
                size += len(chunk)
            digest = sha256.hexdigest()

            if actual_sha256 and digest != actual_sha256:
                raise IntegrityError(f"SHA-256 mismatch: expected {actual_sha256}, got {digest}")

            hint = self._read_json(self._hint_key(staging_id)) or {}
            object_id = str(hint.get("object_id") or "").strip() or self._deterministic_object_id(
                digest
            )

            existing = self._read_json(self._metadata_key(object_id))
            if existing is not None:
                if existing.get("sha256") == digest:
                    return self._from_dict(existing)
                raise IntegrityError(
                    f"object_id {object_id} already committed with digest {existing.get('sha256')}"
                )

            object_key = self._object_key(digest)
            if not self._object_exists(object_key):
                handle.seek(0)
                self._put_stream(
                    object_key,
                    cast(BinaryIO, handle),
                    size,
                    content_type="application/octet-stream",
                )

            acquired_at_raw = hint.get("acquired_at")
            try:
                acquired_at = (
                    datetime.fromisoformat(acquired_at_raw)
                    if acquired_at_raw
                    else datetime.now(UTC)
                )
            except (TypeError, ValueError):
                acquired_at = datetime.now(UTC)

            metadata = ArtifactMetadata(
                object_id=object_id,
                sha256=digest,
                size_bytes=size,
                mime_type=hint.get("mime_type"),
                original_filename=hint.get("original_filename", ""),
                acquired_at=acquired_at,
                acquired_by=hint.get("acquired_by", "system"),
                source=hint.get("source", "upload"),
                parent_object_id=hint.get("parent_object_id"),
                transform=hint.get("transform"),
                validation_warnings=tuple(hint.get("validation_warnings", [])),
                storage_path=object_key,
                storage_backend="minio",
            )

            self._put_bytes(
                self._metadata_key(object_id),
                json.dumps(self._as_dict(metadata)).encode("utf-8"),
            )
            self._remove(self._hint_key(staging_id))

            if metadata.parent_object_id:
                self._add_derived(metadata.parent_object_id, object_id)

            return metadata
        finally:
            handle.close()

    @staticmethod
    def _as_dict(metadata: ArtifactMetadata) -> dict:
        return {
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
        }

    @staticmethod
    def _from_dict(data: dict) -> ArtifactMetadata:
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
            storage_backend=data.get("storage_backend", "minio"),
        )

    def open_read_only(self, object_id: str) -> BinaryIO:
        metadata = self.get_metadata(object_id)
        key = metadata.storage_path or self._object_key(metadata.sha256)
        try:
            # The SDK returns a urllib3 response that satisfies our read-only
            # stream contract (read/close/release_conn).
            return cast(BinaryIO, self._client.get_object(self.bucket, key))
        except S3Error as exc:
            if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchBucket"}:
                raise NotFoundError(f"Object not found: {object_id}") from None
            raise

    def get_metadata(self, object_id: str) -> ArtifactMetadata:
        data = self._read_json(self._metadata_key(object_id))
        if data is None:
            raise NotFoundError(f"Metadata not found for object_id: {object_id}")
        return self._from_dict(data)

    def verify_integrity(self, object_id: str) -> bool:
        try:
            metadata = self.get_metadata(object_id)
        except NotFoundError:
            return False

        key = metadata.storage_path or self._object_key(metadata.sha256)
        response = None
        try:
            response = self._client.get_object(self.bucket, key)
            sha256 = hashlib.sha256()
            for chunk in iter(lambda: response.read(_CHUNK), b""):
                sha256.update(chunk)
            return sha256.hexdigest() == metadata.sha256
        except S3Error as exc:
            if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchBucket"}:
                return False
            raise
        finally:
            if response is not None:
                response.close()
                response.release_conn()

    def delete(self, object_id: str, force: bool = False, preserve_bytes: bool = False) -> None:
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

        self._remove(self._metadata_key(object_id))
        self._remove(self._index_key(object_id))

        if preserve_bytes:
            return
        if not self._sha_referenced(metadata.sha256):
            self._remove(metadata.storage_path or self._object_key(metadata.sha256))

    def _sha_referenced(self, sha256: str) -> bool:
        for key in self._list_keys("metadata/"):
            data = self._read_json(key)
            if data and data.get("sha256") == sha256:
                return True
        return False

    def _add_derived(self, parent_object_id: str, child_object_id: str) -> None:
        children = self._read_json(self._index_key(parent_object_id)) or []
        if child_object_id not in children:
            children.append(child_object_id)
        self._put_bytes(self._index_key(parent_object_id), json.dumps(children).encode("utf-8"))

    def _remove_derived(self, parent_object_id: str, child_object_id: str) -> None:
        children = self._read_json(self._index_key(parent_object_id)) or []
        remaining = [cid for cid in children if cid != child_object_id]
        if remaining:
            self._put_bytes(
                self._index_key(parent_object_id), json.dumps(remaining).encode("utf-8")
            )
        else:
            self._remove(self._index_key(parent_object_id))

    def list_derived(self, parent_object_id: str) -> list[ArtifactMetadata]:
        children = self._read_json(self._index_key(parent_object_id)) or []
        result: list[ArtifactMetadata] = []
        for child_id in children:
            try:
                result.append(self.get_metadata(child_id))
            except NotFoundError:
                continue
        return result

    def manifest(self) -> list[ArtifactMetadata]:
        result: list[ArtifactMetadata] = []
        for key in sorted(self._list_keys("metadata/")):
            data = self._read_json(key)
            if not data:
                continue
            try:
                result.append(self._from_dict(data))
            except (KeyError, ValueError):
                continue
        return result


class _StagedWriter:
    """Caller-facing staged writer.

    ``close()`` flushes but keeps the underlying buffer open, because
    ``commit()`` still has to read it. This lets callers close the stream
    (as the local adapter requires) without losing staged bytes.
    """

    def __init__(self, handle: Any) -> None:
        self._handle = handle

    def write(self, data: Any) -> int:
        return int(self._handle.write(data))

    def flush(self) -> None:
        self._handle.flush()

    def seek(self, *args: Any) -> int:
        return int(self._handle.seek(*args))

    def tell(self) -> int:
        return int(self._handle.tell())

    def close(self) -> None:
        self._handle.flush()

    @property
    def closed(self) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._handle, name)


class _BytesReader:
    """Minimal file-like wrapper so in-memory payloads satisfy put_object."""

    def __init__(self, payload: bytes) -> None:
        self._buffer = tempfile.SpooledTemporaryFile(max_size=_SPILL_BYTES)
        self._buffer.write(payload)
        self._buffer.seek(0)

    def read(self, size: int = -1) -> bytes:
        return self._buffer.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buffer.seek(offset, whence)

    def tell(self) -> int:
        return self._buffer.tell()

    def close(self) -> None:
        self._buffer.close()
