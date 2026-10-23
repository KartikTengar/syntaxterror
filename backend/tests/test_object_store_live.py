"""Live object-store contract tests.

These tests talk to a real S3-compatible server (MinIO or RustFS) through the
MinIO adapter. They are skipped unless an endpoint is configured, because a
fake client proves the adapter's logic but not the wire protocol.

Run against a local server:

    DROIDTRACE_LIVE_S3_ENDPOINT=localhost:19000 \\
    DROIDTRACE_LIVE_S3_ACCESS_KEY=minioadmin \\
    DROIDTRACE_LIVE_S3_SECRET_KEY=<secret> \\
    uv run pytest backend/tests/test_object_store_live.py -v

The bucket name is unique per run so parallel runs do not collide.
"""

import os
import uuid
from collections.abc import Iterator

import pytest
from droidtrace.artifact_store.interface import (
    ArtifactMetadata,
    IntegrityError,
    NotFoundError,
)
from droidtrace.artifact_store.minio_store import MinioArtifactStore

ENDPOINT = os.environ.get("DROIDTRACE_LIVE_S3_ENDPOINT")
ACCESS_KEY = os.environ.get("DROIDTRACE_LIVE_S3_ACCESS_KEY", "minioadmin")
SECRET_KEY = os.environ.get("DROIDTRACE_LIVE_S3_SECRET_KEY", "")
SECURE = os.environ.get("DROIDTRACE_LIVE_S3_SECURE", "false").lower() == "true"

pytestmark = pytest.mark.skipif(
    not ENDPOINT or not SECRET_KEY,
    reason="DROIDTRACE_LIVE_S3_ENDPOINT and DROIDTRACE_LIVE_S3_SECRET_KEY are required",
)


def _metadata(object_id: str, sha256: str, filename: str = "live.apk") -> ArtifactMetadata:
    from datetime import UTC, datetime

    return ArtifactMetadata(
        object_id=object_id,
        sha256=sha256,
        size_bytes=0,
        mime_type="application/vnd.android.package-archive",
        original_filename=filename,
        acquired_at=datetime.now(UTC),
        acquired_by="live-test",
        source="upload",
    )


@pytest.fixture
def store() -> Iterator[MinioArtifactStore]:
    bucket = f"droidtrace-live-test-{uuid.uuid4().hex[:12]}"
    adapter = MinioArtifactStore(
        bucket=bucket,
        endpoint=ENDPOINT or "",
        access_key=ACCESS_KEY,
        secret_key=SECRET_KEY,
        secure=SECURE,
    )
    yield adapter
    for obj in adapter._client.list_objects(bucket, recursive=True):
        adapter._client.remove_object(bucket, obj.object_name)
    adapter._client.remove_bucket(bucket)


def _commit(store: MinioArtifactStore, payload: bytes, object_id: str, filename: str = "live.apk"):
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    staged = store.stage(_metadata(object_id, digest, filename))
    staged.stream.write(payload)
    staged.stream.close()
    return store.commit(staged.staging_id, digest)


def test_bucket_is_created_and_reachable(store: MinioArtifactStore) -> None:
    """The adapter creates its bucket on first use."""
    assert store._client.bucket_exists(store.bucket) is True


def test_commit_verify_and_read_roundtrip(store: MinioArtifactStore) -> None:
    """Committed bytes are readable and verify against the recorded digest."""
    payload = b"PK\x03\x04live-s3-payload"
    metadata = _commit(store, payload, f"obj-{uuid.uuid4().hex}")

    assert metadata.sha256 == __import__("hashlib").sha256(payload).hexdigest()
    assert store.verify_integrity(metadata.object_id) is True

    with store.open_read_only(metadata.object_id) as handle:
        assert handle.read() == payload

    restored = store.get_metadata(metadata.object_id)
    assert restored.original_filename == "live.apk"
    assert restored.storage_backend == "minio"


def test_commit_rejects_wrong_digest(store: MinioArtifactStore) -> None:
    """A digest mismatch is refused and no object becomes evidence."""
    staged = store.stage(_metadata(f"obj-{uuid.uuid4().hex}", "0" * 64))
    staged.stream.write(b"payload")
    staged.stream.close()

    with pytest.raises(IntegrityError):
        store.commit(staged.staging_id, "0" * 64)


def test_verify_detects_tampering(store: MinioArtifactStore) -> None:
    """Overwriting the stored bytes is detected by the integrity check."""
    payload = b"original-bytes"
    metadata = _commit(store, payload, f"obj-{uuid.uuid4().hex}")

    store._put_bytes(store._object_key(metadata.sha256), b"tampered-bytes")

    assert store.verify_integrity(metadata.object_id) is False


def test_staged_bytes_are_not_readable_as_artifacts(store: MinioArtifactStore) -> None:
    """Staged bytes are not evidence until they are committed."""
    object_id = f"obj-{uuid.uuid4().hex}"
    staged = store.stage(_metadata(object_id, "0" * 64))
    staged.stream.write(b"not-committed")
    staged.stream.close()

    with pytest.raises(NotFoundError):
        store.get_metadata(object_id)


def test_derived_lineage_and_manifest(store: MinioArtifactStore) -> None:
    """Derived artifacts record their parent and appear in the manifest."""
    parent = _commit(store, b"parent-bytes", f"obj-{uuid.uuid4().hex}")

    child_meta = _metadata(f"obj-{uuid.uuid4().hex}", "0" * 64, "child.bin")
    child_meta = ArtifactMetadata(
        **{
            **{f: getattr(child_meta, f) for f in child_meta.__dataclass_fields__},
            "parent_object_id": parent.object_id,
            "transform": "live-transform:v1",
        }
    )
    staged = store.stage(child_meta)
    staged.stream.write(b"child-bytes")
    staged.stream.close()
    child = store.commit(
        staged.staging_id, __import__("hashlib").sha256(b"child-bytes").hexdigest()
    )

    derived = store.list_derived(parent.object_id)
    assert [d.object_id for d in derived] == [child.object_id]
    assert derived[0].transform == "live-transform:v1"

    manifest = store.manifest()
    assert {m.object_id for m in manifest} >= {parent.object_id, child.object_id}


def test_delete_preserves_shared_content(store: MinioArtifactStore) -> None:
    """Bytes referenced by another artifact record survive a delete."""
    import hashlib

    payload = b"shared-bytes"
    digest = hashlib.sha256(payload).hexdigest()

    first = _commit(store, payload, f"obj-{uuid.uuid4().hex}")
    second = _commit(store, payload, f"obj-{uuid.uuid4().hex}")

    store.delete(first.object_id, force=True)

    # The second record still resolves and still verifies.
    assert store.get_metadata(second.object_id).sha256 == digest
    assert store.verify_integrity(second.object_id) is True

    store.delete(second.object_id, force=True)


def test_delete_preserves_bytes_when_asked(store: MinioArtifactStore) -> None:
    """`preserve_bytes` keeps the content-addressed object."""

    payload = b"preserved-bytes"
    metadata = _commit(store, payload, f"obj-{uuid.uuid4().hex}")

    store.delete(metadata.object_id, force=True, preserve_bytes=True)

    assert store._object_exists(store._object_key(metadata.sha256)) is True
