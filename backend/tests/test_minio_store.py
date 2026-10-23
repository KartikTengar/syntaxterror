"""Tests for the MinIO ArtifactStore adapter.

These use an in-process fake S3 client so the adapter's evidence semantics are
verified without a running MinIO server. Live-server behaviour is reported
separately in the Phase 02 report.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from droidtrace.artifact_store.interface import (
    ArtifactMetadata,
    ArtifactStore,
    IntegrityError,
    NotFoundError,
)
from droidtrace.artifact_store.minio_store import MinioArtifactStore
from minio.error import S3Error


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class _FakeStat:
    object_name: str


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self, size: int = -1) -> bytes:
        data = self._payload[:size] if size and size > 0 else self._payload
        self._payload = self._payload[len(data) :]
        return data

    def close(self) -> None:
        return None

    def release_conn(self) -> None:
        return None


class _FakeMinioClient:
    """Minimal in-memory stand-in for the MinIO SDK client."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.buckets: set[str] = set()
        self.buckets_created: list[str] = []

    def bucket_exists(self, bucket: str) -> bool:
        return bucket in self.buckets

    def make_bucket(self, bucket: str) -> None:
        self.buckets.add(bucket)
        self.buckets_created.append(bucket)

    def put_object(self, bucket: str, key: str, data: Any, length: int = 0, **_: Any) -> None:
        self.objects[key] = data.read()

    def get_object(self, bucket: str, key: str) -> _FakeResponse:
        if key not in self.objects:
            raise S3Error(
                code="NoSuchKey",
                message="not found",
                resource=key,
                request_id="req",
                host_id="host",
                response=None,
            )
        return _FakeResponse(self.objects[key])

    def stat_object(self, bucket: str, key: str) -> _FakeStat:
        if key not in self.objects:
            raise S3Error(
                code="NoSuchKey",
                message="not found",
                resource=key,
                request_id="req",
                host_id="host",
                response=None,
            )
        return _FakeStat(object_name=key)

    def remove_object(self, bucket: str, key: str) -> None:
        self.objects.pop(key, None)

    def list_objects(
        self, bucket: str, prefix: str = "", recursive: bool = True
    ) -> list[_FakeStat]:
        return [_FakeStat(object_name=k) for k in sorted(self.objects) if k.startswith(prefix)]


@pytest.fixture
def fake_client() -> _FakeMinioClient:
    return _FakeMinioClient()


@pytest.fixture
def store(fake_client: _FakeMinioClient) -> MinioArtifactStore:
    return MinioArtifactStore(bucket="test-bucket", client=fake_client)


def _hint(object_id: str = "", **overrides: Any) -> ArtifactMetadata:
    defaults: dict[str, Any] = {
        "object_id": object_id,
        "sha256": "",
        "size_bytes": 0,
        "mime_type": "application/vnd.android.package-archive",
        "original_filename": "app.apk",
        "acquired_at": datetime.now(UTC),
        "acquired_by": "tester",
        "source": "upload",
    }
    defaults.update(overrides)
    return ArtifactMetadata(**defaults)


def _commit(store: MinioArtifactStore, hint: ArtifactMetadata, payload: bytes) -> ArtifactMetadata:
    staged = store.stage(hint)
    staged.stream.write(payload)
    staged.stream.close()
    return store.commit(staged.staging_id, _sha256(payload))


def test_implements_interface(store: MinioArtifactStore) -> None:
    assert isinstance(store, ArtifactStore)


def test_bucket_is_created(fake_client: _FakeMinioClient) -> None:
    MinioArtifactStore(bucket="new-bucket", client=fake_client)
    assert "new-bucket" in fake_client.buckets_created


def test_commit_preserves_metadata_and_writes_object(store: MinioArtifactStore) -> None:
    payload = b"PK\x03\x04 apk bytes"
    hint = _hint(object_id="obj-1", validation_warnings=("no dex",))

    metadata = _commit(store, hint, payload)

    assert metadata.object_id == "obj-1"
    assert metadata.sha256 == _sha256(payload)
    assert metadata.size_bytes == len(payload)
    assert metadata.original_filename == "app.apk"
    assert metadata.acquired_by == "tester"
    assert metadata.validation_warnings == ("no dex",)
    assert metadata.storage_backend == "minio"
    assert store._object_key(_sha256(payload)) in fake_objects(store)


def fake_objects(store: MinioArtifactStore) -> dict[str, bytes]:
    return store._client.objects


def test_commit_rejects_wrong_hash(store: MinioArtifactStore) -> None:
    staged = store.stage(_hint(object_id="obj-bad"))
    staged.stream.write(b"payload")
    staged.stream.close()

    with pytest.raises(IntegrityError):
        store.commit(staged.staging_id, "b" * 64)


def test_commit_is_idempotent(store: MinioArtifactStore) -> None:
    payload = b"same bytes"
    first = _commit(store, _hint(object_id="dup"), payload)
    second = _commit(store, _hint(object_id="dup"), payload)

    assert first.object_id == second.object_id
    assert first.sha256 == second.sha256
    assert len(store.manifest()) == 1


def test_staged_bytes_are_not_readable_as_artifacts(store: MinioArtifactStore) -> None:
    staged = store.stage(_hint(object_id="pending"))
    staged.stream.write(b"not yet evidence")
    staged.stream.close()

    with pytest.raises(NotFoundError):
        store.open_read_only("pending")
    assert store.manifest() == []


def test_open_read_only_roundtrip(store: MinioArtifactStore) -> None:
    payload = b"readable bytes"
    metadata = _commit(store, _hint(object_id="readable"), payload)

    stream = store.open_read_only(metadata.object_id)
    try:
        assert stream.read() == payload
    finally:
        stream.close()
        stream.release_conn()


def test_verify_integrity_detects_tampering(store: MinioArtifactStore) -> None:
    payload = b"original bytes"
    metadata = _commit(store, _hint(object_id="tamper"), payload)
    assert store.verify_integrity(metadata.object_id) is True

    store._client.objects[metadata.storage_path] = b"tampered"

    assert store.verify_integrity(metadata.object_id) is False


def test_derived_lineage_is_tracked(store: MinioArtifactStore) -> None:
    parent = _commit(store, _hint(object_id="parent-1"), b"parent payload")
    child = _commit(
        store,
        _hint(
            object_id="child-1",
            source="derived",
            parent_object_id=parent.object_id,
            transform="unpack:v1",
        ),
        b"derived payload",
    )

    derived = store.list_derived(parent.object_id)

    assert [d.object_id for d in derived] == [child.object_id]
    assert derived[0].transform == "unpack:v1"


def test_delete_requires_force_for_parents(store: MinioArtifactStore) -> None:
    parent = _commit(store, _hint(object_id="parent-2"), b"parent payload")
    _commit(
        store,
        _hint(object_id="child-2", source="derived", parent_object_id=parent.object_id),
        b"derived payload",
    )

    with pytest.raises(ValueError):
        store.delete(parent.object_id)

    store.delete(parent.object_id, force=True)
    assert store.manifest() == []


def test_delete_preserves_shared_content(store: MinioArtifactStore) -> None:
    payload = b"shared payload"
    first = _commit(store, _hint(object_id="shared-a"), payload)
    second = _commit(store, _hint(object_id="shared-b"), payload)
    assert first.object_id != second.object_id

    store.delete(first.object_id)

    assert store.verify_integrity(second.object_id) is True


def test_manifest_lists_all_committed(store: MinioArtifactStore) -> None:
    for index in range(3):
        _commit(store, _hint(object_id=f"obj-{index}"), f"payload-{index}".encode())

    manifest = store.manifest()

    assert {m.object_id for m in manifest} == {"obj-0", "obj-1", "obj-2"}
    assert all(m.sha256 for m in manifest)


def test_reconciliation_reports_missing_and_orphan_objects(
    store: MinioArtifactStore, fake_client: _FakeMinioClient
) -> None:
    committed = _commit(store, _hint(object_id="obj-1"), b"committed-bytes")
    fake_client.objects.pop(store._object_key(committed.sha256))
    fake_client.objects["objects/aa/bb/orphan"] = b"orphan"
    fake_client.objects["metadata/corrupt.json"] = b"{not json"

    report = store.reconciliation_report()

    assert report["supported"] is True
    assert report["missing_objects"] == 1
    assert report["orphan_objects"] == 1
    assert report["corrupt_metadata"] == 1
    assert report["healthy"] is False
    assert fake_client.objects["objects/aa/bb/orphan"] == b"orphan"
