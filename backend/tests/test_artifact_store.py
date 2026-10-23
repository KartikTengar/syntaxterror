"""Tests for ArtifactStore interface and LocalArtifactStore implementation."""

import hashlib
import tempfile
from datetime import UTC, datetime

import pytest
from droidtrace.artifact_store.interface import (
    ArtifactMetadata,
    ArtifactStore,
    IntegrityError,
    NotFoundError,
    StagedArtifact,
)
from droidtrace.artifact_store.local import LocalArtifactStore


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def temp_store() -> LocalArtifactStore:
    """Create a LocalArtifactStore backed by a temporary directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield LocalArtifactStore(root_path=tmpdir)


@pytest.fixture
def sample_metadata() -> ArtifactMetadata:
    """Sample artifact metadata."""
    return ArtifactMetadata(
        object_id="test-object-123",
        sha256="",
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="test.apk",
        acquired_at=datetime.now(UTC),
        acquired_by="test-user",
        source="upload",
    )


def _commit(store: LocalArtifactStore, hint: ArtifactMetadata, data: bytes):
    """Stage, write and commit bytes; return committed metadata."""
    staged = store.stage(hint)
    staged.stream.write(data)
    staged.stream.close()
    return store.commit(staged.staging_id, _sha256(data))


def test_stage_returns_staged_artifact(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """stage() returns a writable StagedArtifact carrying the expected digest."""
    staged = temp_store.stage(sample_metadata)

    assert isinstance(staged, StagedArtifact)
    assert staged.staging_id
    assert hasattr(staged.stream, "write")
    assert staged.expected_sha256 == (sample_metadata.sha256 or None)
    staged.stream.close()


def test_commit_verifies_hash(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """commit() verifies SHA-256 and moves bytes to permanent storage."""
    test_data = b"hello world"
    metadata = _commit(temp_store, sample_metadata, test_data)

    assert metadata.sha256 == _sha256(test_data)
    assert metadata.size_bytes == len(test_data)
    assert metadata.object_id
    assert metadata.acquired_at == sample_metadata.acquired_at
    assert not list(temp_store.staging_dir.glob("*")), "staging must be cleared after commit"


def test_commit_rejects_wrong_hash(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """commit() rejects a digest that does not match the staged bytes."""
    staged = temp_store.stage(sample_metadata)
    staged.stream.write(b"data")
    staged.stream.close()

    with pytest.raises(IntegrityError) as exc_info:
        temp_store.commit(staged.staging_id, "b" * 64)

    assert "SHA-256 mismatch" in str(exc_info.value)
    assert not list(temp_store.staging_dir.glob("*")), "rejected staging must be purged"


def test_commit_idempotent_same_object_id(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """Re-committing the same object_id and bytes returns the same metadata."""
    test_data = b"same data"
    meta1 = _commit(temp_store, sample_metadata, test_data)
    meta2 = _commit(temp_store, sample_metadata, test_data)

    assert meta1.object_id == meta2.object_id
    assert meta1.sha256 == meta2.sha256
    assert meta1.acquired_at == meta2.acquired_at


def test_commit_idempotent_without_supplied_object_id(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """Identical bytes without a supplied ID still converge on one stable ID."""
    from dataclasses import replace

    test_data = b"deterministic"
    anon = replace(sample_metadata, object_id="", sha256="")
    meta1 = _commit(temp_store, anon, test_data)
    meta2 = _commit(temp_store, anon, test_data)

    assert meta1.object_id == meta2.object_id
    assert len(temp_store.manifest()) == 1


def test_commit_rejects_object_id_reuse_with_new_digest(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """A committed object_id can never be silently rebound to other bytes."""
    _commit(temp_store, sample_metadata, b"first")
    with pytest.raises(IntegrityError):
        _commit(temp_store, sample_metadata, b"second")


def test_open_read_only(temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata) -> None:
    """open_read_only() streams committed bytes back."""
    test_data = b"readable content"
    meta = _commit(temp_store, sample_metadata, test_data)

    stream = temp_store.open_read_only(meta.object_id)
    assert stream.read() == test_data
    stream.close()


def test_open_read_only_missing_raises(temp_store: LocalArtifactStore) -> None:
    """Unknown object IDs fail explicitly rather than returning empty bytes."""
    with pytest.raises(NotFoundError):
        temp_store.open_read_only("does-not-exist")


def test_get_metadata_preserves_hint(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """Committed metadata preserves caller-supplied provenance fields."""
    from dataclasses import replace

    test_data = b"metadata test"
    hint = replace(
        sample_metadata,
        sha256="",
        validation_warnings=("no dex",),
        acquired_by="analyst@example",
        source="upload",
    )
    meta = _commit(temp_store, hint, test_data)
    retrieved = temp_store.get_metadata(meta.object_id)

    assert retrieved.object_id == meta.object_id
    assert retrieved.sha256 == _sha256(test_data)
    assert retrieved.size_bytes == len(test_data)
    assert retrieved.original_filename == sample_metadata.original_filename
    assert retrieved.mime_type == sample_metadata.mime_type
    assert retrieved.acquired_by == "analyst@example"
    assert retrieved.source == "upload"
    assert retrieved.validation_warnings == ("no dex",)


def test_verify_integrity(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """verify_integrity() returns True for untouched bytes."""
    meta = _commit(temp_store, sample_metadata, b"integrity check")
    assert temp_store.verify_integrity(meta.object_id) is True


def test_verify_integrity_fails_on_tampering(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """verify_integrity() returns False once stored bytes change."""
    meta = _commit(temp_store, sample_metadata, b"original")

    temp_store._object_path(meta.sha256).write_bytes(b"tampered")

    assert temp_store.verify_integrity(meta.object_id) is False


def test_delete(temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata) -> None:
    """delete() removes metadata and bytes."""
    meta = _commit(temp_store, sample_metadata, b"to delete")

    temp_store.delete(meta.object_id)

    with pytest.raises(NotFoundError):
        temp_store.get_metadata(meta.object_id)
    with pytest.raises(NotFoundError):
        temp_store.open_read_only(meta.object_id)
    assert not temp_store._object_path(meta.sha256).exists()


def test_delete_preserves_shared_content(temp_store: LocalArtifactStore) -> None:
    """Content referenced by another committed object survives deletion."""
    from dataclasses import replace

    test_data = b"shared bytes"
    base = ArtifactMetadata(
        object_id="",
        sha256="",
        size_bytes=len(test_data),
        mime_type="application/octet-stream",
        original_filename="a.bin",
        acquired_at=datetime.now(UTC),
        acquired_by="test",
        source="upload",
    )
    first = _commit(temp_store, base, test_data)
    second = _commit(temp_store, replace(base, object_id="other-object"), test_data)

    temp_store.delete(first.object_id)

    assert temp_store._object_path(second.sha256).exists()


def test_delete_refuses_derived_children(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """Deleting a parent with derived children requires force=True."""
    from dataclasses import replace

    parent = _commit(temp_store, sample_metadata, b"parent")
    child_hint = replace(
        sample_metadata,
        object_id="child-1",
        sha256="",
        source="derived",
        parent_object_id=parent.object_id,
        transform="test-transform",
    )
    _commit(temp_store, child_hint, b"child")

    with pytest.raises(ValueError):
        temp_store.delete(parent.object_id)

    temp_store.delete(parent.object_id, force=True)
    assert temp_store.manifest() == []


def test_list_derived(temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata) -> None:
    """list_derived() returns children linked through the derived index."""
    from dataclasses import replace

    parent = _commit(temp_store, sample_metadata, b"parent bytes")
    child_hint = replace(
        sample_metadata,
        object_id="child-456",
        sha256="",
        mime_type="application/json",
        original_filename="derived.json",
        source="derived",
        parent_object_id=parent.object_id,
        transform="test-transform",
    )
    child = _commit(temp_store, child_hint, b"child bytes")

    derived = temp_store.list_derived(parent.object_id)

    assert len(derived) == 1
    assert derived[0].object_id == child.object_id
    assert derived[0].parent_object_id == parent.object_id
    assert derived[0].transform == "test-transform"


def test_manifest(temp_store: LocalArtifactStore) -> None:
    """manifest() returns every committed artifact with its digest."""
    from dataclasses import replace

    base = ArtifactMetadata(
        object_id="",
        sha256="",
        size_bytes=0,
        mime_type="application/octet-stream",
        original_filename="",
        acquired_at=datetime.now(UTC),
        acquired_by="test",
        source="upload",
    )

    for i in range(3):
        payload = f"data{i}".encode()
        _commit(
            temp_store,
            replace(
                base,
                object_id=f"obj-{i}",
                original_filename=f"file{i}.bin",
                size_bytes=len(payload),
            ),
            payload,
        )

    manifest = temp_store.manifest()

    assert len(manifest) == 3
    assert {m.object_id for m in manifest} == {"obj-0", "obj-1", "obj-2"}
    assert all(
        m.sha256 == _sha256(f"data{i}".encode())
        for i, m in enumerate(sorted(manifest, key=lambda m: m.object_id))
    )


def test_reconciliation_reports_loss_and_orphans_without_deleting(
    temp_store: LocalArtifactStore, sample_metadata: ArtifactMetadata
) -> None:
    """A reconciliation report distinguishes loss from orphan bytes."""
    committed = _commit(temp_store, sample_metadata, b"committed")

    missing_path = temp_store._object_path(committed.sha256)
    missing_path.unlink()
    orphan_path = temp_store.objects_dir / "aa" / "bb" / "cc.bin"
    orphan_path.parent.mkdir(parents=True)
    orphan_path.write_bytes(b"orphan bytes")

    (temp_store.metadata_dir / "corrupt.json").write_text("{not json")
    (temp_store.derived_index_dir / "stale-parent.json").write_text('["missing-child"]')

    report = temp_store.reconciliation_report()

    assert report["supported"] is True
    assert report["missing_objects"] == 1
    assert report["orphan_objects"] >= 1
    assert report["corrupt_metadata"] == 1
    assert report["orphan_derived_entries"] == 1
    assert report["healthy"] is False
    # Observational only: the orphan bytes survive for investigation.
    assert orphan_path.read_bytes() == b"orphan bytes"


def test_staging_purged_on_restart(sample_metadata: ArtifactMetadata) -> None:
    """Orphaned staging data from a previous process is never promoted."""
    with tempfile.TemporaryDirectory() as tmpdir:
        store = LocalArtifactStore(root_path=tmpdir)
        meta = _commit(store, sample_metadata, b"committed")

        orphan = store.staging_dir / "orphan.bin"
        orphan.write_bytes(b"orphan data")

        restarted = LocalArtifactStore(root_path=tmpdir)

        assert list(restarted.staging_dir.glob("*")) == []
        assert restarted.verify_integrity(meta.object_id) is True


def test_ignored_staging_files_are_unreadable(temp_store: LocalArtifactStore) -> None:
    """Staging IDs are not a read path into the store."""
    with pytest.raises(NotFoundError):
        temp_store.open_read_only("some-staging-id")


class TestArtifactStoreInterface:
    """Tests that verify the LocalArtifactStore implements the ArtifactStore interface."""

    def test_implements_interface(self) -> None:
        assert issubclass(LocalArtifactStore, ArtifactStore)

    def test_all_abstract_methods_implemented(self) -> None:
        methods = [
            "stage",
            "commit",
            "open_read_only",
            "get_metadata",
            "verify_integrity",
            "delete",
            "list_derived",
            "manifest",
        ]
        for method in methods:
            assert hasattr(LocalArtifactStore, method)
            assert callable(getattr(LocalArtifactStore, method))

    def test_generated_object_ids_are_timestamp_ordered(self) -> None:
        from droidtrace.artifact_store.interface import generate_object_id

        first = generate_object_id()
        second = generate_object_id()

        assert len(first) == 32
        assert first != second
        assert int(first, 16) < int(second, 16) or first[:12] <= second[:12]
