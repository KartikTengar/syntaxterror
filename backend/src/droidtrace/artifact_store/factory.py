"""ArtifactStore factory and dependency injection."""

from droidtrace.artifact_store.interface import ArtifactStore
from droidtrace.artifact_store.local import LocalArtifactStore
from droidtrace.core.config import get_settings

_artifact_store: ArtifactStore | None = None


def get_artifact_store() -> ArtifactStore:
    """Get or create the global ArtifactStore instance."""
    global _artifact_store

    if _artifact_store is not None:
        return _artifact_store

    settings = get_settings()

    if settings.ARTIFACT_STORE_TYPE == "local":
        _artifact_store = LocalArtifactStore(root_path=settings.LOCAL_ARTIFACT_PATH)
    elif settings.ARTIFACT_STORE_TYPE == "minio":
        from droidtrace.artifact_store.minio_store import MinioArtifactStore

        _artifact_store = MinioArtifactStore(
            bucket=settings.MINIO_BUCKET,
            endpoint=settings.MINIO_ENDPOINT,
            access_key=settings.MINIO_ACCESS_KEY,
            secret_key=settings.MINIO_SECRET_KEY,
            secure=settings.MINIO_SECURE,
        )
    else:
        raise ValueError(f"Unknown ARTIFACT_STORE_TYPE: {settings.ARTIFACT_STORE_TYPE}")

    return _artifact_store


def reset_artifact_store() -> None:
    """Reset the global artifact store (for testing)."""
    global _artifact_store
    _artifact_store = None
