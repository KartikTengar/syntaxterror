"""Artifact upload schemas and validation."""

import hashlib
import zipfile
from dataclasses import dataclass
from datetime import UTC
from typing import BinaryIO

from fastapi import HTTPException, UploadFile, status

from droidtrace.artifact_store.interface import ArtifactStore


@dataclass
class UploadResult:
    object_id: str
    sha256: str
    size_bytes: int
    mime_type: str
    original_filename: str
    validation_warnings: list[str]


class ValidationError(Exception):
    """Raised when artifact validation fails."""

    pass


# Magic bytes for APK/ZIP detection
APK_MAGIC = b"PK\x03\x04"  # ZIP/APK local file header
ZIP_MAGIC = b"PK\x05\x06"  # ZIP end of central directory
ZIP_MAGIC2 = b"PK\x01\x02"  # ZIP central directory header


def validate_apk_zip(file_obj: BinaryIO) -> tuple[bool, list[str]]:
    """Validate that the file is a valid APK/ZIP without buffering it all.

    Reads only bounded windows (header and tail); structural validation is
    delegated to :mod:`zipfile`, which streams from the spooled upload.

    Returns:
        (is_valid, warnings)
    """
    warnings = []

    file_obj.seek(0)
    header = file_obj.read(4)
    file_obj.seek(0)

    if header[:4] != APK_MAGIC:
        raise ValidationError("File is not a valid ZIP/APK (missing local file header)")

    # Look for the end-of-central-directory / central-directory signatures in a
    # bounded tail window instead of loading the whole payload into memory.
    file_obj.seek(0, 2)
    total_size = file_obj.tell()
    tail_size = min(total_size, 65_557)
    file_obj.seek(total_size - tail_size)
    tail = file_obj.read(tail_size)
    file_obj.seek(0)

    if ZIP_MAGIC not in tail and ZIP_MAGIC2 not in tail:
        warnings.append("ZIP central directory not found; may be truncated")

    # Structural validation streams from the spooled upload.
    file_obj.seek(0)
    try:
        with zipfile.ZipFile(file_obj, "r") as zf:
            # Test ZIP integrity
            bad_file = zf.testzip()
            if bad_file:
                warnings.append(f"ZIP integrity check failed for: {bad_file}")

            # Check for AndroidManifest.xml (APK indicator)
            has_manifest = any("AndroidManifest.xml" in name for name in zf.namelist())
            if not has_manifest:
                warnings.append("No AndroidManifest.xml found; may not be a valid APK")

            # Check for DEX files
            has_dex = any(name.endswith(".dex") for name in zf.namelist())
            if not has_dex:
                warnings.append("No classes.dex found; may not contain executable code")

    except zipfile.BadZipFile as e:
        raise ValidationError(f"Invalid ZIP structure: {e}") from None
    finally:
        file_obj.seek(0)

    return True, warnings


async def compute_sha256_stream(file_obj: BinaryIO) -> tuple[str, int]:
    """Compute SHA-256 hash and size from a file-like object.

    Returns:
        (sha256_hex, size_bytes)
    """
    sha256 = hashlib.sha256()
    size = 0
    chunk_size = 8192

    while True:
        chunk = file_obj.read(chunk_size)
        if not chunk:
            break
        sha256.update(chunk)
        size += len(chunk)

    file_obj.seek(0)
    return sha256.hexdigest(), size


async def process_upload(
    file: UploadFile,
    artifact_store: ArtifactStore,
    max_size: int,
    acquired_by: str = "api",
) -> UploadResult:
    """Process an uploaded file: validate, hash, store.

    Args:
        file: The uploaded file
        artifact_store: ArtifactStore instance
        max_size: Maximum allowed size in bytes
        acquired_by: User/system identifier

    Returns:
        UploadResult with metadata
    """
    validation_warnings = []

    # Validate content type
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required")

    # Check size limit by reading stream
    file.file.seek(0, 2)  # Seek to end
    size = file.file.tell()
    file.file.seek(0)

    if size > max_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File size {size} exceeds maximum {max_size} bytes",
        )

    # Validate APK/ZIP structure
    try:
        is_valid, warnings = validate_apk_zip(file.file)
        validation_warnings.extend(warnings)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None

    # Compute SHA-256
    sha256_hash, actual_size = await compute_sha256_stream(file.file)

    # Stage and commit to artifact store
    from datetime import datetime

    from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id

    # Each ingest gets a distinct, timestamp-ordered object id; per-case
    # deduplication happens in the database layer, not by reusing store ids.
    metadata_hint = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256=sha256_hash,
        size_bytes=actual_size,
        mime_type=file.content_type or "application/vnd.android.package-archive",
        original_filename=file.filename,
        acquired_at=datetime.now(UTC),
        acquired_by=acquired_by,
        source="upload",
    )

    staged = artifact_store.stage(metadata_hint)

    # Copy uploaded file to staging in bounded chunks, so an oversized upload
    # never materialises in memory.
    file.file.seek(0)
    while True:
        chunk = file.file.read(65536)
        if not chunk:
            break
        staged.stream.write(chunk)
    staged.stream.close()

    # Commit (verifies hash)
    metadata = artifact_store.commit(staged.staging_id, sha256_hash)

    return UploadResult(
        object_id=metadata.object_id,
        sha256=metadata.sha256,
        size_bytes=metadata.size_bytes,
        mime_type=metadata.mime_type or "application/vnd.android.package-archive",
        original_filename=metadata.original_filename,
        validation_warnings=list(metadata.validation_warnings),
    )
