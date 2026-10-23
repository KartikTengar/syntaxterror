"""Phase 15 package-boundary and recovery tests."""

from __future__ import annotations

import io
import random
import warnings
import zipfile

from droidtrace.services.report_export_service import verify_package_bytes

FIXED_DATE = (1980, 1, 1, 0, 0, 0)


def _package(entries: list[tuple[str, bytes]], *, symlink: str | None = None) -> bytes:
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
                info.compress_type = zipfile.ZIP_DEFLATED
                if name == symlink:
                    info.external_attr = 0o120777 << 16
                else:
                    info.external_attr = 0o600 << 16
                archive.writestr(info, data)
    return buffer.getvalue()


def test_a_non_zip_package_is_a_failure_not_an_exception() -> None:
    result = verify_package_bytes(b"not a package")
    assert result.verified is False
    assert "not a readable ZIP archive" in result.failures[0]


def test_package_path_traversal_is_reported() -> None:
    result = verify_package_bytes(_package([("../escape.txt", b"x"), ("manifest.json", b"{}")]))
    assert result.verified is False
    assert any("unsafe entry name" in failure for failure in result.failures)


def test_package_symlink_is_reported() -> None:
    result = verify_package_bytes(
        _package([("link", b"/etc/passwd"), ("manifest.json", b"{}")], symlink="link")
    )
    assert result.verified is False
    assert any("symbolic link is not allowed" in failure for failure in result.failures)


def test_package_duplicate_names_are_reported() -> None:
    result = verify_package_bytes(_package([("manifest.json", b"{}"), ("manifest.json", b"{}")]))
    assert result.verified is False
    assert any("duplicate entry names" in failure for failure in result.failures)


def test_package_compression_ratio_is_bounded() -> None:
    result = verify_package_bytes(
        _package([("large.bin", b"\x00" * (11 * 1024 * 1024)), ("manifest.json", b"{}")])
    )
    assert result.verified is False
    assert any("compression-ratio" in failure for failure in result.failures)


def test_package_verifier_never_raises_on_fuzz_bytes() -> None:
    rng = random.Random(1515)
    cases = [rng.randbytes(rng.randrange(0, 4096)) for _ in range(30)]
    base = _package([("manifest.json", b"{}"), ("report.json", b"{}")])
    for offset in range(0, min(len(base), 80), 7):
        mutated = bytearray(base)
        mutated[offset] ^= 0xFF
        cases.append(bytes(mutated))
    for data in cases:
        result = verify_package_bytes(data)
        assert result.verified is False
        assert result.package_digest
        assert result.failures
