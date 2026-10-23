"""Partial stubs for ``androguard.core.bytecodes.apk`` (androguard 3.3.5).

Verified against the installed source docstrings
(``worker/.venv/.../androguard/core/bytecodes/apk.py``).
"""

from typing import Any, IO

# NOTE: ``get_android_manifest_xml`` returns an ``lxml.etree.Element``.
# ``lxml`` ships without type information of its own, so the honest stub type
# for it is ``Any``; consumers already traverse it only through the
# ElementTree protocol (``.tag``, iteration, namespaced attribute reads).

class APK:
    def __init__(self, file_path: str | IO[bytes], *args: Any, **kwargs: Any) -> None: ...

    def get_files(self) -> list[str]: ...

    def get_dex_names(self) -> list[str]: ...

    def get_file(self, filename: str) -> bytes: ...

    def get_android_manifest_xml(self) -> Any:
        """The parsed manifest as an lxml element (Any — see NOTE above)."""
        ...
