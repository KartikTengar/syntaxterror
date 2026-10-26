"""Partial stubs for ``androguard.core.bytecodes.axml`` (androguard 3.3.5).

Verified against the installed source
(``worker/.venv/.../androguard/core/bytecodes/axml/__init__.py``).
"""

from typing import Any

# NOTE: XML trees are returned by androguard as ``lxml.etree.Element`` values,
# which is why their stub type is Any; see the note in ``apk.pyi``.

class AXMLPrinter:
    def __init__(self, raw: bytes, *args: Any, **kwargs: Any) -> None: ...

    def is_valid(self) -> bool: ...

    def get_xml(self, pretty: bool = True) -> bytes: ...

    def get_xml_obj(self) -> Any: ...

class ARSCParser:
    def __init__(self, raw: bytes, *args: Any, **kwargs: Any) -> None: ...

    #: ``{package_name: {locale: {resource_name: value}}}``
    def get_resolved_strings(self) -> dict[str, dict[str, dict[str, str]]]: ...
