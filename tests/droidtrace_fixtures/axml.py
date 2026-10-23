"""A minimal, deterministic encoder for Android binary XML (AXML).

The Android build tools are not available in this environment, and the
repository must not commit binary samples (AGENTS.md 2.2), so the test corpus
is *generated*. To exercise the real analysis engines a real ``AndroidManifest.xml``
is needed: ``androguard`` parses the *binary* format, not plain XML.

The encoder implements the subset of the AXML container format that a manifest
needs:

* a ``RES_XML_TYPE`` file header,
* a UTF-16 string pool,
* a start/end namespace chunk,
* start/end element chunks with typed attributes.

Everything is byte-deterministic: the same input always produces the same
bytes, so the generated APKs have stable SHA-256 digests.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Chunk types (ResourceTypes.h).
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

# Value types (ResourceTypes.h).
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

NO_ENTRY = 0xFFFFFFFF

ANDROID_NS = "http://schemas.android.com/apk/res/android"


@dataclass
class Attribute:
    """One attribute of an element."""

    name: str
    value: str | int | bool
    value_type: str = "string"
    namespace: str | None = ANDROID_NS
    raw_value: str | None = None

    @property
    def type_code(self) -> int:
        if self.value_type == "string":
            return TYPE_STRING
        if self.value_type == "reference":
            return TYPE_REFERENCE
        if self.value_type == "bool":
            return TYPE_INT_BOOLEAN
        return TYPE_INT_DEC


@dataclass
class Element:
    """One element of the manifest tree."""

    name: str
    attributes: list[Attribute] = field(default_factory=list)
    children: list["Element"] = field(default_factory=list)
    text: str | None = None
    namespace: str | None = None


class _StringPool:
    """The interned strings of one document."""

    def __init__(self) -> None:
        self._strings: list[str] = [""]
        self._index: dict[str, int] = {"": 0}

    def intern(self, value: str) -> int:
        if value not in self._index:
            self._index[value] = len(self._strings)
            self._strings.append(value)
        return self._index[value]

    def render(self) -> bytes:
        """The string pool chunk."""
        offsets: list[int] = []
        data = bytearray()
        for value in self._strings:
            offsets.append(len(data))
            encoded = value.encode("utf-16-le")
            data += struct.pack("<H", len(value))
            data += encoded
            data += b"\x00\x00"
        # The string data section is padded so that the chunk stays 4-byte
        # aligned; the parser warns about a misaligned section.
        while len(data) % 4:
            data += b"\x00"

        header_size = 0x1C
        strings_start = header_size + 4 * len(self._strings)
        size = strings_start + len(data)

        chunk = bytearray()
        chunk += struct.pack("<HHI", RES_STRING_POOL_TYPE, header_size, size)
        chunk += struct.pack("<II", len(self._strings), 0)  # string count, style count
        chunk += struct.pack("<I", 0)  # flags: UTF-16
        chunk += struct.pack("<I", strings_start)  # strings start
        chunk += struct.pack("<I", 0)  # styles start
        for offset in offsets:
            chunk += struct.pack("<I", offset)
        chunk += data
        return bytes(chunk)


def _node_header(chunk_type: int, size: int) -> bytearray:
    """The 16-byte header shared by every XML node chunk."""
    return bytearray(struct.pack("<HHI", chunk_type, 0x10, size))


def _namespace_chunk(chunk_type: int, prefix: str, uri: str, pool: _StringPool) -> bytes:
    size = 16 + 8
    chunk = _node_header(chunk_type, size)
    chunk += struct.pack("<I", 1)  # line number
    chunk += struct.pack("<I", NO_ENTRY)  # comment
    chunk += struct.pack("<I", pool.intern(prefix))
    chunk += struct.pack("<I", pool.intern(uri))
    return bytes(chunk)


def _start_element(element: Element, pool: _StringPool) -> bytes:
    attribute_count = len(element.attributes)
    size = 16 + 20 + 20 * attribute_count
    chunk = _node_header(RES_XML_START_ELEMENT_TYPE, size)
    chunk += struct.pack("<I", 1)  # line number
    chunk += struct.pack("<I", NO_ENTRY)  # comment
    chunk += struct.pack("<I", NO_ENTRY if element.namespace is None else pool.intern(element.namespace))
    chunk += struct.pack("<I", pool.intern(element.name))
    # attributeStart (u16) and attributeSize (u16).
    chunk += struct.pack("<HH", 20, 20)
    # attributeCount (u16) and idIndex (u16).
    chunk += struct.pack("<HH", attribute_count, 0)
    # classIndex (u16) and styleIndex (u16).
    chunk += struct.pack("<HH", 0, 0)

    for attribute in element.attributes:
        namespace_id = NO_ENTRY if attribute.namespace is None else pool.intern(attribute.namespace)
        name_id = pool.intern(attribute.name)
        if attribute.value_type == "string":
            raw_id = pool.intern(str(attribute.value))
            data: int = raw_id
        else:
            raw_id = NO_ENTRY
            if isinstance(attribute.value, bool):
                data = 0xFFFFFFFF if attribute.value else 0
            else:
                data = int(attribute.value)
        chunk += struct.pack("<I", namespace_id)
        chunk += struct.pack("<I", name_id)
        chunk += struct.pack("<I", raw_id)
        # Res_value: size (u16), res0 (u8), dataType (u8), data (u32).
        chunk += struct.pack("<HBBI", 8, 0, attribute.type_code, data)
    return bytes(chunk)


def _end_element(element: Element, pool: _StringPool) -> bytes:
    chunk = _node_header(RES_XML_END_ELEMENT_TYPE, 16 + 8)
    chunk += struct.pack("<I", 1)
    chunk += struct.pack("<I", NO_ENTRY)
    chunk += struct.pack("<I", NO_ENTRY if element.namespace is None else pool.intern(element.namespace))
    chunk += struct.pack("<I", pool.intern(element.name))
    return bytes(chunk)


def _collect(element: Element, pool: _StringPool) -> None:
    """Intern every string the element needs."""
    if element.namespace is not None:
        pool.intern(element.namespace)
    pool.intern(element.name)
    for attribute in element.attributes:
        if attribute.namespace is not None:
            pool.intern(attribute.namespace)
        pool.intern(attribute.name)
        if attribute.value_type == "string":
            pool.intern(str(attribute.value))
    for child in element.children:
        _collect(child, pool)


def build_axml(root: Element) -> bytes:
    """Encode an element tree as a binary AndroidManifest.xml."""
    pool = _StringPool()
    _collect(root, pool)

    body = bytearray()
    body += _namespace_chunk(
        RES_XML_START_NAMESPACE_TYPE, "android", ANDROID_NS, pool
    )

    def render(element: Element) -> None:
        body.extend(_start_element(element, pool))
        if element.text:
            body.extend(_cdata(element.text, pool))
        for child in element.children:
            render(child)
        body.extend(_end_element(element, pool))

    render(root)
    body += _namespace_chunk(RES_XML_END_NAMESPACE_TYPE, "android", ANDROID_NS, pool)

    total = 8 + len(pool.render()) + len(body)
    document = bytearray()
    document += struct.pack("<HHI", RES_XML_TYPE, 8, total)
    document += pool.render()
    document += body
    return bytes(document)


def _cdata(text: str, pool: _StringPool) -> bytes:
    """A CDATA (text) chunk."""
    chunk = _node_header(0x0104, 16 + 4 + 8)
    chunk += struct.pack("<I", 1)
    chunk += struct.pack("<I", NO_ENTRY)
    chunk += struct.pack("<I", pool.intern(text))
    chunk += struct.pack("<HBBI", 8, 0, 0x03, pool.intern(text))
    return bytes(chunk)


__all__ = [
    "ANDROID_NS",
    "Attribute",
    "Element",
    "build_axml",
]
