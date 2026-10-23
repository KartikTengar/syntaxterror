"""A minimal, deterministic encoder for DEX files.

The analysis engines need a *real* ``classes.dex`` to say anything useful
about an APK, and the repository must not commit binary samples (AGENTS.md
2.2). This module builds a small but structurally valid DEX file from a
description of its classes, so the generated APKs are analysed by the real
engines rather than by a stub.

The subset of the DEX format that the fixtures need is implemented:

* the string, type, proto, method and class tables,
* the type lists the proto table points at,
* a code item per method, with real ``const-string`` and ``invoke-*``
  instructions so that the API-reference rules have real bytecode to read,
* the map list that closes the file.

The output is byte-deterministic: the same description always produces the
same bytes, so the SHA-256 of a fixture is stable across runs and machines.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

# Map item type codes (ResourceTypes / dex format).
TYPE_HEADER_ITEM = 0x0000
TYPE_STRING_ID_ITEM = 0x0001
TYPE_TYPE_ID_ITEM = 0x0002
TYPE_PROTO_ID_ITEM = 0x0003
TYPE_FIELD_ID_ITEM = 0x0004
TYPE_METHOD_ID_ITEM = 0x0005
TYPE_CLASS_DEF_ITEM = 0x0006
TYPE_MAP_LIST = 0x1000
TYPE_CLASS_DATA_ITEM = 0x2000
TYPE_CODE_ITEM = 0x2001
TYPE_STRING_DATA_ITEM = 0x2002
TYPE_TYPE_LIST_ITEM = 0x1001

NO_INDEX = 0xFFFFFFFF

ACCESS_PUBLIC = 0x1
ACCESS_STATIC = 0x8
ACCESS_PRIVATE = 0x2
ACCESS_CONSTRUCTOR = 0x10000

#: The opcodes the encoder can emit.
OPCODE_CONST_STRING = 0x1A
OPCODE_INVOKE_VIRTUAL = 0x6E
OPCODE_INVOKE_SUPER = 0x6F
OPCODE_INVOKE_DIRECT = 0x70
OPCODE_INVOKE_STATIC = 0x71
OPCODE_INVOKE_INTERFACE = 0x72

#: The opcodes that can be used for an invocation.
INVOKE_OPCODES: dict[str, int] = {
    "invoke-virtual": OPCODE_INVOKE_VIRTUAL,
    "invoke-super": OPCODE_INVOKE_SUPER,
    "invoke-direct": OPCODE_INVOKE_DIRECT,
    "invoke-static": OPCODE_INVOKE_STATIC,
    "invoke-interface": OPCODE_INVOKE_INTERFACE,
}

#: The shorty character of every return and parameter type.
_SHORTY = {
    "V": "V",
    "Z": "Z",
    "B": "B",
    "S": "S",
    "C": "C",
    "I": "I",
    "J": "J",
    "F": "F",
    "D": "D",
}


@dataclass
class DexCall:
    """One method invocation a synthetic method performs.

    ``constant`` is emitted as a ``const-string`` instruction immediately
    before the invocation, which is the shape of the common
    ``Cipher.getInstance("DES")`` pattern.
    """

    class_descriptor: str
    name: str
    descriptor: str
    opcode: str = "invoke-virtual"
    constant: str | None = None


@dataclass
class DexMethod:
    """One method of a synthetic class."""

    name: str
    access_flags: int = ACCESS_PUBLIC | ACCESS_STATIC
    registers_size: int = 0
    ins_size: int = 0
    outs_size: int = 0
    calls: list[DexCall] = field(default_factory=list)


@dataclass
class DexClass:
    """One synthetic class."""

    descriptor: str
    methods: list[DexMethod] = field(default_factory=list)
    source_file: str | None = None


def _uleb128(value: int) -> bytes:
    """An unsigned LEB128 number."""
    if value < 0:
        raise ValueError("a LEB128 number cannot be negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _mutf8(value: str) -> bytes:
    """A string in the modified UTF-8 encoding DEX uses."""
    return value.encode("utf-8")


def parse_descriptor(descriptor: str) -> tuple[list[str], str]:
    """Split a method descriptor into its parameters and its return type.

    ``(Ljava/lang/String;)Ljava/lang/Process;`` becomes
    ``(["Ljava/lang/String;"], "Ljava/lang/Process;")``.
    """
    if not descriptor.startswith("("):
        raise ValueError(f"not a method descriptor: {descriptor!r}")
    end = descriptor.find(")")
    if end < 0:
        raise ValueError(f"not a method descriptor: {descriptor!r}")
    parameters = _split_types(descriptor[1:end])
    return parameters, descriptor[end + 1 :]


def _split_types(text: str) -> list[str]:
    """Split a list of type descriptors."""
    types: list[str] = []
    index = 0
    while index < len(text):
        start = index
        while index < len(text) and text[index] == "[":
            index += 1
        if index < len(text) and text[index] == "L":
            end = text.find(";", index)
            if end < 0:
                raise ValueError(f"not a type descriptor: {text[start:]!r}")
            index = end + 1
        else:
            index += 1
        types.append(text[start:index])
    return types


def _shorty(parameters: list[str], return_type: str) -> str:
    """The shorty of a prototype."""
    parts = [_shorty_char(return_type)]
    parts.extend(_shorty_char(item) for item in parameters)
    return "".join(parts)


def _shorty_char(descriptor: str) -> str:
    """The shorty character of one type descriptor."""
    if descriptor.startswith("["):
        return "["
    if descriptor.startswith("L"):
        return "L"
    return _SHORTY.get(descriptor, "L")


class _Builder:
    """Assembles the DEX sections."""

    def __init__(self, classes: list[DexClass], extra_strings: list[str]) -> None:
        self.classes = classes
        self.extra_strings = list(extra_strings)

        # The type table is its own index space: a ``type_id_item`` points at
        # a *string*, but a ``proto_id_item`` points at a *type*. The two
        # indices are not the same number, so the type table is built first
        # and both index spaces are kept apart.
        type_descriptors: set[str] = {
            dex_class.descriptor for dex_class in self.classes
        } | {"Ljava/lang/Object;", "V"}
        for dex_class in classes:
            for method in dex_class.methods:
                for call in method.calls:
                    type_descriptors.add(call.class_descriptor)
                    parameters, return_type = parse_descriptor(call.descriptor)
                    type_descriptors.add(return_type)
                    type_descriptors.update(parameters)
        self.types: list[str] = sorted(type_descriptors)
        self.type_position: dict[str, int] = {name: index for index, name in enumerate(self.types)}

        strings: set[str] = {"V", "()V", "<init>", "Ljava/lang/Object;"}
        strings.update(self.extra_strings)
        # Every type descriptor is also a string: the type table points at
        # the string table.
        strings.update(self.types)
        # The shorty of every prototype is a string as well.
        strings.add(_shorty([], "V"))
        for dex_class in classes:
            for method in dex_class.methods:
                for call in method.calls:
                    parameters, return_type = parse_descriptor(call.descriptor)
                    strings.add(_shorty(parameters, return_type))
        for dex_class in classes:
            strings.add(dex_class.descriptor)
            if dex_class.source_file:
                strings.add(dex_class.source_file)
            for method in dex_class.methods:
                strings.add(method.name)
                for call in method.calls:
                    strings.add(call.class_descriptor)
                    strings.add(call.name)
                    strings.add(call.descriptor)
                    if call.constant is not None:
                        strings.add(call.constant)
        self.strings: list[str] = sorted(strings)
        self.string_index: dict[str, int] = {s: i for i, s in enumerate(self.strings)}

        # The proto and the method tables are filled while the classes are
        # read, so they live on the instance.
        self._proto_position: dict[tuple[str, tuple[str, ...], str], int] = {}
        self._proto_specs: list[tuple[int, int, tuple[str, ...]]] = []
        self._method_entries: list[tuple[int, int, int]] = []

    def type_index(self, descriptor: str) -> int:
        """The index of a descriptor in the **type** table."""
        return self.type_position[descriptor]

    def string_index_of(self, descriptor: str) -> int:
        """The index of a descriptor in the **string** table."""
        return self.string_index[descriptor]

    def build(self) -> bytes:
        # --- the type table -------------------------------------------------
        type_ids = [self.string_index_of(descriptor) for descriptor in self.types]
        type_position = self.type_position

        # --- the proto table ------------------------------------------------
        # The prototype of the fixture's own methods is ()V; every invoked
        # method contributes its own prototype.
        own_proto = self._proto_index([], "V")

        # --- the method table -----------------------------------------------
        for dex_class in self.classes:
            class_idx = type_position[dex_class.descriptor]
            for method in dex_class.methods:
                self._method_entries.append(
                    (class_idx, self.string_index_of(method.name), own_proto)
                )
        for dex_class in self.classes:
            for method in dex_class.methods:
                for call in method.calls:
                    self._method_index(call)
        method_entries = self._method_entries
        method_entries.sort()
        proto_specs = self._proto_specs

        # The encoded methods of a class must be ordered by their method index;
        # the DEX format encodes the difference to the previous index.
        class_methods: list[list[tuple[int, DexMethod]]] = []
        for dex_class in self.classes:
            class_idx = type_position[dex_class.descriptor]
            entries = [
                (
                    method_entries.index(
                        (class_idx, self.string_index_of(method.name), own_proto)
                    ),
                    method,
                )
                for method in dex_class.methods
            ]
            entries.sort(key=lambda item: item[0])
            class_methods.append(entries)

        # --- lay the fixed-size tables out ----------------------------------
        header_size = 0x70
        string_ids_off = header_size
        type_ids_off = string_ids_off + 4 * len(self.strings)
        proto_ids_off = type_ids_off + 4 * len(type_ids)
        field_ids_off = proto_ids_off + 12 * len(proto_specs)
        method_ids_off = field_ids_off
        class_defs_off = method_ids_off + 8 * len(method_entries)
        data_off = class_defs_off + 32 * len(self.classes)

        # --- the data section -----------------------------------------------
        data = bytearray()

        def align() -> None:
            while len(data) % 4:
                data.append(0)

        string_data_offsets: list[int] = []
        for value in self.strings:
            # The string data items are packed without padding: the parsers
            # read them one after the other.
            string_data_offsets.append(data_off + len(data))
            data += _uleb128(len(value.encode("utf-8")))
            data += _mutf8(value)
            data += b"\x00"

        # The type lists the proto table points at.
        type_list_offsets: dict[int, int] = {}
        type_list_positions: list[int] = []
        for index, (_shorty_idx, _return_idx, parameters) in enumerate(proto_specs):
            if not parameters:
                type_list_offsets[index] = 0
                continue
            align()
            type_list_offsets[index] = data_off + len(data)
            type_list_positions.append(data_off + len(data))
            data += struct.pack("<I", len(parameters))
            for parameter in parameters:
                data += struct.pack("<H", self.type_index(parameter))

        code_offsets: list[int] = []
        for entries in class_methods:
            for _method_idx, method in entries:
                align()
                code_offsets.append(data_off + len(data))
                registers = max(1, method.registers_size)
                ins = method.ins_size
                outs = max(method.outs_size, 1 if method.calls else 0)
                instructions = self._instructions(method)
                data += struct.pack(
                    "<HHHHII",
                    registers,
                    ins,
                    outs,
                    0,  # tries size
                    0,  # debug info offset
                    len(instructions) // 2,  # the size in 16-bit code units
                )
                data += instructions

        class_data_offsets: list[int] = []
        for entries in class_methods:
            direct = [item for item in entries if self._is_direct(item[1])]
            virtual = [item for item in entries if not self._is_direct(item[1])]
            # ``class_data_item``s are packed one after another with no
            # padding: a reader that trusts the map list's item count walks
            # them sequentially, so any gap between them would register an
            # offset that no ``class_def_item`` points at.
            class_data_offsets.append(data_off + len(data))
            data += _uleb128(0)  # static fields
            data += _uleb128(0)  # instance fields
            data += _uleb128(len(direct))
            data += _uleb128(len(virtual))
            previous = 0
            code_index = 0
            for method_idx, method in direct:
                data += _uleb128(method_idx - previous)
                data += _uleb128(method.access_flags)
                data += _uleb128(code_offsets[code_index])
                previous = method_idx
                code_index += 1
            previous = 0
            code_index = len(direct)
            for method_idx, method in virtual:
                data += _uleb128(method_idx - previous)
                data += _uleb128(method.access_flags)
                data += _uleb128(code_offsets[code_index])
                previous = method_idx
                code_index += 1

        # The map list closes the file.
        align()
        map_off = data_off + len(data)
        map_entries = [
            (TYPE_HEADER_ITEM, 1, 0),
            (TYPE_STRING_ID_ITEM, len(self.strings), string_ids_off),
            (TYPE_TYPE_ID_ITEM, len(type_ids), type_ids_off),
            (TYPE_PROTO_ID_ITEM, len(proto_specs), proto_ids_off),
            (TYPE_METHOD_ID_ITEM, len(method_entries), method_ids_off),
            (TYPE_CLASS_DEF_ITEM, len(self.classes), class_defs_off),
            (TYPE_STRING_DATA_ITEM, len(self.strings), string_data_offsets[0]),
            (TYPE_TYPE_LIST_ITEM, len(type_list_positions), type_list_positions[0] if type_list_positions else 0),
            (TYPE_CODE_ITEM, len(code_offsets), code_offsets[0] if code_offsets else 0),
            # One contiguous class-data region: every ``class_def_item``
            # points at its own ``class_data_item`` inside it, so the map
            # list describes the *region*, not one item per class. Declaring
            # one item per class makes a reader parse them sequentially and
            # register offsets that no ``class_def`` points at.
            (TYPE_CLASS_DATA_ITEM, len(class_data_offsets), class_data_offsets[0] if class_data_offsets else 0),
            (TYPE_MAP_LIST, 1, map_off),
        ]
        data += struct.pack("<I", len(map_entries))
        for type_code, size, offset in map_entries:
            data += struct.pack("<HHII", type_code, 0, size, offset)

        file_size = data_off + len(data)

        # --- the header ------------------------------------------------------
        header = bytearray()
        header += b"dex\n035\x00"
        header += b"\x00" * 4  # checksum, filled in below
        header += b"\x00" * 20  # signature, filled in below
        header += struct.pack("<I", file_size)
        header += struct.pack("<I", header_size)
        header += struct.pack("<I", 0x12345678)  # endian tag
        header += struct.pack("<I", 0)  # link size
        header += struct.pack("<I", 0)  # link offset
        header += struct.pack("<I", map_off)
        header += struct.pack("<I", len(self.strings))
        header += struct.pack("<I", string_ids_off)
        header += struct.pack("<I", len(type_ids))
        header += struct.pack("<I", type_ids_off)
        header += struct.pack("<I", len(proto_specs))
        header += struct.pack("<I", proto_ids_off)
        header += struct.pack("<I", 0)  # field ids size
        header += struct.pack("<I", 0)  # field ids offset
        header += struct.pack("<I", len(method_entries))
        header += struct.pack("<I", method_ids_off)
        header += struct.pack("<I", len(self.classes))
        header += struct.pack("<I", class_defs_off)
        header += struct.pack("<I", file_size - data_off)
        header += struct.pack("<I", data_off)
        assert len(header) == header_size, len(header)

        # --- the fixed-size tables -------------------------------------------
        body = bytearray()
        for offset in string_data_offsets:
            body += struct.pack("<I", offset)
        for descriptor_index in type_ids:
            body += struct.pack("<I", descriptor_index)
        for index, (shorty_index, return_index, _parameters) in enumerate(proto_specs):
            body += struct.pack("<III", shorty_index, return_index, type_list_offsets[index])
        for class_idx, name_idx, proto_idx in method_entries:
            body += struct.pack("<HHI", class_idx, proto_idx, name_idx)
        for index, dex_class in enumerate(self.classes):
            class_idx = type_position[dex_class.descriptor]
            superclass_idx = type_position["Ljava/lang/Object;"]
            source_idx = (
                self.string_index_of(dex_class.source_file)
                if dex_class.source_file
                else NO_INDEX
            )
            body += struct.pack(
                "<IIIIIIII",
                class_idx,
                ACCESS_PUBLIC,
                superclass_idx,
                0,  # interfaces offset
                source_idx,
                0,  # annotations offset
                class_data_offsets[index],
                0,  # static values offset
            )

        blob = bytes(header) + bytes(body) + bytes(data)

        # The signature covers everything after the signature field; the
        # checksum covers everything after the checksum field, which includes
        # the signature. The order therefore matters: the signature is
        # computed first, then the checksum over the signed bytes.
        signature = hashlib.sha1(blob[32:]).digest()
        blob = blob[:12] + signature + blob[32:]
        checksum = zlib.adler32(blob[12:]) & 0xFFFFFFFF
        blob = blob[:8] + struct.pack("<I", checksum) + blob[8 + 4 :]
        return blob

    @staticmethod
    def _is_direct(method: DexMethod) -> bool:
        """Whether a method is a direct method of its class."""
        return bool(
            method.access_flags & (ACCESS_STATIC | ACCESS_PRIVATE | ACCESS_CONSTRUCTOR)
        )

    def _instructions(self, method: DexMethod) -> bytes:
        """The instruction stream of a method."""
        out = bytearray()
        for call in method.calls:
            if call.constant is not None:
                # const-string v0, "<constant>" — the 21c format.
                index = self.string_index_of(call.constant)
                out += struct.pack("<HH", OPCODE_CONST_STRING | (0 << 8), index & 0xFFFF)
            opcode = INVOKE_OPCODES.get(call.opcode, OPCODE_INVOKE_VIRTUAL)
            index = self._method_index(call)
            # The 35c format: AA|op BBBB EEEE.
            out += struct.pack("<HHH", opcode | (1 << 12), index & 0xFFFF, 0)
        out += struct.pack("<H", 0x000E)  # return-void
        return bytes(out)

    def _method_index(self, call: DexCall) -> int:
        """The index of an invoked method in the method table."""
        parameters, return_type = parse_descriptor(call.descriptor)
        proto_index = self._proto_index(parameters, return_type)
        entry = (
            self.type_position[call.class_descriptor],
            self.string_index_of(call.name),
            proto_index,
        )
        entries = self._method_entries
        if entry not in entries:
            entries.append(entry)
        return entries.index(entry)

    def _proto_index(self, parameters: list[str], return_type: str) -> int:
        """The index of a prototype in the proto table."""
        key = (_shorty(parameters, return_type), tuple(parameters), return_type)
        index = self._proto_position.get(key)
        if index is None:
            index = len(self._proto_specs)
            self._proto_position[key] = index
            self._proto_specs.append(
                (self.string_index_of(key[0]), self.type_index(return_type), tuple(parameters))
            )
        return index


def build_dex(classes: list[DexClass], extra_strings: list[str] | None = None) -> bytes:
    """Build a DEX file from the given classes."""
    return _Builder(classes, extra_strings or []).build()


__all__ = [
    "ACCESS_CONSTRUCTOR",
    "ACCESS_PUBLIC",
    "ACCESS_STATIC",
    "DexCall",
    "DexClass",
    "DexMethod",
    "build_dex",
    "parse_descriptor",
]
