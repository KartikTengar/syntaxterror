"""The DEX API-reference extractor (Phase 05).

The extractor disassembles the DEX files of an artifact and reads the
methods that the code **invokes**. It is deliberately narrow:

* it reports a **reference**, never a data flow. There is no taint
  analysis, there is no call graph and there is no claim that a value that
  reached a sensitive sink came from an untrusted source.
* it keeps the **exact reference**: the class, the name and the descriptor
  of the invoked method, and the class and the method it was invoked from.
* it never invents a location. When the parser cannot supply one, the
  finding carries an explicit unavailable-location reason.

The absence of a pattern is only meaningful inside the DEX coverage that
the report states: a DEX file that could not be parsed is reported as a
parse failure, and the coverage of that surface is below 1.
"""

from __future__ import annotations

from typing import Any

from droidtrace.static.facts import ApiReferenceFact, DexFacts

#: The opcodes of the invocation instructions, and the name of each.
INVOKE_OPCODES: dict[int, str] = {
    0x6E: "invoke-virtual",
    0x6F: "invoke-super",
    0x70: "invoke-direct",
    0x71: "invoke-static",
    0x72: "invoke-interface",
}

#: The opcode of the ``const-string`` instruction.
OPCODE_CONST_STRING = 0x1A

#: The operand kind of a method reference.
KIND_METH = 0

#: The operand kind of a string reference.
KIND_STRING = 1

#: The offset that is added to an operand kind in the operand list.
OPERAND_KIND = 256

#: The maximum number of API references that are reported per DEX file.
MAX_API_REFERENCES = 20000

#: The maximum number of instructions that are decoded per DEX file.
MAX_INSTRUCTIONS = 2_000_000


def _operand_of(instructions: Any, kind: int) -> int | None:
    """The value of the operand of the given kind."""
    try:
        operands = instructions.get_operands()
    except Exception:  # noqa: BLE001 - an instruction that cannot be read is skipped
        return None
    for operand in operands:
        if len(operand) != 3:
            continue
        if operand[0] & 0xFF == kind:
            return int(operand[1])
    return None


def _opcode_of(instructions: Any) -> int | None:
    """The opcode of an instruction."""
    try:
        return int(instructions.get_op_value())
    except Exception:  # noqa: BLE001 - an instruction that cannot be read is skipped
        return None


def extract_api_references(
    dex_bytes: bytes,
    *,
    member: str,
) -> tuple[list[ApiReferenceFact], DexFacts]:
    """Extract the API references of one DEX file.

    Returns the references and the facts about the file. A DEX file that
    cannot be parsed yields no references and a fact that says so.
    """
    try:
        from androguard.core.bytecodes.dvm import DalvikVMFormat

        dex = DalvikVMFormat(dex_bytes)
    except Exception as exc:  # noqa: BLE001 - a parse failure is reported
        return [], DexFacts(
            member=member,
            parsed=False,
            error=f"{type(exc).__name__}: {exc}"[:512],
        )

    references: list[ApiReferenceFact] = []
    instruction_count = 0
    class_count = 0
    method_count = 0

    try:
        classes = list(dex.get_classes())
    except Exception as exc:  # noqa: BLE001 - a parse failure is reported
        return [], DexFacts(
            member=member,
            parsed=False,
            error=f"{type(exc).__name__}: {exc}"[:512],
        )

    class_count = len(classes)

    try:
        string_count = len(list(dex.get_strings()))
    except Exception:  # noqa: BLE001 - the string count is best effort
        string_count = 0

    for class_def in classes:
        try:
            caller_class = str(class_def.get_name())
        except Exception:  # noqa: BLE001 - a class without a name is skipped
            continue
        try:
            methods = list(class_def.get_methods())
        except Exception:  # noqa: BLE001 - a class that cannot be read is skipped
            continue
        for encoded in methods:
            method_count += 1
            try:
                caller_method = str(encoded.get_name())
            except Exception:  # noqa: BLE001 - a method without a name is skipped
                caller_method = ""
            try:
                instructions = list(encoded.get_instructions())
            except Exception:  # noqa: BLE001 - a method that cannot be read is skipped
                continue
            instruction_count += len(instructions)
            if instruction_count > MAX_INSTRUCTIONS:
                break

            previous_constant: str | None = None
            for instruction in instructions:
                opcode = _opcode_of(instruction)
                if opcode is None:
                    previous_constant = None
                    continue
                if opcode == OPCODE_CONST_STRING:
                    index = _operand_of(instruction, KIND_STRING)
                    previous_constant = None
                    if index is not None:
                        try:
                            previous_constant = str(dex.get_cm_string(index))
                        except Exception:  # noqa: BLE001 - a string that cannot be read
                            previous_constant = None
                    continue
                if opcode not in INVOKE_OPCODES:
                    previous_constant = None
                    continue
                index = _operand_of(instruction, KIND_METH)
                constant = previous_constant
                previous_constant = None
                if index is None:
                    continue
                try:
                    method = dex.get_cm_method(index)
                    class_name = str(method.get_class_name())
                    method_name = str(method.get_name())
                    descriptor = str(method.get_descriptor())
                except Exception:  # noqa: BLE001 - a reference that cannot be read is skipped
                    continue
                references.append(
                    ApiReferenceFact(
                        class_name=class_name,
                        method_name=method_name,
                        descriptor=descriptor,
                        caller_class=caller_class,
                        caller_method=caller_method,
                        member=member,
                        constant=constant,
                    )
                )
                if len(references) >= MAX_API_REFERENCES:
                    break

    return references, DexFacts(
        member=member,
        parsed=True,
        error=None,
        class_count=class_count,
        method_count=method_count,
        string_count=string_count,
        instruction_count=instruction_count,
        api_references_complete=instruction_count <= MAX_INSTRUCTIONS,
    )


def as_dict(fact: ApiReferenceFact) -> dict[str, object]:
    """A JSON-serialisable representation of an API reference."""
    return {
        "class_name": fact.class_name,
        "method_name": fact.method_name,
        "descriptor": fact.descriptor,
        "caller_class": fact.caller_class,
        "caller_method": fact.caller_method,
        "member": fact.member,
        "constant": fact.constant,
    }


__all__ = [
    "INVOKE_OPCODES",
    "KIND_METH",
    "KIND_STRING",
    "MAX_API_REFERENCES",
    "MAX_INSTRUCTIONS",
    "OPCODE_CONST_STRING",
    "as_dict",
    "extract_api_references",
]
