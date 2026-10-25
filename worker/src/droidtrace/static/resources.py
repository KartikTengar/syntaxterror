"""The bounded resource and configuration analyzer (Phase 05).

The analyzer answers two questions about the resources of an artifact:

* **Which resources could be read?** The resource table
  (``resources.arsc``) is read when it is present, and the XML resources
  under ``res/xml`` are decoded with the verified Androguard parser.
* **What does the network security configuration say?** The configuration is
  decoded from the member the manifest points at, or from the member whose
  root element is ``network-security-config``.

Everything here is **bounded**:

* only the members under ``res/xml`` are read, and at most
  :data:`MAX_XML_MEMBERS` of them,
* a member larger than :data:`MAX_MEMBER_BYTES` is not read,
* the total number of bytes read is capped at :data:`MAX_TOTAL_BYTES`,
* the XML is parsed with a parser that does not resolve external entities,
* a member that cannot be decoded is recorded as an error, never skipped
  silently.

The archive is never extracted to the file system: the members are read
straight out of the ZIP container, one at a time, so a path traversal in the
archive cannot escape anywhere.
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from droidtrace.static.facts import NetworkSecurityConfigFacts, ResourceFacts
from droidtrace.static.platform import default_user_certificates_trusted

#: The maximum number of XML members that are read.
MAX_XML_MEMBERS = 64

#: The maximum size of a single member that is read.
MAX_MEMBER_BYTES = 4 * 1024 * 1024

#: The maximum number of bytes that are read in total.
MAX_TOTAL_BYTES = 16 * 1024 * 1024

#: The maximum number of string resources that are read.
MAX_STRING_RESOURCES = 5000

#: The directory the XML resources live in.
XML_DIRECTORY = "res/xml/"

#: The root element of a network security configuration.
NETWORK_SECURITY_CONFIG_ROOT = "network-security-config"

#: A numeric Android resource reference, with or without the ``0x`` prefix.
_NUMERIC_REFERENCE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{8})$")


@dataclass(frozen=True)
class ResourceTableFacts:
    """The result of reading and parsing ``resources.arsc``.

    The parser object is kept so the network security configuration can
    resolve a numeric manifest reference without reading the table twice.
    It is excluded from comparison and repr so the facts stay value-like.
    """

    parser: Any | None = field(default=None, repr=False, compare=False)
    values: tuple[str, ...] = ()
    parsed: bool = False
    error: str | None = None


def read_resource_table(archive: zipfile.ZipFile) -> ResourceTableFacts:
    """Read and parse the resource table, respecting the member bounds.

    A missing table is not an error: an APK without resources has no string
    resources. A table that is present but cannot be read or parsed is
    reported as an error so coverage never claims it was analysed.
    """
    if "resources.arsc" not in archive.namelist():
        return ResourceTableFacts(
            parsed=False,
            error="the artifact has no resource table (resources.arsc)",
        )

    try:
        with archive.open("resources.arsc") as handle:
            raw = handle.read(MAX_MEMBER_BYTES + 1)
    except (KeyError, OSError, zipfile.BadZipFile, RuntimeError):
        return ResourceTableFacts(
            parsed=False,
            error="the resource table could not be read",
        )
    if len(raw) > MAX_MEMBER_BYTES:
        return ResourceTableFacts(
            parsed=False,
            error=f"the resource table is larger than {MAX_MEMBER_BYTES} bytes",
        )

    try:
        from androguard.core.bytecodes.axml import ARSCParser
    except ImportError:  # pragma: no cover - the parser ships with androguard
        return ResourceTableFacts(
            parsed=False,
            error="the resource table parser is not available",
        )

    try:
        parser = ARSCParser(raw)
        # Force the package index to be read now, so a malformed table is
        # reported here instead of surfacing later as an unexplained gap.
        # get_packages_names exists at runtime in androguard but has no
        # type stub; the call is only for eager validation, not for its return.
        parser.get_packages_names()  # type: ignore[attr-defined]
        resolved = parser.get_resolved_strings()
    except Exception:  # noqa: BLE001 - a table that cannot be parsed is a gap
        return ResourceTableFacts(
            parsed=False,
            error="the resource table could not be parsed",
        )

    values: list[str] = []
    try:
        for package in resolved.values():
            for locale in package.values():
                for value in locale.values():
                    if isinstance(value, str) and value:
                        values.append(value)
                    if len(values) >= MAX_STRING_RESOURCES:
                        return ResourceTableFacts(
                            parser=parser,
                            values=tuple(values),
                            parsed=True,
                        )
    except Exception:  # noqa: BLE001 - the table parsed, the strings did not
        return ResourceTableFacts(
            parser=parser,
            values=(),
            parsed=True,
            error="the string resources could not be read",
        )
    return ResourceTableFacts(parser=parser, values=tuple(values), parsed=True)


def _safe_members(archive: zipfile.ZipFile) -> list[str]:
    """The XML members of the archive, in a deterministic order.

    The names are the ones the archive declares. A name that tries to
    escape the archive (``../``) is refused: the analyzer never writes a
    member to the file system, but a name that is refused is also never
    reported as analysed.
    """
    names: list[str] = []
    for info in archive.infolist():
        name = info.filename
        if info.is_dir():
            continue
        if not name.startswith(XML_DIRECTORY):
            continue
        if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
            continue
        names.append(name)
    names.sort()
    return names


def _read_member(archive: zipfile.ZipFile, name: str, budget: list[int]) -> bytes | None:
    """Read one member, respecting the bounds."""
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_MEMBER_BYTES:
        return None
    if budget[0] - info.file_size < 0:
        return None
    try:
        with archive.open(info) as handle:
            data = handle.read(MAX_MEMBER_BYTES + 1)
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None
    if len(data) > MAX_MEMBER_BYTES:
        return None
    budget[0] -= len(data)
    return data


def _decode_xml(data: bytes) -> Any:
    """Decode a compiled or a plain XML document.

    The compiled Android XML is decoded with the verified parser; a plain
    XML document is parsed with the standard library. Both paths refuse
    external entities.
    """
    from androguard.core.bytecodes.axml import AXMLPrinter

    try:
        printer = AXMLPrinter(data)
        if printer.is_valid():
            root = printer.get_xml_obj()
            if root is not None:
                return root
    except Exception:  # noqa: BLE001 - a member that cannot be decoded is recorded
        pass

    import xml.etree.ElementTree as ElementTree

    try:
        parser = ElementTree.XMLParser()
        parser.parser.DefaultHandlerExpand = None  # type: ignore[attr-defined]
    except AttributeError:
        parser = ElementTree.XMLParser()
    try:
        return ElementTree.fromstring(data.decode("utf-8", errors="replace"), parser=parser)
    except Exception:  # noqa: BLE001 - a member that cannot be decoded is recorded
        return None


def _bool_attribute(element: Any, name: str) -> bool | None:
    """Read a boolean attribute of an XML element."""
    raw = element.get(name)
    if raw is None:
        return None
    lowered = str(raw).strip().lower()
    if lowered in ("true", "1"):
        return True
    if lowered in ("false", "0"):
        return False
    return None


def _read_network_security_config(
    root: Any,
    *,
    member: str,
) -> NetworkSecurityConfigFacts:
    """Read the facts of a network security configuration."""
    if root is None:
        return NetworkSecurityConfigFacts(
            parsed=False,
            error="the network security configuration could not be decoded",
            member=member,
        )

    base_cleartext: bool | None = None
    cleartext_domains: list[str] = []
    user_trusted = False
    trust_sources: list[str] = []

    for element in root:
        tag = element.tag
        if not isinstance(tag, str):
            continue
        short = tag.rsplit("}", 1)[-1]
        if short == "base-config":
            value = _bool_attribute(element, "cleartextTrafficPermitted")
            if value is not None:
                base_cleartext = value
            trust_sources.extend(_trust_sources(element))
        elif short == "domain-config":
            value = _bool_attribute(element, "cleartextTrafficPermitted")
            for child in element:
                child_tag = child.tag
                if not isinstance(child_tag, str):
                    continue
                if child_tag.rsplit("}", 1)[-1] == "domain":
                    name = child.get("name") or child.text
                    if name:
                        cleartext_domains.append(str(name))
            trust_sources.extend(_trust_sources(element))
        elif short == "debug-overrides":
            # The platform applies a debug-overrides element only to a
            # debuggable build, so it is reported separately and does not
            # change the trust anchors of the release configuration.
            continue
        trust_sources.extend(_trust_sources(element))

    user_trusted = "user" in trust_sources
    return NetworkSecurityConfigFacts(
        parsed=True,
        error=None,
        member=member,
        base_cleartext_permitted=base_cleartext,
        cleartext_domains=tuple(sorted(set(cleartext_domains))),
        user_certificates_trusted=user_trusted,
        trust_anchor_sources=tuple(sorted(set(trust_sources))),
    )


def _trust_sources(element: Any) -> list[str]:
    """The certificate sources of the trust anchors of an element."""
    sources: list[str] = []
    for child in element:
        tag = child.tag
        if not isinstance(tag, str):
            continue
        if tag.rsplit("}", 1)[-1] != "trust-anchors":
            continue
        for anchor in child:
            anchor_tag = anchor.tag
            if not isinstance(anchor_tag, str):
                continue
            if anchor_tag.rsplit("}", 1)[-1] != "certificates":
                continue
            source = anchor.get("src")
            if source:
                sources.append(str(source))
    return sources


def _existing_member(archive: zipfile.ZipFile, candidate: str) -> str | None:
    """The candidate member, when the archive really contains it."""
    try:
        archive.getinfo(candidate)
    except KeyError:
        return None
    return candidate


def _xml_candidate(value: str) -> str | None:
    """Map a resource-table value to an XML member under ``res/xml``."""
    name = value.strip()
    if not name:
        return None
    if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
        return None
    if name.startswith(XML_DIRECTORY):
        return name if name.endswith(".xml") else f"{name}.xml"
    if name.startswith("res/xml-") and name.endswith(".xml"):
        return name
    if name.startswith("res/"):
        # An XML resource outside res/xml is not a network security
        # configuration. Refuse it rather than reading an unrelated member.
        return None
    if name.endswith(".xml"):
        return f"{XML_DIRECTORY}{Path(name).name}"
    return f"{XML_DIRECTORY}{name}.xml"


def _resolve_numeric_reference(
    archive: zipfile.ZipFile,
    body: str,
    resource_table: ResourceTableFacts,
) -> str | None:
    """Resolve a numeric resource reference through ``resources.arsc``."""
    match = _NUMERIC_REFERENCE.match(body)
    if match is None or resource_table.parser is None:
        return None
    try:
        resource_id = int(match.group(1), 16)
        configurations = resource_table.parser.get_res_configs(resource_id)
    except Exception:  # noqa: BLE001 - an unreadable reference stays unresolved
        return None

    for item in configurations or ():
        try:
            _, entry = item
            if entry.is_complex():
                continue
            value = entry.get_value()
        except Exception:  # noqa: BLE001 - one bad entry does not hide another
            continue
        if not isinstance(value, str):
            continue
        candidate = _xml_candidate(value)
        if candidate is None:
            continue
        resolved = _existing_member(archive, candidate)
        if resolved is not None:
            return resolved
    return None


def _resolve_declared_member(
    archive: zipfile.ZipFile,
    reference: str | None,
    resource_table: ResourceTableFacts,
) -> str | None:
    """Resolve the member a manifest reference points at.

    A name reference (``@xml/network_security_config``) is resolved by name,
    because that is how the member is stored in the archive. A numeric
    reference (``@7F130000``) is resolved through the resource table: the
    table maps the resource id to its value, and the value names the XML
    member. A reference that cannot be resolved stays unresolved instead
    of being guessed.
    """
    if not reference or not reference.startswith("@"):
        return None
    body = reference[1:]
    if "/" in body:
        kind, _, name = body.partition("/")
        if kind != "xml" or not name:
            return None
        return _existing_member(archive, f"{XML_DIRECTORY}{name}.xml")
    return _resolve_numeric_reference(archive, body, resource_table)


def analyse_resources(
    archive: zipfile.ZipFile,
    *,
    network_security_config_reference: str | None = None,
    target_sdk: int | None = None,
    resource_table: ResourceTableFacts | None = None,
) -> ResourceFacts:
    """Analyse the resources of an archive."""
    budget = [MAX_TOTAL_BYTES]
    errors: list[str] = []
    xml_members: list[str] = []
    parsed_members: dict[str, Any] = {}

    if resource_table is None:
        resource_table = read_resource_table(archive)
    if (
        "resources.arsc" in archive.namelist()
        and not resource_table.parsed
        and resource_table.error
    ):
        errors.append(resource_table.error)

    names = _safe_members(archive)
    for name in names[:MAX_XML_MEMBERS]:
        data = _read_member(archive, name, budget)
        if data is None:
            errors.append(f"the resource {name} was not read: it is missing or too large")
            continue
        root = _decode_xml(data)
        if root is None:
            errors.append(f"the resource {name} could not be decoded")
            continue
        xml_members.append(name)
        parsed_members[name] = root
    if len(names) > MAX_XML_MEMBERS:
        errors.append(
            f"only the first {MAX_XML_MEMBERS} of the {len(names)} XML resources were read"
        )

    nsc = NetworkSecurityConfigFacts(
        parsed=False,
        error="the application does not declare a network security configuration",
    )

    declared = _resolve_declared_member(
        archive,
        network_security_config_reference,
        resource_table,
    )
    candidate: str | None = declared
    if candidate is None and network_security_config_reference:
        if (
            network_security_config_reference.startswith("@")
            and "/" in (network_security_config_reference[1:])
        ):
            kind = network_security_config_reference[1:].partition("/")[0]
            if kind != "xml":
                errors.append(
                    "the declared network security configuration reference points at a "
                    f"resource of the type {kind!r}, which this analyzer does not read"
                )
            else:
                errors.append(
                    "the declared network security configuration could not be resolved to a "
                    "member of the archive"
                )
        else:
            errors.append(
                "the declared network security configuration reference could not be resolved "
                "to a member of the archive"
            )

    if candidate is None:
        for name in xml_members:
            root = parsed_members[name]
            tag = getattr(root, "tag", "")
            if isinstance(tag, str) and tag.rsplit("}", 1)[-1] == NETWORK_SECURITY_CONFIG_ROOT:
                candidate = name
                break

    if candidate is not None and candidate in parsed_members:
        nsc = _read_network_security_config(parsed_members[candidate], member=candidate)
    elif candidate is not None:
        nsc = NetworkSecurityConfigFacts(
            parsed=False,
            error=("the declared network security configuration could not be read or decoded"),
            member=candidate,
        )
    elif network_security_config_reference:
        nsc = NetworkSecurityConfigFacts(
            parsed=False,
            error="the declared network security configuration could not be read",
            member=None,
        )

    if nsc.parsed and not nsc.user_certificates_trusted:
        # The platform trusts user-installed certificate authorities by
        # default only for applications that target API level 23 or lower.
        if default_user_certificates_trusted(target_sdk):
            nsc = NetworkSecurityConfigFacts(
                parsed=nsc.parsed,
                error=nsc.error,
                member=nsc.member,
                base_cleartext_permitted=nsc.base_cleartext_permitted,
                cleartext_domains=nsc.cleartext_domains,
                user_certificates_trusted=True,
                trust_anchor_sources=nsc.trust_anchor_sources,
            )

    return ResourceFacts(
        resource_table_present="resources.arsc" in archive.namelist(),
        resource_table_parsed=resource_table.parsed,
        resource_table_error=resource_table.error,
        string_resource_count=len(resource_table.values),
        xml_members=tuple(xml_members),
        xml_errors=tuple(errors),
        network_security_config=nsc,
    )


def read_string_resources(archive: zipfile.ZipFile) -> list[str]:
    """Read the string resources of the resource table.

    The resource table is read with the verified parser. An artifact without
    a resource table simply has no string resources.
    """
    return list(read_resource_table(archive).values)


def as_dict(facts: ResourceFacts) -> dict[str, Any]:
    """A JSON-serialisable representation of the resource facts."""
    nsc = facts.network_security_config
    return {
        "resource_table_present": facts.resource_table_present,
        "resource_table_parsed": facts.resource_table_parsed,
        "resource_table_error": facts.resource_table_error,
        "string_resource_count": facts.string_resource_count,
        "xml_members": list(facts.xml_members),
        "xml_errors": list(facts.xml_errors),
        "network_security_config": {
            "parsed": nsc.parsed,
            "error": nsc.error,
            "member": nsc.member,
            "base_cleartext_permitted": nsc.base_cleartext_permitted,
            "cleartext_domains": list(nsc.cleartext_domains),
            "user_certificates_trusted": nsc.user_certificates_trusted,
            "trust_anchor_sources": list(nsc.trust_anchor_sources),
            "errors": list(nsc.errors),
        },
    }


def member_of(path: str) -> str:
    """The archive member a path belongs to."""
    return str(Path(path))


__all__ = [
    "MAX_MEMBER_BYTES",
    "MAX_STRING_RESOURCES",
    "MAX_TOTAL_BYTES",
    "MAX_XML_MEMBERS",
    "NETWORK_SECURITY_CONFIG_ROOT",
    "XML_DIRECTORY",
    "ResourceTableFacts",
    "analyse_resources",
    "as_dict",
    "read_resource_table",
    "read_string_resources",
]
