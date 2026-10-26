"""The certificate evidence runner program (Phase 06).

The worker never analyses an artifact inside its own process: a parser bug in
a hostile APK must not be able to take the worker down. This program is the
separate process that reads the signing certificates of an Android package.

It has two independent sources of evidence:

* ``apksigner`` when the image provides it (Android build-tools), and
* a bounded pure-Python parser for the v1 (JAR) signature files and the
  v2/v3/v3.1 APK Signing Block.

The fallback parser does not *verify* the signatures: it reads the
certificates that are present and records that it did not verify them. That
distinction is part of the evidence. A certificate in the signing block proves
the package carries it; it does not by itself prove that the archive passed a
signature check.

Usage::

    python -m droidtrace.engines.programs.certificate_runner <input> [--output <file>]

The report is the format ``droidtrace.certificate.report/1.0``. The exit code
is 0 when the package was read (even when it carries no signer at all) and
non-zero when the input could not be read as a ZIP archive.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ElementTree
import zipfile
from pathlib import Path
from typing import Any

REPORT_FORMAT = "droidtrace.certificate.report/1.0"
REPORT_SCHEMA_VERSION = "1.0"
ENGINE_NAME = "certificates"
ENGINE_VERSION = "1.0.0"

#: The ID of the v2 APK Signing Block scheme.
APK_SIGNATURE_SCHEME_V2 = 0x7109871A
#: The ID of the v3 APK Signing Block scheme.
APK_SIGNATURE_SCHEME_V3 = 0xF05368C0
#: The ID of the v3.1 APK Signing Block scheme.
APK_SIGNATURE_SCHEME_V31 = 0x1B93AD61
#: The magic at the end of the APK Signing Block.
APK_SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"

#: The maximum size of a network security config the runner reads.
MAX_NSC_BYTES = 1024 * 1024

#: The maximum number of signers and archive members reported.
MAX_SIGNERS = 64
MAX_ZIP_MEMBERS = 100_000


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_length_prefixed(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read one uint32-length-prefixed slice, refusing an out-of-bounds read."""
    if offset + 4 > len(data):
        raise ValueError("truncated length prefix")
    length = int.from_bytes(data[offset : offset + 4], "little")
    start = offset + 4
    end = start + length
    if end > len(data):
        raise ValueError("length prefix exceeds the available bytes")
    return data[start:end], end


def _read_uint64(data: bytes, offset: int) -> int:
    if offset + 8 > len(data):
        raise ValueError("truncated uint64")
    return int.from_bytes(data[offset : offset + 8], "little")


def _read_uint32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated uint32")
    return int.from_bytes(data[offset : offset + 4], "little"), offset + 4


def _certificate_fields(der: bytes) -> dict[str, Any]:
    """Read the subject, issuer and validity of a DER certificate.

    ``asn1crypto`` is a dependency of Androguard and is already present in the
    worker image. When it cannot parse a certificate, the digest is still a
    real digest of the DER bytes; the descriptive fields stay absent rather
    than being guessed.
    """
    fields: dict[str, Any] = {}
    try:
        from asn1crypto import x509  # type: ignore[import-untyped]

        certificate = x509.Certificate.load(der)
        fields["subject"] = certificate.subject.human_friendly
        fields["issuer"] = certificate.issuer.human_friendly
        fields["serial_number"] = format(certificate.serial_number, "x")
        validity = certificate["tbs_certificate"]["validity"]
        fields["not_before"] = validity["not_before"].native.isoformat()
        fields["not_after"] = validity["not_after"].native.isoformat()
        fields["signature_algorithm"] = certificate["signature_algorithm"]["algorithm"].dotted
    except Exception:  # noqa: BLE001 - an unreadable certificate is described as such
        fields["certificate_fields_parsed"] = False
        return fields
    fields["certificate_fields_parsed"] = True
    return fields


def _v1_certificates(zf: zipfile.ZipFile) -> tuple[list[dict[str, Any]], list[str]]:
    """Read the v1 (JAR) signature certificates from ``META-INF``."""
    signers: list[dict[str, Any]] = []
    problems: list[str] = []
    names = [name for name in zf.namelist() if name.upper().startswith("META-INF/")]
    for name in names:
        upper = name.upper()
        if not upper.endswith((".RSA", ".DSA", ".EC")):
            continue
        try:
            payload = zf.read(name)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            problems.append(f"the v1 signature file {name} could not be read: {exc}")
            continue
        certificates: list[bytes] = []
        try:
            from asn1crypto import cms  # type: ignore[import-untyped]

            content_info = cms.ContentInfo.load(payload)
            certificates = [
                choice.chosen.dump()
                for choice in content_info["content"]["certificates"]
                if choice.name == "certificate"
            ]
        except Exception as exc:  # noqa: BLE001 - recorded, not hidden
            problems.append(f"the v1 signature file {name} could not be parsed as PKCS#7: {exc}")
        for der in certificates:
            signers.append(
                {
                    "sha256": _sha256(der),
                    "der_size": len(der),
                    "sources": ["v1"],
                    **_certificate_fields(der),
                }
            )
    return signers, problems


def _find_eocd(raw: bytes) -> int:
    start = max(0, len(raw) - 65_557)
    return raw.rfind(b"PK\x05\x06", start)


def _signing_block_pairs(raw: bytes) -> dict[int, bytes]:
    """Read the ID-value pairs of the APK Signing Block, when there is one."""
    eocd = _find_eocd(raw)
    if eocd < 0 or eocd + 22 > len(raw):
        return {}
    cd_offset = int.from_bytes(raw[eocd + 16 : eocd + 20], "little")
    if cd_offset < 32 or cd_offset > len(raw):
        return {}
    footer = raw[cd_offset - 24 : cd_offset]
    if len(footer) != 24 or footer[8:24] != APK_SIGNING_BLOCK_MAGIC:
        return {}
    size = _read_uint64(footer, 0)
    block_start = cd_offset - (size + 8)
    if block_start < 0:
        return {}
    block = raw[block_start:cd_offset]
    if len(block) != size + 8 or _read_uint64(block, 0) != size:
        return {}
    pairs: dict[int, bytes] = {}
    # The pairs occupy everything between the two size fields.
    offset = 8
    pairs_end = len(block) - 24
    while offset < pairs_end:
        pair_length = _read_uint64(block, offset)
        offset += 8
        if pair_length < 4 or offset + pair_length > pairs_end:
            raise ValueError("the APK Signing Block has a malformed pair")
        pair_id, value_offset = _read_uint32(block, offset)
        pairs[pair_id] = block[value_offset : offset + pair_length]
        offset += pair_length
    return pairs


def _v2_certificates(value: bytes) -> list[bytes]:
    """The certificates of a v2 scheme value."""
    signers_blob, _ = _read_length_prefixed(value, 0)
    certificates: list[bytes] = []
    offset = 0
    while offset < len(signers_blob):
        signer, offset = _read_length_prefixed(signers_blob, offset)
        signed_data, _ = _read_length_prefixed(signer, 0)
        _digests, signed_offset = _read_length_prefixed(signed_data, 0)
        certificates_blob, _ = _read_length_prefixed(signed_data, signed_offset)
        certificate_offset = 0
        while certificate_offset < len(certificates_blob):
            der, certificate_offset = _read_length_prefixed(certificates_blob, certificate_offset)
            certificates.append(der)
    return certificates


def _v3_certificates(value: bytes, *, skip_sdk: bool) -> list[bytes]:
    """The certificates of a v3/v3.1 scheme value.

    The v3 signer carries the SDK range outside the signed data. The parser
    accepts both layouts because a malformed package must produce a recorded
    parse failure, not a crash.
    """
    signers_blob, _ = _read_length_prefixed(value, 0)
    certificates: list[bytes] = []
    offset = 0
    while offset < len(signers_blob):
        signer, offset = _read_length_prefixed(signers_blob, offset)
        signed_data, signer_offset = _read_length_prefixed(signer, 0)
        if skip_sdk:
            signed_data = signed_data[8:] if len(signed_data) >= 8 else b""
        try:
            _digests, signed_offset = _read_length_prefixed(signed_data, 0)
            certificates_blob, _ = _read_length_prefixed(signed_data, signed_offset)
        except ValueError:
            # Some v3 layouts carry the SDK range inside the signed data.
            _min_sdk, signed_offset = _read_uint32(signed_data, 0)
            _max_sdk, signed_offset = _read_uint32(signed_data, signed_offset)
            _digests, signed_offset = _read_length_prefixed(signed_data, signed_offset)
            certificates_blob, _ = _read_length_prefixed(signed_data, signed_offset)
        certificate_offset = 0
        while certificate_offset < len(certificates_blob):
            der, certificate_offset = _read_length_prefixed(certificates_blob, certificate_offset)
            certificates.append(der)
    return certificates


def _signing_block_certificates(
    raw: bytes,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Read the certificates of the APK Signing Block and the schemes seen."""
    signers: list[dict[str, Any]] = []
    problems: list[str] = []
    schemes: list[str] = []
    try:
        pairs = _signing_block_pairs(raw)
    except ValueError as exc:
        return [], [f"the APK Signing Block could not be parsed: {exc}"], schemes
    if not pairs:
        return [], problems, schemes

    for scheme_id, scheme_name, parser in (
        (APK_SIGNATURE_SCHEME_V2, "v2", lambda value: _v2_certificates(value)),
        (APK_SIGNATURE_SCHEME_V3, "v3", lambda value: _v3_certificates(value, skip_sdk=True)),
        (
            APK_SIGNATURE_SCHEME_V31,
            "v3.1",
            lambda value: _v3_certificates(value, skip_sdk=True),
        ),
    ):
        value = pairs.get(scheme_id)
        if value is None:
            continue
        schemes.append(scheme_name)
        try:
            certificates = parser(value)
        except (ValueError, IndexError, struct.error) as exc:
            problems.append(f"the {scheme_name} signing block could not be parsed: {exc}")
            continue
        for der in certificates:
            signers.append(
                {
                    "sha256": _sha256(der),
                    "der_size": len(der),
                    "sources": [scheme_name],
                    **_certificate_fields(der),
                }
            )
    return signers, problems, schemes


def _run_apksigner(apk_path: Path) -> tuple[list[dict[str, Any]], list[str], str | None]:
    """Use ``apksigner`` when the image provides it.

    Only ``--print-certs`` is used. It does not verify the archive, so the
    report records that the tool was consulted for certificate metadata and
    that verification is a separate claim.
    """
    executable = shutil.which("apksigner")
    if executable is None:
        return [], [], None
    try:
        completed = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        version = completed.stdout.strip() if completed.returncode == 0 else None
        completed = subprocess.run(
            [executable, "verify", "--print-certs", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], ["apksigner could not be executed"], None
    signers: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in completed.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Signer #"):
            if current is not None:
                signers.append(current)
            current = {"sources": ["apksigner"], "certificate_fields_parsed": True}
            continue
        if current is None or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key.endswith("certificate sha-256 digest"):
            current["sha256"] = value.lower()
        elif key.endswith("certificate dn"):
            current["subject"] = value
        elif key.endswith("certificate serial number"):
            current["serial_number"] = value
    if current is not None:
        signers.append(current)
    problems = [] if signers else ["apksigner printed no signer certificate"]
    return signers, problems, version


def _merge_signers(signers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate signers by certificate digest, merging their sources."""
    merged: dict[str, dict[str, Any]] = {}
    for signer in signers:
        digest = signer.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            continue
        if digest in merged:
            sources = merged[digest].setdefault("sources", [])
            for source in signer.get("sources", []):
                if source not in sources:
                    sources.append(source)
            for key, value in signer.items():
                if key not in merged[digest] or merged[digest][key] in (None, ""):
                    merged[digest][key] = value
        else:
            merged[digest] = dict(signer)
    return [merged[digest] for digest in sorted(merged)]


def _parse_nsc_xml(payload: bytes) -> dict[str, Any] | None:
    """Parse a plain-text or binary Android network security config."""
    text: str | None = None
    if b"<!DOCTYPE" in payload[:4096].upper() or b"<!ENTITY" in payload[:4096].upper():
        return None
    if payload.lstrip().startswith(b"<"):
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            return None
    else:
        try:
            from androguard.core.bytecodes.axml import AXMLPrinter

            text = AXMLPrinter(payload).get_xml().decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - the caller records the parse gap
            return None
    if not text:
        return None
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return None

    result: dict[str, Any] = {
        "trust_anchor_sources": [],
        "custom_trust_anchors": [],
        "debug_only_trust": False,
        "cleartext_traffic_permitted": False,
        "parsed": True,
    }
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        cleartext = element.get("cleartextTrafficPermitted")
        if cleartext is not None and cleartext.lower() == "true":
            result["cleartext_traffic_permitted"] = True
        if tag == "debug-overrides":
            result["debug_only_trust"] = True
        if tag == "certificates":
            source = element.get("src")
            if source:
                if source not in result["trust_anchor_sources"]:
                    result["trust_anchor_sources"].append(source)
                if source != "system" and source not in result["custom_trust_anchors"]:
                    result["custom_trust_anchors"].append(source)
    return result


def _network_security_config(
    zf: zipfile.ZipFile,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Read the network security config, if the package carries one."""
    problems: list[str] = []
    for info in zf.infolist():
        name = info.filename
        lower = name.lower()
        if not lower.endswith(".xml"):
            continue
        if "network_security" not in lower and not lower.endswith("res/xml/nsc.xml"):
            continue
        if info.file_size > MAX_NSC_BYTES:
            problems.append(f"the network security config {name} is larger than the bound")
            continue
        try:
            payload = zf.read(name)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            problems.append(f"the network security config {name} could not be read: {exc}")
            continue
        parsed = _parse_nsc_xml(payload)
        if parsed is None:
            problems.append(f"the network security config {name} could not be parsed")
            return None, problems
        return parsed, problems
    return None, problems


def analyse(apk_path: Path) -> dict[str, Any]:
    """Read the signing evidence of one Android package."""
    payload = apk_path.read_bytes()
    report: dict[str, Any] = {
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "report_format": REPORT_FORMAT,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": REPORT_SCHEMA_VERSION,
        "input_sha256": _sha256(payload),
        "input_size_bytes": len(payload),
        "input_readable": False,
        "complete": False,
        "signer_count": 0,
        "signers": [],
        "signature_schemes": [],
        "der_fingerprints": [],
        "trust_anchor_hints": [],
        "network_security_config": None,
        "verification": {
            "apksigner": False,
            "python_fallback": False,
            "signature_verified": False,
        },
        "limitations": [
            "A certificate read from the signing block proves the package carries it; "
            "it does not prove that the archive passed a signature verification.",
        ],
        "skipped_reasons": [],
    }

    try:
        zf = zipfile.ZipFile(str(apk_path), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        report["skipped_reasons"].append(f"the input is not a readable ZIP archive: {exc}")
        return report

    with zf:
        report["input_readable"] = True
        members = zf.infolist()
        if len(members) > MAX_ZIP_MEMBERS:
            report["skipped_reasons"].append(
                f"the archive has more than {MAX_ZIP_MEMBERS} members; "
                "the certificate scan was bounded"
            )
            members = members[:MAX_ZIP_MEMBERS]
        try:
            v1_signers, v1_problems = _v1_certificates(zf)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            v1_signers, v1_problems = [], [f"the v1 signature files could not be read: {exc}"]
        report["skipped_reasons"].extend(v1_problems)
        if v1_signers:
            report["signature_schemes"].append("v1")

        block_signers, block_problems, schemes = _signing_block_certificates(payload)
        report["skipped_reasons"].extend(block_problems)
        for scheme in schemes:
            if scheme not in report["signature_schemes"]:
                report["signature_schemes"].append(scheme)

        apksigner_signers, apksigner_problems, apksigner_version = _run_apksigner(apk_path)
        if apksigner_version:
            report["apksigner_version"] = apksigner_version
        report["verification"]["apksigner"] = bool(apksigner_signers)
        if apksigner_signers:
            report["verification"]["certificate_source"] = "apksigner"
        else:
            report["verification"]["python_fallback"] = True
            report["skipped_reasons"].extend(apksigner_problems)

        nsc, nsc_problems = _network_security_config(zf)
        report["network_security_config"] = nsc
        report["skipped_reasons"].extend(nsc_problems)

    signers = _merge_signers(v1_signers + block_signers + apksigner_signers)
    report["signers"] = signers[:MAX_SIGNERS]
    report["signer_count"] = len(report["signers"])
    report["der_fingerprints"] = [signer["sha256"] for signer in report["signers"]]

    hints: list[str] = []
    if report["signer_count"]:
        hints.append(f"{report['signer_count']} signer(s) detected")
    if report["der_fingerprints"]:
        hints.append(f"{len(report['der_fingerprints'])} DER fingerprint(s) captured")
    nsc = report["network_security_config"]
    if isinstance(nsc, dict):
        if nsc.get("custom_trust_anchors"):
            hints.append("custom trust-anchor configuration present")
        if nsc.get("debug_only_trust"):
            hints.append("debug-only trust enabled")
        if nsc.get("cleartext_traffic_permitted"):
            hints.append("cleartext traffic permitted")
    report["trust_anchor_hints"] = hints

    # A package with no signer is a complete observation (an unsigned package).
    # A package whose signing block or v1 signature file exists but could not
    # be read is not: "I could not read it" is not "there is nothing there".
    parse_failed = any(
        "signing block could not be parsed" in item or "v1 signature file" in item
        for item in report["skipped_reasons"]
    )
    report["complete"] = not parse_failed
    if parse_failed:
        report["skipped_reasons"].append(
            "the signing evidence is incomplete: a signature structure was present "
            "but could not be read"
        )
    return report


def write_report(report: dict[str, Any], output: Path | None) -> None:
    data = json.dumps(report, sort_keys=True, indent=2).encode("utf-8")
    if output is None:
        sys.stdout.buffer.write(data + b"\n")
    else:
        output.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    output: Path | None = None
    if "--output" in arguments:
        index = arguments.index("--output")
        try:
            output = Path(arguments[index + 1])
        except IndexError:
            print("--output requires a path", file=sys.stderr)
            return 2
        del arguments[index : index + 2]
    if len(arguments) != 1:
        print(
            "usage: certificate_runner <input> [--output <file>]",
            file=sys.stderr,
        )
        return 2
    input_path = Path(arguments[0])
    if not input_path.is_file():
        print(f"input is not a file: {input_path}", file=sys.stderr)
        return 2
    report = analyse(input_path)
    write_report(report, output)
    return 0 if report["input_readable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
