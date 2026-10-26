"""The SCA adapter (Phase 06).

Imports:
  - hashlib: SHA-256 digest for immutable report hashing

Tier A — Build-provenance-supported components:
  Process explicitly supplied dependency metadata (Gradle lockfiles, Maven metadata,
  version catalogs).  Distinguish declared vs resolved, direct vs transitive, and
  keep unknown versions as unknown.

Tier B — APK-inferred component identification:
  Detect third-party libraries from compiled Android artifacts using package/
  class namespace signatures, META-INF markers, known library fingerprints,
  and Kotlin metadata.  Confidence states: identified_exact, identified_likely,
  identified_ambiguous, version_unknown, not_detected, unsupported_analysis.

The raw report format is ``droidtrace.sca.report/1.0``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from droidtrace_evidence.capabilities import (
    AdapterCapabilities,
    InvocationMethod,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
)

from droidtrace.engines.base import EngineAdapter, RawOutput, UnsupportedInputError
from droidtrace.execution.supervisor import ExecutionRequest, ExecutionResult, ResourceLimits

#: The format of the native SCA report.
REPORT_FORMAT = "droidtrace.sca.report/1.0"


# ──────────────────────────────────────────────────────────────────────
# Tier A: Build-provenance-supported components
# ────────────────────────────────────────────────────────────────────

GradleLockfileComponent = dict[str, Any]
MavenMetadataComponent = dict[str, Any]
VersionCatalogComponent = dict[str, Any]


def _parse_gradle_lockfile(lockfile_path: Path) -> list[GradleLockfileComponent]:
    """Parse a Gradle lockfile (~/.gradle/caches/modules-2/modules-2.lockfile).

    A Gradle lockfile maps module coordinates to resolved versions.
    We extract: group, name, version, direct/transitive status, and PURL.

    Returns a list of component dicts with the fields documented in the
    Phase 06 plan's Tier A section.
    """
    result: list[GradleLockfileComponent] = []
    try:
        raw = lockfile_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result

    # The Gradle lockfile is a JSON map.  Entries have the form:
    # "org.apache.httpcomponents:httpcore": {"version": "4.4.15", "status": "direct"}
    # or
    # "com.google.guava:guava": {"version": "31.1-jre", "status": "transitive"}

    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        # Fall back to line-by-line regex parsing for non-JSON lockfiles
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            m = re.match(r"^\"?(\S+):(\S+)\"?\s*:\s*\"?version\"?\s*:\s*\"?([^\"]+)\"?", line)
            if m:
                group, name, version = m.group(1), m.group(2), m.group(3)
                purl = f"pkg:maven/{group}/{name}@{version}"
                result.append(
                    {
                        "group": group,
                        "name": name,
                        "version": version,
                        "status": "direct",  # lockfile entries are usually direct
                        "purl": purl,
                        "identification_method": "gradle_lockfile",
                        "confidence": "identified_exact"
                        if version != "unknown"
                        else "version_unknown",
                    }
                )
        return result

    # JSON-parsed lockfile
    for key, value in data.items():
        key = str(key).strip()
        if not key or key.startswith("_"):
            continue
        value = dict(value) if isinstance(value, dict) else {}

        # Parse "group:name" key
        if ":" in key:
            last_colon = key.rfind(":")
            group = key[:last_colon]
            name = key[last_colon + 1 :]
        else:
            # Single-coordinate entry; treat as name only
            group = ""
            name = key

        version = value.get("version", "")
        status = value.get("status", "direct")  # "direct" or "transitive"

        if not version:
            continue  # skip entries without version

        purl = f"pkg:maven/{group}/{name}@{version}"

        result.append(
            {
                "group": group,
                "name": name,
                "version": version,
                "status": status,  # "direct" or "transitive"
                "purl": purl,
                "identification_method": "gradle_lockfile",
                "confidence": "identified_exact" if version else "version_unknown",
            }
        )

    return result


def _parse_maven_metadata(metadata_path: Path) -> list[MavenMetadataComponent]:
    """Parse Maven metadata (Maven-metadata.xml) for a artifact.

    Maven metadata contains the latest integration time and version release
    information.  We extract: groupId, artifactId, latest version, and all
    recorded versions with their release timestamps.

    Returns a list of component dicts.
    """
    result: list[MavenMetadataComponent] = []
    try:
        raw = metadata_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result

    # Maven metadata XML structure:
    # <metadata>
    #   <groupId>...</groupId>
    #   <artifactId>...</artifactId>
    #   <versioning>
    #     <latest>...</latest>
    #     <release>...</release>
    #     <versions>
    #       <version>...</version>+
    #       ...
    #     </versions>
    #     <lastUpdated>timestamp</lastUpdated>
    #   </versioning>
    # </metadata>

    # Extract latest version
    latest_m = re.search(r"<latest>([^<]+)</latest>", raw)
    # Extract release version
    release_m = re.search(r"<release>([^<]+)</release>", raw)
    # Extract all recorded versions
    all_versions = re.findall(r"<version>([^<]+)</version>", raw)
    # Extract last updated timestamp
    last_updated_m = re.search(r"<lastUpdated>([^<]+)</lastUpdated>", raw)

    if not latest_m and not release_m:
        return result

    latest = latest_m.group(1).strip() if latest_m else None
    release = release_m.group(1).strip() if release_m else None

    # Determine identification confidence
    if latest:
        confidence = "identified_exact"
        version_status = latest
    elif release:
        confidence = "identified_likely"
        version_status = release
    else:
        confidence = "version_unknown"
        version_status = None

    # Build PURL — we cannot reliably extract groupId/artifactId from the
    # metadata filename alone without additional context, so PURL is unavailable.
    purl = None

    result.append(
        {
            "group": None,
            "name": None,
            "version": version_status,
            "status": "declared",  # Maven metadata is always "declared"
            "purl": purl,
            "identification_method": "maven_metadata",
            "confidence": confidence,
            "latest_version": latest,
            "release_version": release,
            "all_recorded_versions": all_versions,
            "last_updated": last_updated_m.group(1).strip() if last_updated_m else None,
        }
    )

    return result


def _parse_version_catalog(catalog_path: Path) -> list[VersionCatalogComponent]:
    """Parse a Gradle version catalogue (libs.versions.toml).

    Version catalogs declare versions and optionally resolves them, but do
    not prove resolution.  We extract: group, name, version, and whether the
    version is strictly declared.

    For the standard ``libs.versions.toml`` format, keys have the form
    ``group:name`` and values are version strings, e.g.::

        [libraries]
        com.google.guava:guava = "31.0-jre"

    The catalogue is a *declaration* of versions, not proof of resolution:
    the resolved version may differ depending on build configuration.

    Returns a list of component dicts.
    """
    result: list[VersionCatalogComponent] = []
    try:
        raw = catalog_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result

    # Handle the standard TOML format: ``key = "version"`` under `[libraries]`
    # The key is ``group:name`` (e.g. ``com.google.guava:guava``).
    # Also handle the newer flat format: ``[libraries."group:name"]``

    # Strategy 1: Match ``group:name = "version`` lines under [libraries]
    entries = re.findall(
        r'^((?:[a-zA-Z0-9_.-]+):([a-zA-Z0-9_.-]+))\s*=\s*"([^"]+)"',
        raw,
        re.MULTILINE,
    )

    if entries:
        for group, name, version in entries:
            purl = f"pkg:maven/{group}/{name}@{version}"
            result.append(
                {
                    "group": group,
                    "name": name,
                    "version": version,
                    "status": "declared",  # version catalogues are declarations
                    "purl": purl,
                    "identification_method": "version_catalogue",
                    "confidence": "identified_exact" if version else "version_unknown",
                }
            )
        return result

    # Strategy 2: Match the newer flat TOML format [[libraries."group:name"]]
    flat_m = re.findall(r'^\s*\[libraries\."([^"]+)"\]\s*$', raw, re.MULTILINE)

    for lib_path in flat_m:
        # lib_path is like "org:httpclient" or "com.google.guava:guava"
        if ":" in lib_path:
            last_colon = lib_path.rfind(":")
            group = lib_path[:last_colon]
            name = lib_path[last_colon + 1 :]
        else:
            group = ""
            name = lib_path

        # Version would be on the following line(s); for simplicity, mark
        # as declared but version-unknown since the catalogue only maps names.
        result.append(
            {
                "group": group,
                "name": name,
                "version": None,  # Version declared elsewhere; catalogue only maps names
                "status": "declared",  # Version catalogues are declarations, not resolutions
                "purl": None,  # PURL requires resolved version
                "identification_method": "version_catalogue",
                "confidence": "version_unknown",  # Catalogues declare, never resolve
            }
        )

    return result


def _build_sbom_tier_a(components: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the Tier A portion of the SBOM from build-provenance components.

    Only components with evidence supporting an exact or high-confidence
    version are included.  Unknown-version components are annotated but
    not presented as resolved dependencies.
    """
    exact_components = []
    uncertain_components = []

    for comp in components:
        confidence = comp.get("confidence", "version_unknown")
        version = comp.get("version")

        if confidence in ("identified_exact", "identified_likely") and version:
            exact_components.append(comp)
        else:
            # Annotate uncertain components without presenting as resolved
            comp_copy = dict(comp)
            comp_copy["_uncertain"] = True
            uncertain_components.append(comp_copy)

    return {
        "tier": "A",
        "components": exact_components,
        "uncertain_components": uncertain_components,
        "note": (
            "Tier A components have build-provenance evidence supporting "
            "their identification.  Unknown versions remain unknown; no "
            "placeholder versions are invented."
        ),
    }


# ──────────────────────────────────────────────────────────────────────
# Tier B: APK-inferred component identification
# ────────────────────────────────────────────────────────────────────

# Known library fingerprints mapped by structural signatures.
# These are populated from curated datasets (e.g., Exodus-core-style)
# after license review.  Currently empty — the adapter reports
# ``identified_ambiguous`` / ``version_unknown`` for any matches
# until a licensed dataset is integrated.
KNOWN_LIBRARY_FINGERPRINTS: dict[tuple[str, str, str], str] = {}


#: Known third-party namespace families, longest prefix first so that
#: ``com.google.android.gms`` is not swallowed by ``com.google.android``.
#:
#: ``group`` and ``name`` identify the *family* the class namespace belongs
#: to. It is deliberately not presented as a resolved Maven coordinate: the
#: APK does not carry the artifact version, and inventing one would be worse
#: than reporting the family with ``version_state=version_unknown``.
_KNOWN_LIBRARY_FAMILIES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "com.google.android.gms",
        "com.google.android.gms",
        "play-services",
        "play_services",
        "identified_likely",
    ),
    ("com.squareup.okhttp", "com.squareup.okhttp3", "okhttp", "okhttp", "identified_likely"),
    (
        "com.squareup.retrofit",
        "com.squareup.retrofit2",
        "retrofit",
        "retrofit",
        "identified_likely",
    ),
    ("com.squareup.picasso", "com.squareup.picasso", "picasso", "picasso", "identified_likely"),
    (
        "com.google.android",
        "com.google.android",
        "google-android-libraries",
        "google_libs",
        "identified_ambiguous",
    ),
    (
        "com.facebook.fbui",
        "com.facebook.fbui",
        "facebook-ui",
        "facebook_ui",
        "identified_ambiguous",
    ),
    (
        "com.exoduspackage",
        "com.exoduspackage",
        "exodus-tracker",
        "exodus_tracker",
        "identified_ambiguous",
    ),
    ("androidx.", "androidx", "androidx-libraries", "androidx", "identified_likely"),
)


def _class_names(dex_bytes: bytes) -> list[str]:
    """Read the class descriptors from a DEX byte string.

    The DEX string pool is encoded as modified UTF-8, so the descriptors are
    readable without decoding the whole instruction stream. This is a
    signature scan, not a DEX parser: it never executes or decompiles code.
    """
    try:
        text = dex_bytes.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - a decode failure is an empty scan, not a crash
        return []
    # A DEX type descriptor separates packages with '/', while the known
    # library families are written as dotted Java names.
    return [
        match.replace("/", ".").rstrip(";> ")
        for match in re.findall(r"L([A-Za-z_][A-Za-z0-9_/.>;-]*)", text)
    ]


def _identify_from_dex_bytes(dex_bytes: bytes) -> list[dict[str, Any]]:
    """Identify third-party library families from one DEX byte string (Tier B)."""
    families: dict[str, dict[str, Any]] = {}
    examples: dict[str, list[str]] = {}
    for clean in _class_names(dex_bytes):
        if clean.startswith(("java.", "javax.", "android.system", "android.", "com.android.")):
            continue
        match: tuple[str, str, str, str] | None = None
        for prefix, group, name, label, confidence in _KNOWN_LIBRARY_FAMILIES:
            if clean.startswith(prefix):
                match = (group, name, label, confidence)
                break
        if match is None:
            continue
        group, name, label, confidence = match
        key = f"{group}:{name}"
        families.setdefault(
            key,
            {
                "group": group,
                "name": name,
                "version": None,
                "version_state": "version_unknown",
                "library_name": name,
                "confidence": confidence,
                "identification_method": "dex_signature",
                "evidence": f"DEX class names matching the {label} namespace",
                "framework_prefix": label,
            },
        )
        bucket = examples.setdefault(key, [])
        if len(bucket) < 5 and clean not in bucket:
            bucket.append(clean)
    result: list[dict[str, Any]] = []
    for key, identification in sorted(families.items()):
        identification["example_classes"] = examples.get(key, [])
        result.append(identification)
    return result


def _identify_from_dex_signatures(dex_path: Path) -> list[dict[str, Any]]:
    """Identify third-party library families from a standalone DEX file."""
    try:
        raw = dex_path.read_bytes()
    except OSError:
        return []
    return _identify_from_dex_bytes(raw)


def _identify_from_apk(apk_path: Path) -> tuple[list[dict[str, Any]], list[str], int]:
    """Identify library families from every ``classes*.dex`` member of an APK.

    Returns the identifications, the members that could not be read and the
    number of DEX members scanned. An APK with no DEX member is a complete
    scan with no identification, not a scan that failed.
    """
    import zipfile

    merged: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    dex_count = 0
    try:
        with zipfile.ZipFile(str(apk_path), "r") as archive:
            for info in archive.infolist():
                name = info.filename
                if not (name.startswith("classes") and name.endswith(".dex")):
                    continue
                dex_count += 1
                try:
                    payload = archive.read(name)
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    problems.append(f"the DEX member {name} could not be read: {exc}")
                    continue
                for identification in _identify_from_dex_bytes(payload):
                    key = f"{identification['group']}:{identification['name']}"
                    if key not in merged:
                        merged[key] = identification
                        continue
                    existing = merged[key]
                    for example in identification.get("example_classes", []):
                        bucket = existing.setdefault("example_classes", [])
                        if len(bucket) < 5 and example not in bucket:
                            bucket.append(example)
    except (OSError, zipfile.BadZipFile) as exc:
        problems.append(f"the APK could not be read as a ZIP archive: {exc}")
    return [merged[key] for key in sorted(merged)], problems, dex_count


def _build_sbom_tier_b(identifications: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the Tier B portion of the SBOM from APK-inferred components.

    Only confident identities are included; uncertain ones are explicitly
    caveated.  No guessed versions are presented.
    """
    confident: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    for ident in identifications:
        confidence = ident.get("confidence", "not_detected")
        if confidence in ("identified_exact", "identified_likely"):
            confident.append(ident)
        else:
            # Explicitly caveat uncertain identities
            ident_copy = dict(ident)
            caveat_prefix = ""
            if confidence == "identified_ambiguous":
                caveat_prefix = "(ambiguous prefix match — may be unrelated library) "
            elif confidence == "version_unknown":
                caveat_prefix = "(version unknown — no guessed version presented) "
            else:
                caveat_prefix = "(low-confidence identification) "
            ident_copy["_caveat"] = caveat_prefix + ident.get("evidence", "no evidence")
            uncertain.append(ident_copy)

    return {
        "tier": "B",
        "components": confident,
        "uncertain_identifications": uncertain,
        "note": (
            "Tier B components are inferred from compiled Android artifacts. "
            "Confidence states reflect the strength of the structural signature. "
            "Unknown versions remain unknown; no guessed versions are presented. "
            "Obfuscation (R8/ProGuard), repackaging, shaded classes, and relocated "
            "packages may prevent identification.  Library signatures do not prove "
            "reachability or runtime data collection."
        ),
    }


# ──────────────────────────────────────────────────────────────────────
# SCA Adapter class
# ──────────────────────────────────────────────────────────────────────


class ScaAdapter(EngineAdapter):
    """Runs static component analysis over an APK and supplied build metadata.

    Supports two distinct SCA modes as documented in the Phase 06 plan:

    Tier A — Build-provenance-supported components:
      Process explicitly supplied dependency metadata (Gradle lockfiles, Maven
      metadata, version catalogs).  Declared vs resolved status is preserved.
      Unknown versions remain unknown.  No placeholder versions are presented.

    Tier B — APK-inferred component identification:
      Detect third-party libraries from compiled DEX/META-INF data.  Confidence
      states are explicitly documented.  No version is guessed.  Structural
      signatures do not prove reachability or runtime use.

    The adapter never fabricates dependency versions or presents inferred
    components as build-provenanced dependencies.
    """

    name = "sca"
    adapter_version = "1.0.0"

    def __init__(self, *, version: str = "1.0") -> None:
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk", "gradle_lockfile", "maven_metadata", "version_catalogue"),
            supported_operations=(
                "sca.tier_a_build_provenance",
                "sca.tier_b_apk_inferred",
            ),
            unsupported_operations=(
                "behavioural_analysis",
                "decompilation",
                "runtime_analysis",
                "vulnerability_matching",  # separate service
            ),
            invocation=InvocationSpec(
                # The SCA tiers are pure-Python parsers imported into the
                # worker process; there is no external program to start.
                method=InvocationMethod.LIBRARY,
                executable=None,
                argument_template=(),
                environment={},
                in_process=True,
            ),
            tool_version_discovery=("pure-Python parsers; no external tool dependency"),
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=8 * 1024 * 1024,
                max_findings=500,
                max_evidence_items=128,
            ),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "Tier A: version catalogues declare never resolve; lockfiles may "
                "not reflect final resolved versions; Maven metadata may lack "
                "group/artifact coordinates.",
                "Tier B: obfuscation (R8/ProGuard) can prevent library "
                "identification. Unknown versions remain unknown; no placeholder "
                "versions are presented. Library structural signatures do not "
                "prove reachability or runtime use.",
                "Exodus-style tracker detection requires a separately licensed dataset.",
            ),
        )

    def accepts(self, input_type: str) -> bool:
        """Return True if this adapter can process *input_type*."""
        return input_type in (
            "apk",
            "gradle_lockfile",
            "maven_metadata",
            "version_catalogue",
        )

    def build_request(
        self,
        input_type: str,
        artifact_path: Path | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Prepare the engine execution request."""
        if input_type not in (
            "apk",
            "gradle_lockfile",
            "maven_metadata",
            "version_catalogue",
        ):
            raise UnsupportedInputError(f"unsupported input type: {input_type}")

        return {
            "input_type": input_type,
            "artifact_path": str(artifact_path) if artifact_path else "",
            "metadata": metadata or {},
        }

    def collect_raw_output(self, request: dict[str, Any]) -> RawOutput:
        """Run the SCA analysis and return the raw report."""
        input_type = request["input_type"]
        metadata = request.get("metadata", {})

        # The report carries either the parsed component lists or, when an
        # input type slipped through the guards, an error marker — never a
        # fabricated component list.
        raw_data: dict[str, Any]

        if input_type == "gradle_lockfile":
            lockfile_path = Path(metadata.get("path", ""))
            components = _parse_gradle_lockfile(lockfile_path)
            raw_data = {"tier_a_components": components}
        elif input_type == "maven_metadata":
            metadata_path = Path(metadata.get("path", ""))
            components = _parse_maven_metadata(metadata_path)
            raw_data = {"tier_a_components": components}
        elif input_type == "version_catalogue":
            catalog_path = Path(metadata.get("path", ""))
            components = _parse_version_catalog(catalog_path)
            raw_data = {"tier_a_components": components}
        elif input_type == "apk":
            # Tier B: APK-inferred library identification. The APK carries the
            # DEX members; reading the APK itself as a DEX file would identify
            # nothing, so the archive is opened and each classes*.dex is read.
            artifact_path = Path(metadata.get("artifact_path", ""))
            identifications, problems, dex_count = _identify_from_apk(artifact_path)
            raw_data = {
                "complete": True,
                "tier_a_components": [],
                "tier_b_identifications": identifications,
                "dex_members_scanned": dex_count,
                "skipped_reasons": problems,
            }
        else:
            raw_data = {"error": f"unsupported input type: {input_type}", "complete": False}

        raw_json = json.dumps(raw_data, ensure_ascii=False, indent=2)
        return RawOutput(
            data=raw_json.encode("utf-8"),
            format=REPORT_FORMAT,
            schema_version="1.0",
        )

    def tool_version(self, result: ExecutionResult, *, scratch: Path) -> str | None:
        """The adapter's version; the SCA tiers run in-process.

        There is no external engine report to pull a version from, so the
        adapter reports its own declared version (see
        ``tool_version_discovery`` in :meth:`capabilities`).
        """
        return self._version

    def tool_files(self) -> list[str]:
        """Return paths to tool-provided files, if any."""
        return []

    def report_is_complete(self, raw: RawOutput) -> bool:
        """Return True when the report structure is complete.

        An empty component list is a complete scan that identified nothing;
        an error marker is not. The two are kept apart on purpose.
        """
        try:
            obj = json.loads(raw.content.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False
        if obj.get("complete") is False or "error" in obj:
            return False
        return isinstance(obj.get("tier_a_components"), list) or isinstance(
            obj.get("tier_b_identifications"), list
        )

    def report_digest(self, raw: RawOutput) -> str:
        """Return the SHA-256 digest of the raw report content."""
        return hashlib.sha256(raw.content).hexdigest()


class ScaEngineAdapter(EngineAdapter):
    """The supervised SCA engine adapter (Phase 06 integration).

    The worker sends the APK to the ``sca_runner`` program. The runner opens
    the archive, identifies third-party library families from every
    ``classes*.dex`` member, and optionally matches the identified components
    against an offline OSV snapshot. The adapter performs no parsing itself.

    The in-process :class:`ScaAdapter` remains the library API for the Tier A
    build-metadata parsers, which are exercised directly by tests. A worker
    job always receives an artifact, so the supervised path is the APK path.
    """

    name = "sca"
    adapter_version = "1.0.0"

    #: The report file the runner writes in the scratch directory.
    REPORT_FILE_NAME = "sca-report.json"

    def __init__(self, executable: Path, *, version: str = "1.0.0") -> None:
        self._executable = executable
        self._version = version

    def capabilities(self) -> AdapterCapabilities:
        """What this adapter supports."""
        return AdapterCapabilities(
            engine=self.name,
            adapter_version=self.adapter_version,
            normalizer_version="1.0.0",
            supported_input_types=("apk",),
            supported_operations=(
                "sca.tier_b_apk_inferred",
                "sca.vulnerability_match",
                "sca.sbom_components",
            ),
            unsupported_operations=(
                "sca.tier_a_build_provenance",
                "behavioural_analysis",
                "decompilation",
                "runtime_analysis",
            ),
            invocation=InvocationSpec(
                method=InvocationMethod.SUBPROCESS,
                executable=str(self._executable),
                argument_template=("{input}", "--output", self.REPORT_FILE_NAME),
                output_file=self.REPORT_FILE_NAME,
                environment={},
                in_process=False,
            ),
            tool_version_discovery="the runner reports its own version in the report",
            required_configuration={},
            external_network_required=False,
            resource_limits=ResourceLimitsSpec(
                timeout_seconds=300,
                cpu_seconds=120,
                memory_mb=2048,
                max_output_bytes=1024 * 1024,
            ),
            output_limits=OutputLimits(
                max_raw_output_bytes=8 * 1024 * 1024,
                max_findings=1000,
                max_evidence_items=128,
            ),
            raw_output_format=REPORT_FORMAT,
            raw_output_schema_version="1.0",
            known_limitations=(
                "Tier B identifies library families from DEX namespace signatures. "
                "It does not resolve artifact versions, and a structural signature "
                "does not prove reachability or runtime use.",
                "A worker job receives the APK, not the build's Gradle/Maven "
                "metadata, so Tier A build-provenance analysis is not available on "
                "this path. It remains a library API for supplied metadata.",
                "Vulnerability matching runs only when an offline OSV snapshot is "
                "configured; without one the report says the source was unavailable "
                "rather than presenting a clean result.",
            ),
        )

    def accepts(self, input_path: Path) -> bool:
        """Android packages are ZIP archives."""
        try:
            with input_path.open("rb") as handle:
                return handle.read(4) == b"PK\x03\x04"
        except OSError:
            return False

    def build_request(
        self,
        *,
        input_path: Path,
        scratch: Path,
        timeout_seconds: float,
        limits: ResourceLimits,
        max_output_bytes: int,
    ) -> ExecutionRequest:
        """The supervised execution of the SCA runner."""
        if not self.accepts(input_path):
            raise UnsupportedInputError(
                "the artifact is not a ZIP archive, so it is not an Android package"
            )
        report_path = scratch / self.REPORT_FILE_NAME
        environment: dict[str, str] = {}
        snapshot = os.environ.get("DROIDTRACE_OSV_SNAPSHOT", "")
        if snapshot:
            environment["DROIDTRACE_OSV_SNAPSHOT"] = snapshot
        return ExecutionRequest(
            argv=[
                str(self._executable),
                str(input_path),
                "--output",
                str(report_path),
            ],
            cwd=scratch,
            timeout_seconds=timeout_seconds,
            limits=limits,
            max_output_bytes=max_output_bytes,
            env=environment,
            label=self.name,
        )

    def collect_raw_output(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> RawOutput | None:
        """The report the runner wrote."""
        report_path = scratch / self.REPORT_FILE_NAME
        try:
            data = report_path.read_bytes()
        except OSError:
            return None
        if not data.strip():
            return None
        return RawOutput(
            data=data,
            format=REPORT_FORMAT,
            schema_version="1.0",
            file_name=self.REPORT_FILE_NAME,
        )

    def tool_version(
        self,
        result: ExecutionResult,
        *,
        scratch: Path,
    ) -> str | None:
        """The runner version reported in the report."""
        report_path = scratch / self.REPORT_FILE_NAME
        try:
            document = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        version = document.get("engine_version")
        return str(version) if version else None

    def report_is_complete(self, data: bytes) -> bool:
        """Whether the runner completed the component scan."""
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return document.get("complete") is True


# Provide a convenience for the engine registry
_default_sca_adapter: ScaAdapter | None = None


def get_sca_adapter() -> ScaAdapter:
    """Return a ScaAdapter instance, creating it if needed."""
    global _default_sca_adapter
    if _default_sca_adapter is None:
        _default_sca_adapter = ScaAdapter()
    return _default_sca_adapter
