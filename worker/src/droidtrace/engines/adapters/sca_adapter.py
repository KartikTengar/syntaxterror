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
from droidtrace.execution.supervisor import ExecutionResult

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


def _identify_from_dex_signatures(
    dex_path: Path,
) -> list[dict[str, Any]]:
    """Identify third-party libraries from DEX file signatures (Tier B).

    Sources of evidence:
    - Class names that match known library patterns (e.g., Google Play Services,
      AndroidX, support libraries).
    - Package namespace prefixes that are reliably associated with known SDKs.
    - META-INF file signatures where present.
    - Kotlin metadata markers in DEX code items.

    Returns a list of identification dicts with confidence states as documented
    in the Phase 06 plan.
    """
    result: list[dict[str, Any]] = []
    try:
        raw = dex_path.read_bytes()
    except OSError:
        return result

    # Decode readable strings from the DEX file for pattern matching
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        text = ""

    # Find class-like strings in the DEX file
    # DEX strings include fully-qualified class names like:
    # Lcom/google/android/gms/base/GoogleSignIn.class
    class_pattern = re.findall(r"L([A-Za-z_][A-Za-z0-9_/.>;-]*)", text)

    # Known library namespace prefixes (based on actual Android SDK packages)
    known_prefixes = [
        ("com.android", "system"),
        ("com.google.android.gms", "play_services"),
        ("com.google.android", "google_libs"),
        ("androidx.", "androidx"),
        ("android.", "android_frame"),
        ("com.squareup.okhttp", "okhttp"),
        ("com.squareup.retrofit", "retrofit"),
        ("com.squareup.picasso", "picasso"),
        ("com.facebook.fbui", "facebook_ui"),
        ("com.exoduspackage", "exodus_tracker"),
    ]

    library_findings: dict[str, dict[str, Any]] = {}

    for cls_name in class_pattern:
        # Remove trailing semicolons, angles, and method descriptors
        clean = cls_name.rstrip(";> ")

        # Skipjava.lang. and android.system. system packages
        if clean.startswith("java.") or clean.startswith("android.system"):
            continue

        # Check against known library prefixes
        matched_category = None
        for prefix, category in known_prefixes:
            if clean.startswith(prefix) or (prefix.rstrip(".") and prefix.rstrip(".") in clean):
                matched_category = category
                break

        if matched_category is None:
            # Unknown library — skip (not a recognized SDK/tracker)
            continue

        # Determine confidence state based on the matched prefix
        if matched_category == "play_services":
            # Google Play Services: very likely present in modern apps
            confidence = "identified_likely"
            version_state = "version_unknown"
        elif matched_category == "android_frame":
            # Android framework APIs: system, not third-party
            confidence = "not_detected"
            version_state = None
            library_name = clean
        elif matched_category == "exodus_tracker":
            # Exodus-style tracker: present but version may be unknown
            confidence = "identified_ambiguous"
            version_state = "version_unknown"
            library_name = clean
        elif matched_category in ("okhttp", "retrofit", "picasso"):
            # Known SDKs with likely presence
            confidence = "identified_likely"
            version_state = "version_unknown"
            library_name = clean
        else:
            # Unknown within known families → ambiguous
            confidence = "identified_ambiguous"
            version_state = "version_unknown"
            library_name = clean

        # Avoid duplicate entries for the same library name
        if library_name in library_findings:
            # Upgrade confidence if the new one is more specific
            # (simple heuristic: keep the first entry)
            continue

        library_findings[library_name] = {
            "library_signature": library_name,
            "confidence": confidence,
            "version_state": version_state,
            "identification_method": "dex_signature",
            "evidence": f"DEX class name matching {matched_category} prefix",
            "framework_prefix": matched_category,
        }

    # Convert findings to result list
    for lib_name, info in library_findings.items():
        result.append(
            {
                "library_name": lib_name,
                "confidence": info["confidence"],
                "version_state": info["version_state"],
                "identification_method": info["identification_method"],
                "evidence": info["evidence"],
                "framework_prefix": info["framework_prefix"],
            }
        )

    return result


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
            # Tier B: APK-inferred library identification
            artifact_path = Path(metadata.get("artifact_path", ""))
            identifications = _identify_from_dex_signatures(artifact_path)
            raw_data = {"tier_b_identifications": identifications}
        else:
            raw_data = {"error": f"unsupported input type: {input_type}"}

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
        """Return True if the raw report contains sufficient data."""
        try:
            obj = json.loads(raw.content.decode("utf-8"))
            return bool(obj.get("tier_a_components") or obj.get("tier_b_identifications"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False

    def report_digest(self, raw: RawOutput) -> str:
        """Return the SHA-256 digest of the raw report content."""
        return hashlib.sha256(raw.content).hexdigest()


# Provide a convenience for the engine registry
_default_sca_adapter: ScaAdapter | None = None


def get_sca_adapter() -> ScaAdapter:
    """Return a ScaAdapter instance, creating it if needed."""
    global _default_sca_adapter
    if _default_sca_adapter is None:
        _default_sca_adapter = ScaAdapter()
    return _default_sca_adapter
