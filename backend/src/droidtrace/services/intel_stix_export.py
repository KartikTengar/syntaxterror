"""Deterministic STIX 2.1 export for DroidTrace intelligence (Phase 17).

The importer in :mod:`droidtrace.services.intel_stix` is deliberately a
bounded subset. This exporter mirrors that subset rather than inventing a
general STIX writer:

* indicators are exported with the source pattern, labels, confidence,
  validity, revocation state and external references that DroidTrace kept;
* a missing source value stays missing (confidence, labels, validity and
  references are never fabricated);
* source ``created``/``modified`` timestamps were not retained by the Phase 14
  importer, so the snapshot import time is used and labelled explicitly;
* objects the importer skipped are not silently reconstructed; their count
  and warnings travel with the export;
* YARA rule matches are emitted as ``x-droidtrace-yara-observation`` custom
  objects, never as ``indicator`` objects. A rule match is a heuristic rule
  observation, not a confirmed indicator or a malware verdict.

The bundle id is content-addressed. The same snapshot rows and the same
export profile produce the same bytes. The export therefore has no "now"
timestamp: the audit trail records when an export was requested; the bundle
records what it contains.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from droidtrace.db.models import IntelIndicator, IntelSnapshot

STIX_SPEC_VERSION = "2.1"
STIX_EXPORT_FORMAT = "droidtrace-stix-export/1.0"
STIX_EXPORT_PROFILE = "droidtrace-stix-2.1-subset/1.0"
STIX_EXPORT_KIND_SNAPSHOT = "snapshot"
STIX_EXPORT_KIND_CASE = "case"
_EXPORT_LIMITATIONS = (
    "Only the equality indicator subset imported by DroidTrace is re-exported; "
    "objects and patterns outside that subset are counted in the snapshot "
    "warnings and are not reconstructed.",
    "The Phase 14 importer retained the source bundle digest but not the "
    "source created/modified timestamps; the snapshot import time is used as "
    "the STIX created/modified value and is labelled with "
    "x_droidtrace_timestamp_basis.",
    "A missing source confidence, label list, validity bound or external "
    "reference is not filled in; absence remains visible in the export. The "
    "Phase 14 importer normalized absent and explicit-empty lists to the same "
    "empty value, so x_droidtrace_*_state values say 'present' or "
    "'not_available' and do not claim that the source omitted the field.",
    "Name, description, pattern, labels and external references are the "
    "importer-normalized values returned by the Phase 14 bounded parser; they "
    "are not a byte-for-byte copy of the source object and may have been "
    "truncated at import.",
    "STIX bundle signature, TAXII transport, source authenticity and "
    "redistribution rights are not asserted by this export. The snapshot's "
    "licence and redistribution notes travel as data.",
    "YARA matches are rule observations, not indicators. They are represented "
    "as x-droidtrace-yara-observation objects with an explicit heuristic "
    "classification and never as indicator objects.",
)
_INDICATOR_ID = re.compile(
    r"^indicator--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class StixExportError(ValueError):
    """The source rows cannot be represented by this export profile."""


@dataclass(frozen=True)
class StixExport:
    """One deterministic STIX bundle and its local identity."""

    content: bytes
    document: dict[str, Any] = field(repr=False)
    bundle_id: str
    indicator_count: int
    match_count: int
    yara_observation_count: int
    warnings: tuple[str, ...]

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


def _canonical_json(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _custom_id(object_type: str, material: str) -> str:
    return f"{object_type}--{uuid5(NAMESPACE_URL, f'droidtrace/stix-export/{material}')}"


def _bundle_id(objects: list[dict[str, Any]]) -> str:
    return f"bundle--{uuid5(NAMESPACE_URL, 'droidtrace/stix-export/' + _sha256(_canonical_json(objects)))}"


def _source_metadata(snapshot: IntelSnapshot | None) -> dict[str, Any]:
    if snapshot is None:
        return {
            "snapshot_id": None,
            "name": None,
            "source": None,
            "source_version": None,
            "license": None,
            "redistribution_notes": None,
            "schema_version": None,
            "bundle_sha256": None,
            "signature_status": None,
            "imported_at": None,
        }
    return {
        "snapshot_id": snapshot.snapshot_id,
        "name": snapshot.name,
        "source": snapshot.source,
        "source_version": snapshot.source_version,
        "license": snapshot.license,
        "redistribution_notes": snapshot.redistribution_notes,
        "schema_version": snapshot.schema_version,
        "bundle_sha256": snapshot.bundle_sha256,
        "signature_status": snapshot.signature_status,
        "imported_at": _timestamp(snapshot.imported_at),
    }


def _indicator_object(
    indicator: IntelIndicator,
    snapshot: IntelSnapshot,
    *,
    warnings: list[str],
) -> tuple[dict[str, Any], str]:
    source_id = indicator.stix_id
    exported_id = source_id
    original_id: str | None = None
    if not _INDICATOR_ID.fullmatch(source_id):
        exported_id = _custom_id("indicator", f"indicator/{snapshot.bundle_sha256}/{source_id}")
        original_id = source_id
        warnings.append(
            f"indicator id {source_id[:64]!r} is not a canonical STIX 2.1 UUID; "
            "a deterministic replacement id was exported and the source id retained "
            "in x_droidtrace_source_id"
        )
    timestamp = _timestamp(snapshot.imported_at) or "1970-01-01T00:00:00Z"
    valid_from = _timestamp(indicator.valid_from)
    if valid_from is None:
        valid_from = timestamp
        valid_from_basis = "snapshot_import_time_source_valid_from_not_retained"
        warnings.append(
            f"indicator {source_id[:64]!r} had no valid_from; snapshot.imported_at was "
            "used and labelled with x_droidtrace_valid_from_basis"
        )
    else:
        valid_from_basis = "source_valid_from"

    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": STIX_SPEC_VERSION,
        "id": exported_id,
        "created": timestamp,
        "modified": timestamp,
        "pattern": indicator.pattern,
        "pattern_type": "stix",
        "valid_from": valid_from,
        "revoked": bool(indicator.revoked),
        "x_droidtrace_timestamp_basis": "snapshot_import_time_source_dates_not_retained",
        "x_droidtrace_valid_from_basis": valid_from_basis,
        "x_droidtrace_snapshot_id": snapshot.snapshot_id,
        "x_droidtrace_snapshot_bundle_sha256": snapshot.bundle_sha256,
        "x_droidtrace_source": snapshot.source,
        "x_droidtrace_source_version": snapshot.source_version,
        "x_droidtrace_license": snapshot.license,
        "x_droidtrace_redistribution_notes": snapshot.redistribution_notes,
        "x_droidtrace_import_schema": snapshot.schema_version,
        "x_droidtrace_indicator_type": indicator.indicator_type,
        "x_droidtrace_indicator_subtype": indicator.indicator_subtype,
        "x_droidtrace_value_digest": indicator.value_digest,
        "x_droidtrace_confidence_state": (
            "present" if indicator.confidence is not None else "not_available"
        ),
        "x_droidtrace_labels_state": "present" if indicator.labels else "not_available",
    }
    if original_id is not None:
        obj["x_droidtrace_source_id"] = original_id
    if indicator.name is not None:
        obj["name"] = indicator.name
    if indicator.description is not None:
        obj["description"] = indicator.description
    if indicator.confidence is not None:
        obj["confidence"] = indicator.confidence
    if indicator.labels:
        obj["labels"] = list(indicator.labels)
    if indicator.valid_until is not None:
        obj["valid_until"] = _timestamp(indicator.valid_until)
    if indicator.external_references:
        obj["external_references"] = list(indicator.external_references)
    return obj, exported_id


def _export_object(
    *,
    kind: str,
    identity: str,
    snapshot: IntelSnapshot | None,
    case_id: str | None,
    indicator_count: int,
    match_count: int,
    yara_observation_count: int,
    warnings: Sequence[str],
) -> dict[str, Any]:
    created = _timestamp(snapshot.imported_at) if snapshot is not None else None
    obj: dict[str, Any] = {
        "type": "x-droidtrace-export",
        "spec_version": STIX_SPEC_VERSION,
        "id": _custom_id("x-droidtrace-export", identity),
        "x_droidtrace_format": STIX_EXPORT_FORMAT,
        "x_droidtrace_profile": STIX_EXPORT_PROFILE,
        "x_droidtrace_stix_spec": STIX_SPEC_VERSION,
        "x_droidtrace_export_kind": kind,
        "x_droidtrace_snapshot": _source_metadata(snapshot),
        "x_droidtrace_case_id": case_id,
        "x_droidtrace_indicator_count": indicator_count,
        "x_droidtrace_match_count": match_count,
        "x_droidtrace_yara_observation_count": yara_observation_count,
        "x_droidtrace_limitations": list(_EXPORT_LIMITATIONS),
        "x_droidtrace_warnings": list(warnings),
        "x_droidtrace_advisory": (
            "Intelligence matches and YARA rule matches are advisory context. "
            "They do not modify evidence, findings or scores, and a rule match "
            "is not a malware verdict."
        ),
    }
    if created is not None:
        obj["created"] = created
    return obj


def _snapshot_identity(snapshot: IntelSnapshot) -> str:
    return f"snapshot/{snapshot.bundle_sha256}"


def export_snapshot_bundle(
    snapshot: IntelSnapshot, indicators: Sequence[IntelIndicator]
) -> StixExport:
    """Export one snapshots's supported indicators as a deterministic bundle."""
    warnings: list[str] = list(snapshot.warnings)
    objects: list[dict[str, Any]] = []
    seen: set[str] = set()
    ordered = sorted(
        indicators,
        key=lambda item: (item.indicator_type, item.value, item.stix_id),
    )
    for indicator in ordered:
        if indicator.snapshot_id != snapshot.id:
            raise StixExportError("an indicator belongs to a different snapshot")
        obj, _ = _indicator_object(indicator, snapshot, warnings=warnings)
        if obj["id"] in seen:
            raise StixExportError("two indicators map to the same exported STIX id")
        seen.add(str(obj["id"]))
        objects.append(obj)
    export_object = _export_object(
        kind=STIX_EXPORT_KIND_SNAPSHOT,
        identity=_snapshot_identity(snapshot),
        snapshot=snapshot,
        case_id=None,
        indicator_count=len(objects),
        match_count=0,
        yara_observation_count=0,
        warnings=warnings,
    )
    objects.insert(0, export_object)
    bundle_id = _bundle_id(objects)
    document = {"type": "bundle", "id": bundle_id, "objects": objects}
    content = _canonical_json(document) + b"\n"
    return StixExport(
        content=content,
        document=document,
        bundle_id=bundle_id,
        indicator_count=len(indicators),
        match_count=0,
        yara_observation_count=0,
        warnings=tuple(warnings),
    )


def _match_object(
    *,
    case_id: str,
    snapshot_id: str | None,
    indicator_ref: str,
    indicator_source_id: str,
    match: dict[str, Any],
    match_status: str,
) -> dict[str, Any]:
    material = (
        f"match/{case_id}/{snapshot_id or 'none'}/{indicator_source_id}/"
        f"{match.get('node_id')}/{match.get('finding_id')}"
    )
    return {
        "type": "x-droidtrace-indicator-match",
        "spec_version": STIX_SPEC_VERSION,
        "id": _custom_id("x-droidtrace-indicator-match", material),
        "x_droidtrace_case_id": case_id,
        "x_droidtrace_snapshot_id": snapshot_id,
        "x_droidtrace_indicator_ref": indicator_ref,
        "x_droidtrace_indicator_source_id": indicator_source_id,
        "x_droidtrace_indicator_type": match.get("indicator_type"),
        "x_droidtrace_indicator_value": match.get("indicator_value"),
        "x_droidtrace_indicator_name": match.get("indicator_name"),
        "x_droidtrace_observed_label": match.get("observed_label"),
        "x_droidtrace_node_id": match.get("node_id"),
        "x_droidtrace_artifact_id": match.get("artifact_id"),
        "x_droidtrace_finding_id": match.get("finding_id"),
        "x_droidtrace_match_status": match_status,
        "x_droidtrace_confidence": match.get("confidence"),
        "x_droidtrace_confidence_is_source_indicator_confidence": True,
        "x_droidtrace_advisory": (
            "An indicator match annotates an observation. It is not evidence that "
            "the artifact is malicious, and it does not rewrite the finding."
        ),
    }


def _yara_object(observation: dict[str, Any]) -> dict[str, Any]:
    finding_id = str(observation["finding_id"])
    artifact_sha256 = str(observation.get("artifact_sha256") or "")
    if not _SHA256.fullmatch(artifact_sha256):
        raise StixExportError("a YARA observation has no valid artifact SHA-256")
    material = (
        f"yara/{observation.get('case_id')}/{observation.get('analysis_run_id')}/"
        f"{finding_id}/{artifact_sha256}"
    )
    obj: dict[str, Any] = {
        "type": "x-droidtrace-yara-observation",
        "spec_version": STIX_SPEC_VERSION,
        "id": _custom_id("x-droidtrace-yara-observation", material),
        "x_droidtrace_case_id": observation.get("case_id"),
        "x_droidtrace_finding_id": finding_id,
        "x_droidtrace_analysis_run_id": observation.get("analysis_run_id"),
        "x_droidtrace_artifact_id": observation.get("artifact_id"),
        "x_droidtrace_artifact_sha256": artifact_sha256,
        "x_droidtrace_engine": observation.get("engine"),
        "x_droidtrace_engine_version": observation.get("engine_version"),
        "x_droidtrace_rule_id": observation.get("rule_id"),
        "x_droidtrace_rule_title": observation.get("rule_title"),
        "x_droidtrace_rule_version": observation.get("rule_version"),
        "x_droidtrace_pack_id": observation.get("pack_id"),
        "x_droidtrace_pack_name": observation.get("pack_name"),
        "x_droidtrace_pack_version": observation.get("pack_version"),
        "x_droidtrace_pack_source": observation.get("pack_source"),
        "x_droidtrace_pack_license": observation.get("pack_license"),
        "x_droidtrace_rules_sha256": observation.get("rules_sha256"),
        "x_droidtrace_severity": observation.get("severity"),
        "x_droidtrace_native_severity": observation.get("native_severity"),
        "x_droidtrace_confidence": observation.get("confidence"),
        "x_droidtrace_evidence_classification": observation.get("evidence_classification"),
        "x_droidtrace_evidence_strength": observation.get("evidence_strength"),
        "x_droidtrace_observed_at": observation.get("observed_at"),
        "x_droidtrace_tags": observation.get("tags") or [],
        "x_droidtrace_source_location": observation.get("source_location"),
        "x_droidtrace_evidence": observation.get("evidence") or [],
        "x_droidtrace_raw_output_object_id": observation.get("raw_output_object_id"),
        "x_droidtrace_raw_output_sha256": observation.get("raw_output_sha256"),
        "x_droidtrace_triage_status": observation.get("triage_status"),
        "x_droidtrace_not_an_indicator": True,
        "x_droidtrace_rule_match_semantics": "heuristic_rule_match_not_malware_verdict",
        "x_droidtrace_advisory": (
            "A YARA rule match is a heuristic observation supplied by a rule pack. "
            "It is not a confirmed indicator, not a malware verdict and not proof "
            "that the artifact is clean when no rule matches."
        ),
    }
    if observation.get("observed_at") is not None:
        obj["created"] = observation["observed_at"]
    return obj


def export_case_bundle(
    *,
    case_id: str,
    matches: Sequence[dict[str, Any]],
    indicators: Sequence[IntelIndicator],
    yara_observations: Sequence[dict[str, Any]],
    snapshot: IntelSnapshot | None,
    match_status: str,
) -> StixExport:
    """Export a case's advisory intelligence matches and YARA observations."""
    warnings: list[str] = list(snapshot.warnings) if snapshot is not None else []
    snapshot_id = snapshot.snapshot_id if snapshot is not None else None
    indicator_objects: dict[str, dict[str, Any]] = {}
    source_to_exported: dict[str, str] = {}
    for indicator in indicators:
        if indicator.stix_id in source_to_exported:
            raise StixExportError("a matched indicator was supplied more than once")
        if snapshot is None:
            raise StixExportError("matched indicators cannot be exported without their snapshot")
        obj, exported_id = _indicator_object(indicator, snapshot, warnings=warnings)
        if exported_id in indicator_objects:
            raise StixExportError("two indicators map to the same exported STIX id")
        indicator_objects[exported_id] = obj
        source_to_exported[indicator.stix_id] = exported_id

    match_objects: list[dict[str, Any]] = []
    seen_matches: set[str] = set()
    for match in matches:
        source_id = str(match.get("stix_id") or "")
        if not source_id:
            raise StixExportError("a match has no source STIX id")
        indicator_ref = source_to_exported.get(source_id)
        if indicator_ref is None:
            raise StixExportError("a match references an indicator that was not supplied")
        match_object = _match_object(
            case_id=case_id,
            snapshot_id=snapshot_id,
            indicator_ref=indicator_ref,
            indicator_source_id=source_id,
            match=match,
            match_status=match_status,
        )
        if match_object["id"] in seen_matches:
            raise StixExportError("two matches map to the same exported STIX id")
        seen_matches.add(str(match_object["id"]))
        match_objects.append(match_object)

    yara_objects = [_yara_object(observation) for observation in yara_observations]
    seen_yara = {str(item["id"]) for item in yara_objects}
    if len(seen_yara) != len(yara_objects):
        raise StixExportError("two YARA observations map to the same exported STIX id")
    identity = (
        f"case/{case_id}/{snapshot_id or 'none'}/"
        + ",".join(sorted(source_to_exported.values()))
        + "/"
        + ",".join(sorted(str(item.get("finding_id")) for item in yara_observations))
    )
    export_object = _export_object(
        kind=STIX_EXPORT_KIND_CASE,
        identity=identity,
        snapshot=snapshot,
        case_id=case_id,
        indicator_count=len(indicator_objects),
        match_count=len(match_objects),
        yara_observation_count=len(yara_objects),
        warnings=warnings,
    )
    objects: list[dict[str, Any]] = [
        export_object,
        *sorted(indicator_objects.values(), key=lambda item: str(item["id"])),
        *sorted(match_objects, key=lambda item: str(item["id"])),
        *sorted(yara_objects, key=lambda item: str(item["id"])),
    ]
    bundle_id = _bundle_id(objects)
    document = {"type": "bundle", "id": bundle_id, "objects": objects}
    content = _canonical_json(document) + b"\n"
    return StixExport(
        content=content,
        document=document,
        bundle_id=bundle_id,
        indicator_count=len(indicator_objects),
        match_count=len(match_objects),
        yara_observation_count=len(yara_objects),
        warnings=tuple(warnings),
    )


__all__ = [
    "STIX_EXPORT_FORMAT",
    "STIX_EXPORT_KIND_CASE",
    "STIX_EXPORT_KIND_SNAPSHOT",
    "STIX_EXPORT_PROFILE",
    "STIX_SPEC_VERSION",
    "StixExport",
    "StixExportError",
    "export_case_bundle",
    "export_snapshot_bundle",
]
