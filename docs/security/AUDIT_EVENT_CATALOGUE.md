# The audit event catalogue

**Status:** implemented in Phase 11 and extended in Phases 13–14 — the model is
[`backend/src/droidtrace/db/models.py`](../../backend/src/droidtrace/db/models.py)
(`AuditEvent`), the table is `audit_events`, and the append-only guard is
the database trigger `droidtrace_refuse_append_only_mutation`.

The audit trail is the security and provenance record of the workflow.
It answers three questions: *who did this*, *what did they do*, and
*what did the deployment look like at the time*.

---

## The row

| Column | What it holds |
|--------|---------------|
| `id` | The event's own identifier |
| `case_id` | The case the event belongs to, or `NULL` when the case was removed |
| `artifact_id` | The artifact the event is about, or `NULL` |
| `action` | One of the actions below |
| `actor` | The principal: the key's name, or `local-user` |
| `timestamp` | When it happened |
| `details` | The event's own payload — digests, counts, reasons, identifiers |
| `previous_state`, `new_state` | The state before and after, where the transition is the point |
| `ip_address`, `user_agent` | Where the request came from |

The `ip_address` and the `user_agent` come from the request
automatically (the attribution is bound to the request context), so a
service that writes an event does not have to remember to add them.

## The actions

### The case

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `case_create` | A case is created | the name |
| `case_update` | A case is changed, restored, or a retention policy is set | the changed fields |
| `case_soft_delete` | A case is archived | the reason |
| `case_delete` | A case is hard-deleted | the reason |
| `case_ownership_transfer` | A case is handed to another principal | the previous and the new owner, and the reason |

### The evidence

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `artifact_upload` | An artifact is uploaded | the digest, the size, the mime type |
| `artifact_commit` | The staged object is committed to the store | the digest |
| `artifact_verify` | The digest is recomputed and compared | the digest and whether it matched |
| `artifact_download` | The bytes leave the deployment | the digest and the size |
| `artifact_delete` | An artifact is removed | the object id and whether the bytes were preserved |
| `manifest_export` | The case's manifest is requested | the number of artifacts |

### The analysis

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `analysis_start` | A job is submitted | the engines, the case, the artifact |
| `analysis_complete` | A job reaches a terminal state | the outcome |
| `analysis_cancel` | A job is cancelled | the reason |
| `analysis_retry` | A job's failed tasks are re-queued | which tasks |
| `engine_run_start` | A worker starts an engine run | the engine and its version |
| `engine_run_complete` | An engine run finishes | the outcome, the coverage, the finding count |

### The judgement

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `finding_disposition` | An analyst concludes something about a finding | the finding, the status, the reason, the note |
| `score_compute` | The triage priority is computed | the policy digest, the band, the score |
| `opacity_compute` | The analysis opacity is computed | the policy digest, the opacity |
| `coverage_compute` | The analysis coverage is computed | the policy digest, the coverage |

### The exports and the refusals

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `backup_create` | A bundle is made | the bundle id, the artifact count, the size, the manifest digest |
| `backup_restore` | A bundle is restored | the bundle id, the artifact count |
| `graph_generate` | A graph is built | the snapshot's identity and its digests |
| `comparison_create` | A comparison is produced | the pair of sources and the configuration digest |
| `report_generate` | A report snapshot is built from persisted evidence | the report id, the run, the artifact digest, the schema version, the report digest and the finding count |
| `report_export` | A report PDF is rendered and stored, or an already stored PDF is downloaded | the report id, the format (`pdf` or `pdf_download`), the PDF digest and size, and the report digest it renders |
| `package_export` | A portable evidence package is built | the report id, the export id, the package and manifest digests, the artifact and file counts, and the size |
| `package_verify` | A package is verified against its manifest and recorded digest | the report id, the package and manifest digests, whether it verified, and the failure count |
| `brief_generate` | An AI brief is generated and stored | the brief and report ids, the report digest, the provider, the model, the prompt/response/input digests, the status, the claim and rejection counts, and whether an external transfer happened |
| `brief_rejected` | An AI brief is rejected or reports insufficient evidence | the brief or report id, the provider and model, the reason, and the response digest where one exists |
| `destructive_denied` | A destructive operation was **refused** | the operation and the reason |

### The intelligence and the lifecycle

| Action | Recorded when | What is in `details` |
|--------|---------------|----------------------|
| `intel_snapshot_import` | An offline STIX snapshot is imported | the snapshot id, source/version, bundle digest, object/indicator/skipped counts, signature/checksum status, and whether it was activated |
| `intel_snapshot_activate` | A snapshot becomes the one used for offline matching | the snapshot id and bundle digest; the previous active snapshot is deactivated in the same transaction |
| `intel_lookup` | A provider lookup is attempted, including a cache hit or a disabled/error/stale outcome | the provider, query type, **query digest** (not the raw value), status, cache/stale flags and whether consent was recorded. The consent reference is stored on the query row, not repeated here |
| `intel_provider_config` | A provider is enabled or disabled | the provider, the new enabled state, whether terms were accepted, and the resulting configuration digest |
| `intel_cache_purge` | A case's provider cache is purged | the reason and the number of cache rows removed; query history is not rewritten |
| `intel_export` | A case intelligence JSON export is produced | the match and query counts; the export contains digests and licences, not raw lookup values or cache ciphertext |
| `yara_pack_create` | An administrator publishes a YARA pack | the pack id, rules digest and byte count; the API stores text and never compiles it |
| `yara_pack_activate` | A YARA pack becomes active | the pack id and rules digest; the previous active pack is deactivated in the same transaction |
| `retention_pruned` | An authorised retention run permanently deletes a case | the case id, policy, artifact count and bytes; the row survives the case with `case_id = NULL` |
| `case_delete` | A case is permanently deleted | the reason, artifact count, preserved shared bytes, tombstone count and the deployment's destructive-operation decision |

YARA scans themselves are not audit events on the intelligence action list: the resulting findings, raw output, engine run and coverage are already recorded by the Phase 03/04 provenance path, including the pack/version in `ruleset_version`.

A refusal is recorded because it is a security event: somebody asked to
destroy evidence and was not allowed to. A trail that only records what
was permitted would not show the attempt.

## What is not recorded, and why

- **Reads.** Every read would multiply the trail's volume by orders of
  magnitude and bury the events that matter. The exports — the download,
  the manifest, the bundle — *are* recorded, because they move evidence
  out of the deployment. The policy states this rather than leaving it
  implied.
- **The details of a failure.** The failure's operator detail goes to
  the log, keyed by the correlation id. The trail records the fact of the
  refusal, not the internals of the error.
- **The configuration itself.** A configuration change is recorded in
  the deployment's own configuration history, not here: the trail is
  about cases and evidence, and a configuration change is not part of a
  case.

## The append-only guarantee

The `audit_events` table and the `finding_dispositions` table are
**append-only at the database level**. A trigger refuses every `UPDATE`
and every `DELETE` on them, so no code path — not a route, not a
script, not a mistake in a service — can alter what the trail says
happened.

The trigger permits exactly one change: the *unlink* that the deletion
of a case or of an artifact causes. Both foreign keys are `ON DELETE SET
NULL`, so removing the parent nulls the reference in its rows, and that
is an `UPDATE`. Everything else has to be identical, and a reference may
only go from a value to `NULL` — never from `NULL` to a value, and never
from one value to another.

A **TRUNCATE** fires no row trigger, and it empties the table, so a
second, statement-level trigger refuses it. Without it, "append-only"
would have held for every `UPDATE` and every `DELETE` and not for the
one statement that removes the most.

There is **no escape hatch in the application**. An earlier draft of the
migration let a session setting switch the trigger off; a session setting
is ordinary, so the application could have set it and altered its own
history. The rollback does not need one: it drops the trigger first, and
the downgrade of an earlier revision always runs after this one.

**What this is not.** It is not a cryptographic tamper-proof guarantee,
and it is not claimed to be: an operator with the database credentials
owns the tables and can drop the trigger — that is the same position the
test harness is in when it cleans up. What it guarantees is that **the
application cannot alter its own history through its own code path**,
which is the guarantee the workflow needs. The hash chain that ADR-006
§4 once sketched is *not* implemented; see
[ADR-014](../decisions/ADR-014-authorization-model.md).

## Reading the trail

`GET /api/v1/cases/{case_id}/activity` returns the trail of a case. It
is readable exactly like the case it describes: the owner and an
administrator may read it, and anybody else gets `404` — the same
answer as for a case that does not exist.
