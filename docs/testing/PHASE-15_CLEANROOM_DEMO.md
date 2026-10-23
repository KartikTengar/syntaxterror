# Phase 15 Clean-Room Demo and Known Limitations

- **Version:** 1.0
- **Date:** 2026-10-23
- **Demonstration scope:** Phase 15 end-to-end rehearsal
- **Status:** Executed; **36/36 checks passed**
- **Script:** [`scripts/phase15_cleanroom_demo.py`](../../scripts/phase15_cleanroom_demo.py)
- **Evidence:** `artifacts/phase15/cleanroom-demo/`

---

## 1. What the demonstration proves

The rehearsal exercises a clean installation of the workflow against real local
services:

1. regenerates the synthetic corpus and validates every manifest entry;
2. confirms the case store is empty;
3. creates a case;
4. uploads three fixtures and verifies that the API's stored digest matches the
   manifest;
5. runs the real worker with `harness`, `androguard` and `apkid`;
6. distinguishes a completed analysis from a partial analysis with a visible
   unparsed-DEX gap;
7. reads persisted findings;
8. generates a report, renders a real PDF and stores both with digests;
9. builds and downloads an evidence package;
10. verifies every package digest, inventory entry and report link locally and
    through the API;
11. confirms that the package declares SHA-256 integrity and **does not claim a
    signature**;
12. confirms that the case survives the full workflow.

It does **not** prove real-world malware detection, accuracy, throughput,
authenticity or that every engine is integrated in the live workflow.

## 2. Environment

The rehearsal used a dedicated local stack, not the standard Compose API/worker
services:

| Item | Value |
|---|---|
| API | `http://127.0.0.1:8015` |
| Case database | `droidtrace_phase15_demo` |
| Redis namespace | database 15 |
| Artifact root | `/tmp/opencode/phase15-cleanroom/artifacts` |
| Runtime logs and PID files | `/tmp/opencode/phase15-cleanroom/` |
| Engine wrappers | `/tmp/opencode/phase15-cleanroom/bin/` |
| Corpus | freshly regenerated from `tests/quality/corpus.py` |
| Corpus digest | `2cdb50a15543138ff43d81787f745764720104b2db10e0e9a946201006a44be8` |
| External providers / AI | not called; egress not enabled |

The API and worker were launched from source. The local engine wrappers invoke
the worker virtual environment. The standard Compose API/worker image was not
rebuilt for this rehearsal; Compose configuration validation is separate.

The `--require-fresh` flag refuses to run if any case already exists. The
`--replace` flag deletes and recreates the output directory only; it does not
delete the case database.

## 3. Scenario and result

Command:

```bash
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python scripts/phase15_cleanroom_demo.py \
  --api http://127.0.0.1:8015 \
  --require-fresh \
  --generate-corpus \
  --replace \
  --output artifacts/phase15/cleanroom-demo
```

Result:

| Field | Value |
|---|---|
| Generated at | `2026-10-22T22:48:21.518425+00:00` |
| Case | `9de470d4-1eb3-479a-b4dd-84b073913269` |
| Checks | **36** |
| Passed | **36** |
| Failed | **0** |
| Outcome | `pass` |

The three fixtures were chosen to exercise a positive path, a suspicious
control and an honest partial failure.

| Fixture | Purpose | Run status | Analysis complete | Findings | Report | PDF |
|---|---|---|---:|---:|---|---:|
| F-001 `minimal-benign` | benign control | `succeeded` | true | 3 | `fbaa66c1e2f84e59a3edcf2dd022e7d1` | 6,960 bytes |
| F-003 `insecure-config` | intentionally suspicious control | `succeeded` | true | 17 | `3f4298a258354eed8f00dd666115f7f5` | 11,067 bytes |
| F-005 `corrupt-dex` | malformed DEX; gap must remain visible | `partial` | false | 3 | `50fe89bbfb344fecb21f07dbc798d4d5` | 6,974 bytes |

F-005 coverage was returned as:

```json
{
  "archive_members": 1.0,
  "dex_classes": 0.0,
  "engine_report": 1.0,
  "manifest": 1.0,
  "permissions": 1.0
}
```

The skipped reason was `dex_not_parsed:classes.dex`. The run is not a clean scan:
`analysis_completed` is false and the unparsed surface is explicit.

The PDF bytes begin with a real PDF header and each report records a SHA-256
digest. The exact digests are in `summary.json`.

## 4. Evidence package

The package is the case-level export produced by the real report/export
services.

| Property | Value |
|---|---|
| Package id | `01a165cd14d47ceba9f60af2e3afc975` |
| Export id | `01a165cd146d7ab8b180e3ca62d113a0` |
| Artifacts included | 12 |
| Files in ZIP | 15 (12 artifacts + manifest + report JSON + report PDF) |
| Manifest inventory entries | 14 |
| Package size | 74,464 bytes |
| Package SHA-256 | `074b29d7084ce7a0b966d881239f62ab9d8abe5e1b0c46b795b17289ae32a373` |
| Manifest digest | `34eb0da54a4d2b5736961e0edb965c8eac9db1dad7a80149c7f3112be6629b76` |
| Local verification | `true`; all digests and inventory entries match |
| API verification | HTTP 200, `verified=true` |
| Signature | `signed=false`, `signature_verified=false` |
| Integrity scope | SHA-256 content integrity only |

The package contains the case artifacts selected by the export service, the
report JSON, its PDF and a detached manifest. It does not contain third-party
provider responses or AI content.

## 5. Defect found and fixed by the rehearsal

The clean-room flow exposed a real Phase 13 report-generation defect:
`_evidence_ref_to_report` passed a structured evidence location object into a
field declared as `str | None`, so
`POST /api/v1/reports/cases/{case_id}/generate` returned HTTP 500 for a finding
with a structured location.

The fix adds `_evidence_location_text` in
`backend/src/droidtrace/services/report_service.py`. It renders a deterministic
string such as:

```text
manifest_element: AndroidManifest.xml <uses-permission> @name
```

An unavailable location becomes `null`. A regression test in
`backend/tests/test_reports_api.py` seeds a structured location and asserts the
report succeeds. The selected report/package suite then passed **57 tests**, and
the backend full suite passed **925 tests with 8 skipped**.

This is recorded because the demo found a defect that unit tests had missed. A
successful demo is not evidence that no other workflow defects exist.

## 6. Known limitations

1. **The fixtures are synthetic.** All labels are synthetic expectations, not
   human-reviewed ground truth. F-001 is not a representative benign app and
   F-003 is not a representative malicious app.
2. **No real-world detection metric is possible.** The demonstration says that
   specific rules fired on specific constructed inputs. It does not say what
   fraction of malware would be detected or what the false-positive rate is.
3. **`droidtrace-static` is not registered in the live worker catalogue in this
   rehearsal.** The live run used `harness`, `androguard` and `apkid`; the static
   engine exists and is benchmarked directly, but the live workflow does not yet
   execute it. This is tracked as R-07.
4. **The partial-DEX result proves honest gap reporting, not universal malformed
   input handling.** Other malformed structures may still fail differently.
5. **The package is unsigned.** `verified=true` means the bytes match the
   recorded SHA-256 digests. It does not establish who created or approved the
   package. ADR-017 records this decision.
6. **The local API/worker were used, not a rebuilt Compose stack.** The workflow
   is real, but image build, container-network and browser behaviour are not
   part of this evidence.
7. **No external provider or AI call.** The demonstration performs no network
   egress and therefore cannot verify provider consent, schema, latency or
   model behaviour.
8. **The report fix does not cover every future evidence shape.** It covers
   structured source-location objects and maps them deterministically; new
   evidence types need their own regression.
9. **The demo uses the project's local engine wrappers.** Container hardening
   and egress blocking are evidenced by the earlier worker-isolation tests, not
   by this local run.
10. **The evidence is tied to the corpus and environment.** Re-running the demo
    with a different manifest, engine version or host may legitimately produce
    different finding counts or timings.

## 7. Reproducing the rehearsal

Prerequisites:

- PostgreSQL and Redis reachable with the test credentials documented in
  `docs/DEVELOPMENT.md`;
- a dedicated empty database and Redis namespace;
- the worker virtual environment and local engine executables;
- `ANALYSIS_ENGINES` configured for `harness`, `androguard` and `apkid`;
- the API and worker running locally with the same artifact root and secrets.

The exact service-start commands depend on the local environment. The script
itself checks readiness and refuses the run unless the API is ready, the case
store is empty (with `--require-fresh`), the corpus validates and every upload
digest matches. It does not start services or reset the database for you.

Do not run the demo against a production database. Use a dedicated database,
Redis namespace and artifact root. Preserve `summary.json`, `result.json`, the
PDFs and the package as evidence; do not edit them after capture.

## 8. Interpretation

The clean-room rehearsal is evidence that a clean workflow can upload, analyze,
report, export and verify without turning a failure into a clean result. It is
not evidence that DroidTrace is production-ready or that its detection coverage
is complete. Those claims require a real labelled corpus, a rebuilt stacked
deployment, external review and, for authenticity, a signing trust anchor.
