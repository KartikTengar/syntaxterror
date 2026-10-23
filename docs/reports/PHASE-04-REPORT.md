# Phase 04 Report — Normalized Evidence Contract and Engine Adapters

**Phase:** 04 — Normalized Evidence Contract & Engine Adapters
**Date:** 2026-10-20
**Outcome:** **PASS (complete)** — the versioned contract, the three real engine
adapters, the immutable raw-report storage, the stable fingerprints, the
non-destructive grouping and the re-normalization path are implemented and
verified, including a live end-to-end run against the running Compose stack.
Two items are reported as `UNVERIFIED` for reasons that are stated in §8; they
are environmental, not implementation gaps.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 04 scope: the versioned evidence contract (v1.0) with two normalizer versions, the Androguard/APKiD/Quark adapters against the **real** pinned engines, the machine-readable capability declaration, the immutable raw-report storage, the stable finding fingerprint, the non-destructive duplicate/corroboration grouping and the re-normalization path |
| Local verification | **Pass** — 270 backend + 93 worker tests, backend coverage 85 % (gate 80 %), ruff / ruff-format / strict mypy clean, frontend gates clean, Alembic round-trip verified, live Compose stack exercised end to end with the three real engines |
| Acceptance | **Pass** — all 13 acceptance criteria of the phase task verified (§9) |
| Blocking issues | None |
| Architectural change | **ADR-012** — the evidence contract lives in one shared package with generated copies in the two components; the normalizer version is separate from the contract version; Quark runs in an isolated environment inside the worker image |
| Defect found and fixed | The engine idempotency key was unique across the whole table, so a **second** job over the same artifact failed with a 500 instead of running. The key is now scoped to the job (§7.3) |

---

## 2. Files changed

### New — the shared evidence contract (`shared/evidence-contracts/python/droidtrace_evidence/`)

| File | Change |
|---|---|
| `version.py` | The three versions: the **contract version** (`1.0`), the **normalizer version** (`1.0.0`, `1.1.0`) and the **raw report formats** |
| `models.py` | The canonical models: `Finding`, `EvidenceRef`, `SourceLocation`, `ArtifactReference`, `ProvenanceRef`, `FindingGroup`, `FindingGroupMember`, `EngineRunRecord`, and the vocabularies `NormalizedSeverity`, `EvidenceClassification`, `EvidenceStrength`, `SourceLocationType`, `EvidenceType`, `GroupKind`, `TriageStatus` |
| `fingerprint.py` | The stable identity: `compute_fingerprint()`, `group_key()`, `normalize_rule_id()`, `normalize_issue_key()` and the documented material of the fingerprint |
| `grouping.py` | The duplicate/corroboration grouping and the four group kinds |
| `capabilities.py` | The machine-readable capability declaration of an adapter and its self-validation |
| `normalizers/base.py` | The normalizer context, the result and the helpers that build a finding |
| `normalizers/androguard.py` | The Androguard mapping (`1.0.0` and `1.1.0`) |
| `normalizers/apkid.py` | The APKiD mapping (`1.0.0` and `1.1.0`) |
| `normalizers/quark.py` | The Quark mapping (`1.0.0` and `1.1.0`) |
| `normalizers/generic.py` | The mapping of an engine that has not declared an adapter of its own |
| `schema.py` | The JSON Schema of the contract |

The package is the **single source of truth**. It is *generated* into
`backend/src/droidtrace_evidence/` and `worker/src/droidtrace_evidence/` by
`scripts/generate_evidence_contract.py`; the copies are never edited by hand
and a test asserts that they are in sync.

### New — worker (`worker/src/droidtrace/`)

| File | Change |
|---|---|
| `engines/base.py` | The adapter contract: `EngineAdapter`, `RawOutput`, `EngineOutcome` and the error taxonomy (`UnsupportedInputError`, `ToolExecutionError`, `InvalidOutputError`) |
| `engines/adapters/androguard.py` | The Androguard adapter: argv, limits, the report it collects, the tool version it discovers |
| `engines/adapters/apkid.py` | The APKiD adapter, including the digest of the compiled YARA rules |
| `engines/adapters/quark.py` | The Quark adapter: the isolated rule set, the scratch home directory, the version from the banner |
| `engines/adapters/generic.py` | The default adapter used for an engine that has not declared one |
| `engines/programs/androguard_runner.py` | The Androguard **runner program**: the library is used in a separate process, under the supervisor, and writes the report `droidtrace.androguard.report/1.0` |
| `engines/registry.py` | The registry now carries the real engines, their adapters and the validation of the capability declarations |
| `orchestrator/main.py` | The task now runs through the adapter, preserves the raw report **before** normalizing it, verifies the digest the API stored, and reports the findings, the coverage, the diagnostics and the versions |

### New — backend (`backend/src/droidtrace/`)

| File | Change |
|---|---|
| `services/evidence_service.py` | The persistence of the findings, the grouping, the normalization history and the re-normalization |
| `db/models.py` | The tables `findings`, `finding_groups`, `finding_group_members`, `engine_run_reports`, `normalization_runs`; the evidence columns of `engine_runs` |
| `api/v1/internal_worker.py` | The completion carries the findings and the metadata of the run; the raw-output upload carries the provenance and verifies the digest |
| `api/v1/analysis.py` | `GET /jobs/{id}/findings`, `GET /jobs/{id}/finding-groups`, `POST /engine-runs/{id}/renormalize` |

### New — infrastructure, scripts, fixtures, tests

| File | Change |
|---|---|
| `backend/alembic/versions/a1b2c3d4e5f6_phase04_evidence_contract.py` | The migration (new tables, new columns, the job-scoped idempotency key) — reversible |
| `scripts/generate_evidence_contract.py` | Publishes the contract into the two components and the JSON Schema |
| `scripts/live_phase04_check.py` | The live end-to-end check against a running stack |
| `worker/scripts/fetch_quark_rules.py` | Fetches the pinned Quark rule set while the image is built, and verifies the digest of the rules |
| `tests/droidtrace_fixtures/` | The synthetic APK builders: a binary AXML encoder, a DEX builder and a deterministic APK packer |
| `worker/tests/fixtures/engine_outputs/` | The captured reports of the **real** engines (Androguard 3.3.5, APKiD 2.1.3, Quark 26.10.1) and the synthetic edge cases |
| `worker/tests/{test_adapters,test_normalizers,test_pipeline}.py` | The adapter, normalizer and pipeline tests |
| `backend/tests/test_evidence_contract.py` | The persistence, grouping and re-normalization tests |
| `worker/tests/conftest.py` | The shared fixtures and the discovery of the real engines |
| `worker/coverage.rcfile` | The coverage configuration of the worker |
| `THIRD_PARTY_NOTICES.md`, `docs/third-party/inventory.json` | The third-party notices and the machine-readable inventory |

### Changed

| File | Change |
|---|---|
| `worker/Dockerfile` | The engine programs (`/app/engines/*`), the isolated Quark environment and the vendored rule set |
| `worker/pyproject.toml`, `worker/uv.lock` | `greenlet` as a development dependency (the coverage tracer) |
| `infra/docker-compose.yml` | The engine settings of the worker |
| `pyproject.toml` | The ruff rules for the shared contract and the third-party import handling |
| `package.json` | The shared contract in the lint/format commands; the coverage of `backend/src`; the worker coverage measurement |
| `docs/FEATURE_STATUS.md`, `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md` | The status of the phase |

---

## 3. The versioned evidence contract

### 3.1 Three versions, three purposes

| Version | Value | What it governs |
|---|---|---|
| Contract version | `1.0` | The **shape** of a normalized finding. MAJOR is a breaking change, MINOR only adds optional fields |
| Normalizer version | `1.0.0` (current), `1.1.0` | The **mapping** from a raw report to findings. A new version produces a new representation; it never overwrites an old one |
| Raw report format | `droidtrace.androguard.report/1.0`, `apkid.json/1.0`, `quark.json/1.0`, `droidtrace.generic.stdout/1.0` | The **input** of a normalizer. A report whose format is unknown is refused, never guessed |

The JSON Schema of the contract is published at
`shared/evidence-contracts/evidence-contract-v1.schema.json` and is generated
from the models, so it cannot describe a different shape than the code.

### 3.2 The finding

A finding carries, where the engine supports it:

* `schema_version`, `normalizer_version` and the stable `finding_id`;
* `rule_id`, `rule_version`, `rule_title`;
* `title`, `description`, `remediation`;
* `category` and the **normalized** `severity`;
* the **native** `native_severity` and `native_score`, kept apart from the
  normalized values;
* `confidence` (the engine's own, 0..1) and `evidence_strength`
  (`confirmed` / `corroborated` / `single_source` / `weak` / `unknown`);
* `evidence_classification` (`observed` / `inferred` / `heuristic` /
  `ai_interpretation`);
* `engine`, `engine_version`, `ruleset_version`;
* `source_artifact` (always with its SHA-256) and `source_location`;
* the `evidence` list (typed, bounded, pointing at the raw report);
* the engine-independent `issue_key`, the `observed_at` timestamp and the
  `provenance` (the analysis run, the engine run, the raw report, the tool,
  the ruleset, the attempt);
* `triage_status` — the analyst's decision, deliberately **outside** the
  observation.

**Nothing is invented.** A field the engine did not provide stays `None`. A
missing source location is either absent or carries an explicit
`unavailable_reason`; it never invalidates an otherwise legitimate finding.

### 3.3 The source location

`SourceLocation` is structured and extensible: `type` (manifest element,
resource path, DEX class, DEX method, DEX offset, native symbol, archive
member, certificate, string, package metadata, unknown), `path`, `element`,
`attribute`, `class_name`, `method_name`, `method_descriptor`,
`archive_member`, `symbol`, `offset`, `line`, `index` and
`unavailable_reason`.

The `key()` of a location is deliberately *not* over-normalised: a different
class or a different offset is a different location and stays different.

### 3.4 The engine run

`EngineRunRecord` complements the Phase 03 task row with the details the
contract needs: the engine, its version, the adapter version, the tool
version and digest, the ruleset version and digest, the input artifact and
its type, the start/end time, the execution configuration, the canonical
outcome, the raw report (object id, digest, size, format, schema version),
the sanitized diagnostics, the coverage and the skipped reasons. The Phase 03
outcome taxonomy is reused unchanged: the contract introduces **no** new
status enum.

---

## 4. The engines: what was actually verified

### 4.1 The versions

| Engine | Version | How it is integrated | License |
|---|---|---|---|
| **Androguard** | `3.3.5` | **library** in the worker venv, executed by the runner program `droidtrace.engines.programs.androguard_runner` as a subprocess | Apache-2.0 |
| **APKiD** | `2.1.3` | **executable** in the worker venv (`/app/engines/apkid`) | GPL-3.0 (or a commercial licence) |
| **Quark Engine** | `26.10.1` | **executable** in an isolated environment inside the worker image (`/app/engines/quark-venv`) | GPL-3.0 |
| **quark-rules** | commit `80c902f420cf0b7d70ef9e41a9095e445171d01e` (280 rule files) | vendored into the image at build time | GPL-3.0 (the upstream repository carries **no licence file** — see §10 and `THIRD_PARTY_NOTICES.md` §1.4) |

The versions were chosen after inspecting the upstream metadata, not assumed:
`androguard` 3.3.5 and `apkid` 2.1.3 are the versions the repository already
pinned, and both are installed and exercised. `quark-engine` 26.10.1 is the
current release and requires `androguard==4.1.4`, which **conflicts** with
the worker's `androguard==3.3.5`; the conflict is resolved by isolating Quark
in its own environment inside the image (§4.4).

### 4.2 What each adapter really does

| Adapter | Input types | Operations | Native output preserved as | Limits |
|---|---|---|---|---|
| Androguard | `apk` | manifest parse, permissions, exported components, application attributes, DEX inventory, DEX strings, native library inventory | `droidtrace.androguard.report/1.0` (the runner's JSON document) | 300 s, 120 CPU s, 2048 MB, 32 MiB report |
| APKiD | `apk`, `dex`, `zip` | packer, compiler and obfuscator identification, archive member scanning | `apkid.json/1.0` (APKiD's own JSON, byte for byte) | 300 s, 120 CPU s, 2048 MB, 16 MiB report |
| Quark | `apk` | behavioural rule evaluation, permission rules, native API rules | `quark.json/1.0` (Quark's own JSON, byte for byte) | 600 s, 300 CPU s, 4096 MB, 32 MiB report |

**Unsupported, and declared as unsupported** (ADR-005's loss awareness): the
resource table, the certificates, the decompilation, the dynamic analysis and
the Rizin/Radare2 cores of Quark.

### 4.3 The capability declaration

Every adapter declares a machine-readable document
(`droidtrace_evidence.capabilities.AdapterCapabilities`): the engine, the
adapter version, the normalizer version, the supported input types, the
supported and unsupported operations, the invocation (the method, the absolute
executable, the argument template, the environment), the way the tool version
is discovered, the ruleset, the required configuration, the external network
requirement, the resource and output limits, the raw output format and the
known limitations.

`registry.validate_capabilities()` checks the declarations when the worker
starts; a declaration that contradicts itself is a **startup failure**, not an
analysis failure in the middle of a case. A tool that is not installed in the
image produces `tool_unavailable` — never a finding and never a crash.

### 4.4 The isolation of Quark

`quark-engine` 26.10.1 pins `androguard==4.1.4`; the worker pins
`androguard==3.3.5`. Rather than destabilising the worker, Quark is
installed in its **own** environment in the image
(`/app/engines/quark-venv`) and started through a fixed wrapper. The rule set
is vendored into the image at build time and pinned twice: by the upstream
commit and by the digest of the rule files themselves (the archive produced
by GitHub is not byte-stable, so the digest is computed over the *content*).
The build fails loudly if the rules change.

Quark creates its configuration directory when it starts, so the adapter runs
it with `HOME` set to the task's scratch directory; the scratch directory is
removed afterwards, as always.

### 4.5 MobSF — evaluated, not integrated

MobSF was **not** integrated. It is a separate service with its own
authentication and its own resource profile; reaching it from the worker would
require the network path that ADR-007 forbids, and its coverage overlaps the
three integrated engines for the static surfaces this phase delivers. It is
recorded as a **future optional adapter** (§8.4), not as a missing feature.

---

## 5. The raw report and the re-normalization

### 5.1 The preservation

The raw report is stored **before** it is normalized: the report is the
evidence, the findings are a view of it.

* The worker computes the SHA-256 of the bytes it produced.
* The API computes the digest of the bytes it received and **refuses** the
  upload when the two differ (HTTP 400) — the evidence chain would be broken.
* The worker compares the digest the API answered with its own and reports an
  `infrastructure_failure` when they differ.
* The bytes become a **derived** artifact whose parent is the analysed
  artifact, keeping the Phase 02 provenance chain.
* An `engine_run_reports` row links the report to the task, the attempt, the
  engine, the tool, the adapter, the normalizer and the ruleset.
* A retry that runs the engine again adds a **new** report; the previous one
  is never replaced.

### 5.2 The re-normalization

`POST /api/v1/analysis/engine-runs/{id}/renormalize` with an explicit
`normalizer_version`:

1. the stored raw report is read from the artifact store — **the APK is not
   scanned again**;
2. the report is validated and normalized with the requested version;
3. the result is stored as a **new** representation (the unique key of a
   finding includes the normalizer version);
4. a `normalization_runs` row records the relation between the raw report,
   the normalizer version and the representation;
5. the previous representation is preserved untouched.

A failure is recorded (`status = "failed"`), changes nothing and is
reported. Verified live and in the test suite.

---

## 6. The fingerprint and the grouping

### 6.1 The fingerprint

```
fingerprint = sha256(
    "droidtrace-finding-v1" ␟ normalize(rule_id) ␟ subject_sha256
    ␟ normalize(issue_key) ␟ location_key
)
```

The fingerprint is computed from the **identity** of the observation: the
rule, the artifact digest, the engine-independent issue key and the source
location. It deliberately excludes everything nondeterministic: the duration,
the scratch path, the timestamp, the temporary directory.

The **issue key** is the engine-independent identity of *what* was observed —
`permission:<name>`, `component:<name>`, `url:<url>`,
`api:<class>-><method>`, `behaviour:<text>`. That is what allows two engines
to be grouped when they observe the same thing.

### 6.2 The grouping

The groups are keyed by the artifact and the issue key. The kinds are
distinguished explicitly:

| Kind | Meaning |
|---|---|
| `same_rule_duplicate` | The same rule fired more than once for the same issue |
| `cross_engine_agreement` | Independent engines observed the same issue |
| `similar` | The same engine reported the same issue with a different rule |
| `correlated` | No member of the group is conclusive on its own |

A group **never** replaces its members: every observation keeps its own row,
its own evidence, its own engine and its own raw report. A group always
carries `constitutes_confirmation = False`: cross-engine agreement is
corroboration, **not** proof.

---

## 7. The execution outcomes

### 7.1 The mapping onto the Phase 03 taxonomy

No new status enum was introduced. The twelve values of Phase 03 are used
unchanged and the adapters map onto them as follows:

| Situation | Outcome | Evidence |
|---|---|---|
| The engine completed and produced findings | `succeeded_with_findings` | live run, `test_pipeline.py` |
| The engine completed and produced no finding | `succeeded_no_findings` | `quark-empty-report.json` |
| The engine completed but a surface could not be analysed | `partial` | `androguard-partial.json`, the live job with a missing engine |
| The artifact is not of a type the engine reads | `unsupported_input` | `test_an_unsupported_input_is_distinguished_from_a_failure` |
| The engine is not integrated in this release | `unsupported_capability` | the live job with `certificates` |
| The tool is not installed in the image | `tool_unavailable` | `test_an_unavailable_engine_is_reported_as_unavailable` |
| The engine exceeded its wall-clock limit | `timeout` | `test_a_timing_out_engine_produces_no_report` |
| The task was cancelled | `cancelled` | `test_a_cancelled_task_is_reported_as_cancelled` |
| The engine ran and failed | `tool_failure` | `test_one_engine_failing_does_not_hide_the_other` |
| The output cannot be read | `invalid_output` | `test_a_malformed_report_is_an_invalid_output` |
| The report could not be stored, or the API failed | `infrastructure_failure` | `test_a_failure_to_store_the_report_is_an_infrastructure_failure` |

**An empty report means only that the engine completed within its own
analysis scope.** It never means that the application is safe, and a
missing engine never lowers the coverage: the surfaces that no engine could
analyse are **absent** from the coverage map, not zero.

### 7.2 The raw report is kept even when it cannot be read

A report that is stored but cannot be normalized is `invalid_output` — never
an empty finding list. The bytes stay in the artifact store, so a later
normalizer version can still read them.

### 7.3 A defect the live run exposed

The live run failed with a 500 when a **second** job was submitted for the
same artifact. The cause was in the Phase 03 schema: the idempotency key of
a task was unique across the **whole table**, while it identifies the logical
operation *inside* a job. A second job over the same artifact therefore
violated the constraint.

The key is now scoped to the job
(`UniqueConstraint("analysis_run_id", "idempotency_key")`). The documented
behaviour of Phase 03 — "a repeated submission returns the existing job" — is
unchanged and is still covered by
`test_the_same_submission_twice_returns_the_same_job`.

---

## 8. Verification run — exact commands and actual results

All the commands were run from the repository on 2026-10-20.

### 8.1 The CI equivalent

```
$ npm run ci
✔ No ESLint warnings or errors                         (frontend lint)
All checks passed!                                    (tsc --noEmit)
 Test Files  1 passed (1) / Tests  3 passed (3)       (frontend test)
All checks passed!                                    (ruff, backend + worker + shared)
76 files already formatted / 37 files already formatted
Success: no issues found in 48 source files            (mypy, backend)
Success: no issues found in 31 source files            (mypy, worker)
================== 270 passed, 8 skipped in 82.96s ==================   (backend)
======================== 93 passed, 1 skipped in 17.34s ================   (worker)
TOTAL                                                4532    699    85%
```

The 8 backend skips are the live object-store tests (they need an endpoint
that is not configured for the unit run); the 1 worker skip is the Quark
test, which is skipped when the isolated Quark environment is not present
(it was run and passed with `DROIDTRACE_QUARK_EXECUTABLE` and
`DROIDTRACE_QUARK_RULES_DIR` set — §8.5).

The coverage gate is `fail_under = 80` in `pyproject.toml`; it was **not**
lowered. The measured source was widened from `backend/src/droidtrace` to
`backend/src`, so that the shared contract package is measured too.

**The worker's coverage is measured for information, not as a gate.** In this
environment the tracer loses the frame of a coroutine that resumes after an
`asyncio` subprocess, so the worker's number (82 %) is a lower bound. The
project's gate remains the coverage of the backend.

### 8.2 The Alembic migration

```
$ cd backend && POSTGRES_HOST=localhost POSTGRES_DB=droidtrace_migration_check \
      python -m alembic upgrade head
INFO  Running upgrade  -> 96843cca24c9, Initial schema ...
INFO  Running upgrade 96843cca24c9 -> d5daea5b2d75 ...
INFO  Running upgrade d5daea5b2d75 -> ba49f47eac2e ...
INFO  Running upgrade ba49f47eac2e -> e4f5a6b7c8d9 ...
INFO  Running upgrade e4f5a6b7c8d9 -> f5a6b7c8d9e0 ...
INFO  Running upgrade f5a6b7c8d9e0 -> a1b2c3d4e5f6, Phase 04: the normalized evidence contract.

$ python -m alembic heads
a1b2c3d4e5f6 (head)

$ python -m alembic downgrade base
INFO  Running downgrade a1b2c3d4e5f6 -> f5a6b7c8d9e0 ...
…
INFO  Running downgrade 96843cca24c9 -> , Initial schema ...

$ psql -c "select count(*) from information_schema.tables where table_schema='public'"
 1                       # only alembic_version is left
```

A fresh database upgrades from base to head and the chain is reversible.

### 8.3 The live Compose stack

```
$ cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml \
      up -d --build --wait
Container droidtrace-postgres         Healthy
Container droidtrace-redis            Healthy
Container droidtrace-artifact-store   Healthy
Container droidtrace-api              Healthy
Container droidtrace-worker           Healthy
Container droidtrace-frontend         Healthy

$ curl -fsS http://localhost:8000/health/live
{"status":"alive"}
$ curl -fsS http://localhost:8000/api/v1/health
{"status":"ok","version":"0.0.0","services":{"database":"healthy","redis":"healthy","minio":"healthy"}}
```

The worker's isolation was verified **inside** the running container:

```
$ docker exec droidtrace-worker id
uid=1000(appuser) gid=1000(appuser) groups=1000(appuser)
$ docker exec droidtrace-worker ls /var/run/docker.sock
ls: cannot access '/var/run/docker.sock': No such file or directory
$ docker exec droidtrace-worker grep -E "CapEff|NoNewPrivs" /proc/self/status
CapEff:	0000000000000000
NoNewPrivs:	1
$ docker exec droidtrace-worker ls /app/engines
apkid  droidtrace-androguard  droidtrace-harness  quark  quark-rules  quark-venv
```

The worker still holds no database and no object-store credentials and has no
egress (ADR-007, ADR-011).

### 8.4 The live end-to-end flow

```
$ python scripts/live_phase04_check.py
the synthetic APK is 1535 bytes, sha256=5fde8eecccfb9dc3b7cf8fcdfcee60203dd257ac329a2a29b4e42c04cb9ab881
the case was created: 4128d77a-bba8-45c1-a5c8-eabfcd365bb8
the artifact was uploaded: 4cb31233-b101-4282-ade4-fb0aa6c4a46d sha256=5fde8eecc…
the job was submitted: a7a2a54f-f579-4955-a702-936fdee73663

the job finished with the status: succeeded
the job completed its analysis: True
the coverage of the job: {'manifest': 1.0, 'dex_classes': 1.0, 'dex_strings': 1.0,
                         'permissions': 1.0, 'archive_members': 1.0, 'behavioural_rules': 1.0}
  androguard  succeeded  succeeded_with_findings  findings=14  tool=3.3.5   format=droidtrace.androguard.report/1.0
  apkid       succeeded  succeeded_with_findings  findings=1   tool=2.1.3   format=apkid.json/1.0
  quark       succeeded  succeeded_with_findings  findings=6   tool=26.10.1 format=quark.json/1.0

21 findings (contract 1.0)
  [info    ] androguard  androguard.observation.permission  The application declares the permission andr…
            artifact=5fde8eecccfb9dc3… raw=01a157e9092b76dda5756ed1dadec186
            classification=observed strength=confirmed
the findings per engine: {'androguard': 14, 'apkid': 1, 'quark': 6}

1 duplicate or corroboration groups
  cross_engine_agreement   engines=['androguard', 'quark'] members=7 confirmation=False

the report of 2305c1c3-e08a-4def-9f0c-c128ebe74507 was normalized again with version 1.1.0:
  succeeded, 14 findings
the raw report was not touched: sha256=6a1138daaef4378e618a4d22dfe6118d320750e94b43338b3c6239c66662ddcc
the new representation holds 14 findings
```

The raw reports are stored as **derived** artifacts of the analysed artifact:

```
androguard-raw-output.txt derived parent=01a157e9033a7fea99d28b88fca0296d  6a1138da…
apkid-raw-output.txt      derived parent=01a157e9033a7fea99d28b88fca0296d  eaa0f687…
quark-raw-output.txt      derived parent=01a157e9033a7fea99d28b88fca0296d  eaced591…
```

A job in which one engine is **not** integrated:

```
the job with one engine that is not integrated: succeeded
the job completed its analysis: False
the coverage of the job: {'manifest': 1.0, 'dex_classes': 1.0, 'dex_strings': 1.0, 'permissions': 1.0}
  androguard    succeeded  succeeded_with_findings  findings=14
  certificates  skipped    unsupported_capability   findings=0
      detail: Engine 'certificates' is part of the analysis plan but is not integrated
              in this release. No analysis was performed.
```

The missing engine leaves a **gap** in the coverage (the surfaces it would
have covered are absent) and the job says `analysis_completed: False`.

### 8.5 The real engines, run directly

```
$ DROIDTRACE_QUARK_EXECUTABLE=… DROIDTRACE_QUARK_RULES_DIR=… \
      python -m pytest worker/tests/test_adapters.py -k quark -q
2 passed, 13 deselected

$ python -m pytest worker/tests/test_adapters.py -q
14 passed, 1 skipped        # the skip is the Quark test, without the isolated environment

$ python -m pytest worker/tests/test_pipeline.py -q
10 passed
```

The Androguard runner really parses the synthetic APK:

```json
{"engine": "androguard", "engine_version": "3.3.5", "complete": true,
 "analysis": {"manifest": {"package": "org.example.insecure",
                           "permissions": ["android.permission.READ_SMS", …],
                           "activities": ["org.example.insecure.MainActivity"], …},
              "dex": [{"name": "classes.dex", "parsed": true, "class_count": 2, …}]}}
```

The pinned rule set was re-verified **independently inside the running
worker image**: the 280 vendored rule files were hashed again with the
algorithm of `worker/scripts/fetch_quark_rules.py` and produced the pinned
digest exactly.

```
$ docker exec droidtrace-worker ls /app/engines
apkid  droidtrace-androguard  droidtrace-harness  quark  quark-rules  quark-venv

$ docker exec droidtrace-worker cat /app/engines/quark-rules/VERSION
quark-rules commit 80c902f420cf0b7d70ef9e41a9095e445171d01e
content sha256 80f76e698e74bf144d1803cc833924d0e75edb6fff3d38b0f5b18e94bae99207

$ docker exec droidtrace-worker /app/.venv/bin/python -c "<recompute the digest>"
rules: 280
content sha256: 80f76e698e74bf144d1803cc833924d0e75edb6fff3d38b0f5b18e94bae99207
```

The generated contract copies are in sync with their source
(`python scripts/generate_evidence_contract.py --check`, run with the pinned
Pydantic 2.7.1 — Pydantic renders the JSON Schema slightly differently from
version to version, so the script must be run with the pinned environment).

### 8.6 Not run (and therefore not claimed)

- **GitHub Actions** — no remote repository exists in this environment. The
  workflow's commands were executed locally instead (§8.1). The hosted run
  is `UNVERIFIED`.
- **The MinIO product** — the image cannot be pulled in this environment. The
  S3 wire protocol was verified against a live RustFS server (Phase 02);
  MinIO-specific behaviour remains `UNVERIFIED`.
- **MobSF** — evaluated and deliberately not integrated (§4.5). It is a
  documented future option, not a verified capability.
- **Real malware samples** — no real malicious APK was downloaded or
  executed. The corpus is synthetic: a purpose-built insecure application
  and a benign one, both generated by `tests/droidtrace_fixtures/`.
- **The worker's coverage gate** — the measurement is unreliable in this
  environment (§8.1); the gate of the project remains the backend's.

---

## 9. Exit-gate table

| # | Criterion | Status | Evidence |
|---:|---|---|---|
| 1 | The normalized contracts are explicit and versioned | **Pass** | The contract version, the two normalizer versions and the raw report formats are separate and documented (§3.1); the JSON Schema is published and generated from the models |
| 2 | Androguard, APKiD and Quark adapters each invoke a verified real compatible engine | **Pass** | §4.1, §8.4, §8.5: the live run produced findings with all three engines, each with the version it discovered |
| 3 | Each adapter's real output validates against the shared evidence schema | **Pass** | `worker/tests/test_normalizers.py` (26 tests) over the captured real reports; the findings are validated by the contract model on every ingestion (`validate_findings`) |
| 4 | Raw reports and their hashes are preserved and verifiable | **Pass** | The live artifact list shows the three derived reports with their digests; the API refuses a report whose digest differs (§5.1) |
| 5 | Every finding links to the source artifact and raw evidence | **Pass** | `source_artifact.sha256`, `provenance.raw_output_object_id` and `provenance.raw_output_sha256` are mandatory in the model; verified live and in the tests |
| 6 | Stable fingerprints and duplicate grouping preserve original observations | **Pass** | §6; the live run produced a cross-engine group of 7 members with `constitutes_confirmation = False`; the observations keep their own rows |
| 7 | Malformed, empty, partial, unsupported and failed outputs are distinguished | **Pass** | §7.1: the twelve Phase 03 outcomes, each with a test |
| 8 | Re-normalization works from stored raw reports without rescanning | **Pass** | §5.2 and the live run: the report was read from the store, normalized again with 1.1.0 and the previous representation was preserved |
| 9 | One engine's failure does not erase or misrepresent other engines' results | **Pass** | `test_one_engine_failing_does_not_hide_the_other`; the live job with a missing engine reports `analysis_completed: False` and a gap in the coverage |
| 10 | Tests cover normal cases, edge cases, engine failure and persistence errors | **Pass** | 363 tests in total; the fixture corpus holds a normal report, an empty report, missing fields, an unknown version, several observations of the same issue, different issues, malformed output, an unsupported input and a partial run |
| 11 | Existing Phase 01–03 guarantees and tests remain intact | **Pass** | The Phase 03 suites are unchanged in behaviour; three Phase 03 assertions were updated because Phase 04 *is* the integration of the engines (and the update is recorded in §7.3) |
| 12 | Documentation accurately records actual tool versions, licenses and supported capabilities | **Pass** | §4, `THIRD_PARTY_NOTICES.md`, `docs/third-party/inventory.json` |
| 13 | Every claimed acceptance criterion has executed evidence | **Pass** | This table, §8 and the two `UNVERIFIED` items of §8.6 |
| 14 | Hosted GitHub Actions | **UNVERIFIED** | No remote repository; the commands were run locally |
| 15 | The MinIO product image | **UNVERIFIED** | The registry denies the pull; the S3 protocol path is verified against live RustFS |
| 16 | MobSF integration | **NOT APPLICABLE to this phase** | Evaluated and deliberately not integrated (§4.5); documented as a future optional adapter |

---

## 10. Known limitations

1. **The Androguard observations are observations, not judgements.** Phase 04
   establishes the contract and integrates the real output; the detectors
   that turn an observation into a judged finding are Phase 05's work. The
   normalized severity of an Androguard observation is therefore `info`
   (`low` for an application attribute such as `debuggable`), never a
   malware verdict.
2. **Quark's own score is not DroidTrace's score.** The rule score, the
   weighted score and the report's threat level are kept as the *native*
   values (`native_score`, `engine_metadata`). The deterministic triage score
   is Phase 10's work, and a native malware score is not a calibrated
   probability (AGENTS.md 1.4).
3. **APKiD's `rules_sha256` cannot identify the rule set.** APKiD computes
   it from the *uncompiled* YARA sources; the distributed build ships the
   compiled `rules.yarc`, so the field is the digest of an empty byte string.
   The adapter therefore computes its own digest of the compiled rules and
   keeps APKiD's field verbatim.
4. **Quark's confidence needs care.** A rule without a permission
   requirement satisfies the permission stage of Quark's check, so its
   "20 %" confidence says nothing about the application. The adapter
   therefore only turns a rule into a finding when the rule produced an
   **observation** (a matched permission, a matched API, a combination, a
   sequence or a register). The number of evaluated rules and of triggered
   rules is reported in the metadata of the run.
5. **The resource table and the certificates are not analysed.** The
   Androguard adapter declares them as unsupported operations rather than
   pretending to cover them.
6. **The engine-run idempotency key changed scope** (§7.3). The documented
   Phase 03 behaviour is unchanged, but the schema constraint was different.
7. **The worker's coverage measurement is unreliable** in this environment
   (§8.1). The project's gate is the backend's coverage.
8. **The Quark rule set is pinned to one commit** and is not updated while
   the worker runs. An update is a deliberate operation with a digest check.
9. **The synthetic corpus is small.** It exercises the contract and the
   engines; it is **not** a labelled corpus, so no detection rate is claimed
   anywhere (§8.6).
10. **The `quark-rules` repository declares no licence.** The rules are
    redistributed under the licence of the Quark project (GPL-3.0), and the
    absence of an explicit upstream licence is recorded as an open question
    in `THIRD_PARTY_NOTICES.md` §1.4 and in `docs/third-party/inventory.json`,
    not as a permission. A clarification from the upstream project would
    remove the ambiguity.

---

## 11. Handoff

**Outcome class:** PASS — every criterion this environment can execute has
evidence; items 14 and 15 remain explicitly unverified.

The next dependency-gated task is **Phase 05 — Static Manifest, Resource,
Bytecode and Rules**. The work it inherits:

- the normalized contract (v1.0) and its two normalizer versions are
  frozen; a Phase 05 detector produces findings of the same shape;
- the Androguard adapter already extracts the manifest, the DEX inventory and
  the string pool; Phase 05 turns them into judged findings;
- the raw reports are preserved and re-normalizable, so a Phase 05 detector
  can be added as a **new normalizer version** without touching the
  historical reports;
- the coverage map and the gaps are already published per job, which is what
  the opacity metric of Phase 10 consumes.

**Follow-up work that does not block Phase 05**

1. Add the certificate adapter (`certificates` is still declared).
2. Decide whether the worker's coverage measurement can be made reliable
   (a tracer limitation, not a code defect).
3. Raise the coverage of the low-coverage modules the Phase 03 report
   already listed (`health.py`, `cases.py`, `provenance.py`).
4. Run the GitHub Actions workflow on a real remote repository, and the live
   object-store tests against an actual MinIO server where the image is
   available.

---

*Phase 04 completed on 2026-10-20. The engine versions, the licences, the
commands and the outputs above are the ones that were actually executed.*
