# ADR-012: One Shared Evidence Contract, Separate Normalizer Versions, and Isolated Engine Environments

**Status:** Accepted
**Date:** 2026-10-20
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 04 — Evidence Contract & Engine Adapters
**Amends:** ADR-005 (§1 registry location, §3 adapter interface, §4 Androguard integration, §6 raw-output flow)

## Context

ADR-005 decided *what* the normalized evidence contract is and *why* it is
needed. It did not settle three things that only became concrete while the
contract was implemented against the real engines:

1. **Where the contract lives.** ADR-005 §1 named the registry
   `backend/src/droidtrace/evidence/contract/v{major}/` — a path *inside the
   backend*. The implementation put it in `shared/evidence-contracts/` and
   made the backend a **consumer**, not the owner. The reason is ADR-001: the
   backend and the worker are independent components with separate virtual
   environments, separate lock files and separate Docker images. Neither may
   depend on the other, so a contract that only the backend can see cannot be
   used by the worker without copying it anyway.

2. **Which version number means what.** ADR-005 §1 asks for "contract
   version … findings carry contract version" and §6 asks for
   "re-normalization: raw output preserved → re-run adapter v2 on old
   artifacts". Both are real requirements, but they are **two different
   axes**. The *shape* of a finding and the *mapping* from a raw engine report
   to findings change for different reasons and at different rates. With one
   version number, adding an optional field to the mapping would look like a
   change to the shape, and re-normalizing an old report would look like a
   contract migration.

3. **How an engine that cannot be pinned to the worker's dependencies is
   integrated.** The worker pins `androguard==3.3.5`. The current Quark
   release (`quark-engine` 26.10.1) requires `androguard==4.1.4`. ADR-005 §4
   assumed the Androguard adapter would use "Python API directly in worker"
   and that Quark would be a plain subprocess of the worker's environment.

Two further facts from the implementation shape the decision:

* **Both components need the contract.** The worker normalizes the report it
  just produced; the backend normalizes a *stored* report again on request
  (`POST /api/v1/analysis/engine-runs/{id}/renormalize`). The normalizers
  therefore cannot live in only one of them.
* **The worker's execution model is supervised subprocess execution.**
  ADR-011 established that every engine runs as a child process with a
  process group, a wall-clock limit and resource limits. A library that
  parses an untrusted APK *inside* the worker process violates that model: a
  parser crash or a pathological input takes the orchestrator with it, and
  the memory limit cannot be applied to a library call.

## Decision

### 1. The contract has exactly one source of truth, and the components get generated copies

```
shared/evidence-contracts/python/droidtrace_evidence/   <- the source of truth
        |  scripts/generate_evidence_contract.py
        +--> backend/src/droidtrace_evidence/            <- generated copy
        +--> worker/src/droidtrace_evidence/             <- generated copy
        +--> shared/evidence-contracts/evidence-contract-v1.schema.json
```

* The package in `shared/evidence-contracts/python/` is the **only** place
  the contract is edited.
* `scripts/generate_evidence_contract.py` copies it into the two components
  and writes the JSON Schema. The copies are **never** hand-edited; a test
  (`backend/tests/test_evidence_contract.py`) runs the script with `--check`
  and fails when a copy has drifted.
* The JSON Schema is **generated from the models**, not the other way round.
  There is therefore exactly one definition of the shape, and the published
  schema cannot describe a different shape than the code.
* This satisfies ADR-001's rule that `shared/` holds *generated* contracts
  only: the hand-written source lives in the shared tree, and every artefact
  that a component consumes is generated from it.

### 2. Three version axes, not one

| Version | Value | Governs | Semantics |
|---|---|---|---|
| **Contract version** | `1.0` | the *shape* of a normalized finding | MAJOR is breaking (a migration is required), MINOR only adds optional fields |
| **Normalizer version** | `1.0.0`, `1.1.0` | the *mapping* from a raw report to findings | a new version produces a **new** representation; it never overwrites an issued one |
| **Raw report format** | `droidtrace.androguard.report/1.0`, `apkid.json/1.0`, `quark.json/1.0`, `droidtrace.generic.stdout/1.0` | the *input* of a normalizer | a report whose format is unknown is **refused**, never guessed |

The version a finding carries is the pair (contract version, normalizer
version). The unique key of a stored finding includes the normalizer
version, so the two representations of one raw report coexist and the older
one stays readable. A normalizer change is therefore **not** a contract
migration, and a contract migration does not require re-running an engine.

### 3. The normalizer is first-party code, not adapter code

The normalizers live **in the contract package**
(`droidtrace_evidence/normalizers/`), not in the adapters and not in the
backend. This is what makes the re-normalization path possible at all: the
backend can normalize a stored raw report because it holds the *same*
mapping code as the worker, at the *same* version, without running an engine
and without re-scanning the APK.

The **adapters** (`worker/src/droidtrace/engines/adapters/`) describe *how* to
run an engine and *what* it produced; they do not map the report to findings.
Each adapter declares a machine-readable capability document
(`AdapterCapabilities`); a declaration that contradicts itself is a **worker
startup failure**, not an analysis failure in the middle of a case.

### 4. The raw report is the evidence; the findings are a view of it

* The report is stored **before** it is normalized.
* The worker computes the SHA-256 of the bytes it produced; the API computes
  the digest of the bytes it received and **refuses** the upload when the two
  differ (HTTP 400). The worker compares the digest the API answered with its
  own and reports `infrastructure_failure` when they differ.
* The bytes become a **derived** artifact whose parent is the analysed
  artifact, so the Phase 02 provenance chain is unbroken.
* A retry adds a **new** report; the previous one is never replaced.

### 5. A finding group never replaces its members

Grouping is an *additional* relation over findings, stored in
`finding_groups` / `finding_group_members`. Every observation keeps its own
row, its own evidence, its own engine and its own raw report. A group always
carries `constitutes_confirmation = False`: two engines observing the same
issue is corroboration, not proof (AGENTS.md §1.4).

### 6. An engine that cannot share the worker's dependencies runs in its own environment, inside the same image

`quark-engine` 26.10.1 requires `androguard==4.1.4`; the worker pins
`androguard==3.3.5`. Rather than destabilising the pinned and verified worker
environment, Quark is installed in a **separate virtual environment inside
the worker image** (`/app/engines/quark-venv`) and started through a fixed
wrapper (`/app/engines/quark`). The environment is created **at build time**;
nothing is installed or downloaded at run time (the worker has no egress,
ADR-007).

The Androguard adapter follows the same supervision rule from the other
side: Androguard is a library, so the adapter runs it through a **runner
program** (`droidtrace.engines.programs.androguard_runner`) as a subprocess
under the supervisor, and the runner writes the report
`droidtrace.androguard.report/1.0`. A parser that crashes or hangs is
contained in its own process, with a wall-clock limit and resource limits,
instead of taking the orchestrator with it.

### 7. The rule set is vendored and pinned twice

The Quark rule set is fetched **while the image is built**, pinned by the
upstream commit (`80c902f420cf0b7d70ef9e41a9095e445171d01e`) **and** by the
digest of the rule files themselves
(`sha256:80f76e698e74bf144d1803cc833924d0e75edb6fff3d38b0f5b18e94bae99207`).
The archive GitHub produces is not byte-stable, so the digest is computed
over the *content*. The build fails loudly when the rules change. An update
is a deliberate operation, never an implicit one.

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|---|---|---|---|
| Keep the contract inside the backend (`backend/src/droidtrace/evidence/contract/v1/`, as ADR-005 §1 said) | One obvious home; no generator | The worker cannot import it without depending on the backend, which ADR-001 forbids; a copy in the worker is then just as duplicated as the generated copy — but without the check | Rejected — the contract is used by two components, so it lives in `shared/` |
| One shared package installed into both components (path dependency / workspace) | No copies at all | Couples the install of the backend and the worker; breaks the independent images and the separate lock files; a change in the contract silently changes a component's build | Rejected — ADR-001 keeps the components independent |
| Two hand-maintained copies | No generator step | Silent drift: the two components would disagree about the shape of a finding, and the failure would appear as corrupt data, not as an error | Rejected — the copies are generated and a test asserts they are in sync |
| Publish the JSON Schema and generate the Python models from it | The schema would be the single source | Adds a code-generation toolchain and a schema dialect that cannot express the Pydantic model faithfully; the models would lose their Python idioms | Rejected — the models are the source and the schema is generated from them |
| A contract registry service that both components call | Central versioning | A runtime dependency, a network path (ADR-007), and a new failure mode in the analysis path | Rejected |
| One version number for the contract and the normalizer | Simple | Adding an optional field to a *mapping* would look like a change to the *shape*; re-normalizing an old report would look like a schema migration, and would force a migration path that has no schema change | Rejected — the two axes change for different reasons and are versioned separately |
| Import Androguard directly into the worker process | No extra process; simpler | A parser crash kills the orchestrator; the wall-clock and memory limits of ADR-011 do not apply to a library call; an untrusted APK is parsed in the orchestrator's address space | Rejected — the adapter runs a **runner program** as a subprocess |
| Upgrade the worker to `androguard==4.1.4` so Quark can share it | One environment; simpler image | Unpins a verified, working engine version for a transitive dependency of another engine; an upgrade of the parser changes the findings of every case | Rejected — Quark is isolated instead |
| Run Quark in a separate container | Strong isolation | Requires a container runtime inside the worker, i.e. a Docker socket — explicitly prohibited (AGENTS.md §1.2) | Rejected — a separate virtual environment in the same image gives the needed dependency isolation without a nested runtime |
| Fetch the Quark rules at run time | Smaller image; always current | The worker has no egress (ADR-007); the rules would be unpinned and unverifiable | Rejected — the rules are vendored at build time and pinned twice |
| Let a finding group replace its members | One row per issue; simpler queries | Loses the per-engine observation, the per-observation evidence and the raw report link; cross-engine agreement would be laundered into a single synthetic finding | Rejected — a group is a relation, the members stay |
| Declare the coverage of an unanalysed surface as `0.0` | A complete-looking map | A missing engine would read as "nothing was found there" — a false clean signal | Rejected — an unanalysed surface is **absent** from the map, and the job reports `analysis_completed: False` |

## Consequences

### Positive

- One definition of the shape; the backend and the worker cannot disagree
  about it, and the published JSON Schema cannot drift from the code.
- The normalizer is versioned independently of the contract, so a mapping
  refinement is not a schema migration, and a stored raw report can be
  re-normalized without re-running an engine.
- The re-normalization path is available in both directions: the worker
  normalizes what it produced, the backend normalizes what was stored.
- An engine's crash, hang or memory blow-up is contained in its own process.
- A dependency conflict between two engines costs one virtual environment,
  not the stability of the whole worker.
- The rule set is reproducible: a rebuild with the same digest produces the
  same analysis.

### Negative

- A change to the contract is a **two-step** change (edit the source, then
  run the generator), and a forgotten generator run fails a test rather than
  shipping.
- The generated copies are duplicated bytes in the repository; they are
  excluded from review by convention, not by tooling.
- The worker image carries two Python environments, which makes it larger
  and its dependency audit noisier.
- The Androguard adapter pays for a process boundary per run.

### Neutral

- The Phase 03 outcome taxonomy is reused unchanged; the contract introduces
  no new status enum. A failed engine is `FAILED`, an empty report means
  only that the engine completed within its own scope.
- The engine versions are unchanged by this decision: Androguard `3.3.5`,
  APKiD `2.1.3`, Quark `26.10.1`.

## Validation

- [x] The generated copies are in sync with the source — enforced by
      `backend/tests/test_evidence_contract.py` (the generator is run with
      `--check`).
- [x] The published JSON Schema is generated from the models and is
      validated against the findings that the real engines produce.
- [x] Two normalizer versions coexist on one stored raw report; the previous
      representation stays readable and unchanged (verified live).
- [x] An engine that is not integrated leaves a **gap** in the coverage and
      sets `analysis_completed: False` — verified live.
- [x] The Androguard runner parses the synthetic APK as a **subprocess** and
      writes `droidtrace.androguard.report/1.0`.
- [x] The worker image contains both environments and one rule set:
      `/app/engines/{apkid, droidtrace-androguard, droidtrace-harness, quark,
      quark-rules, quark-venv}`.
- [ ] The upstream licence question of `quark-rules` (no licence file in the
      upstream repository) is still open — recorded in
      `THIRD_PARTY_NOTICES.md` §1.4 and `docs/third-party/inventory.json`.

## References

- ADR-001: Monorepo Structure (the components are independent distributions)
- ADR-003: Artifact Storage (the raw report is a derived artifact)
- ADR-005: Normalized Evidence Contract and Engine Adapters (amended by this ADR)
- ADR-007: External Network Policy (the worker has no egress; nothing is
  fetched at run time)
- ADR-011: Durable Job State Authority and the Worker Interface (the
  supervised execution model)
- Phase 04 report: `docs/reports/PHASE-04-REPORT.md`
- Third-party notices: `THIRD_PARTY_NOTICES.md`,
  `docs/third-party/inventory.json`

---

*Decision recorded during Phase 04. The implementation is in
`shared/evidence-contracts/python/droidtrace_evidence/`,
`scripts/generate_evidence_contract.py`,
`worker/src/droidtrace/engines/`, `worker/Dockerfile` and
`backend/src/droidtrace/services/evidence_service.py`.*
