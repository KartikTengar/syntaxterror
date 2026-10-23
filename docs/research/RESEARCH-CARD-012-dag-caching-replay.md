# RESEARCH-CARD-012 — Analysis Workflow DAG Caching/Replay

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "analysis workflow DAG/caching/replay"; §3.9
- **Related:** Phase 3 (job orchestration, idempotency keys); Phase 4 (engine
  adapters, raw-report digests); Phase 9 (fingerprint/grouping identity);
  Phase 13 (package manifest); plan §3.9 cache-key invariants

## 1. Problem statement

Each analysis is a small DAG over the raw artifact: an artifact digest fans
out to engine runs (androguard, apkid, quark, yara), each engine run's raw
report is normalized, each normalized result produces findings, and findings
are grouped into the case graph. Re-running an unchanged artifact through the
same engine version, rulesets and config currently re-executes the whole pass,
even though the output is determined byte-for-byte by the input digest, the
engine image version, the ruleset/config digest and the environment digest.

The question: can the worker cache a finished engine run (raw report +
normalization result + derived finding digests) under a content-addressed key
and skip the execution while keeping every invariant Phase 3 already enforces
idempotency, fencing, raw-output immutability, audit, and honest failure
states), so that a cache *hit* is provably equivalent to a fresh run and a
cache *miss* is indistinguishable from today?

The plan's boundary (§3.9) is strict: cache only when the input digest, tool
version, ruleset/config digest, environment version, and relevant external
dataset snapshot match; a cache hit must be traceable and invalidated safely.
Caching without those five components is not a cache — it is a stale read.

## 2. User value

- A re-analyzed APK (or a case reopened after a worker restart) reuses prior
  engine outputs instead of re-running them, cutting worker time for the common
  "same inputs, same versions" case to the cost of a store lookup.
- A cache hit carries the full provenance chain: which engine version, which
  ruleset digest, which environment digest produced each cached finding, so an
  analyst can see the cache line the same way they see a fresh run.
- A cache *miss* or *eviction* is a visible state transition, not a silent one:
  the job falls through to execution exactly as today.

## 3. Dependency graph

- Phase 2 content-addressed immutable store — the cache entries are
  digest-keyed blobs; a content-addressed store is the natural home for them.
- Phase 3 job lifecycle and idempotency (`compute_job_idempotency_key`,
  lease/fencing) — the cache lookup is part of job claiming, and a cache hit
  must still produce a job record in the same terminal state as a fresh run.
- Phase 4 engine adapters and the evidence contract — the cache key includes
  the engine image digest, the raw-output format version, and each ruleset's
  content digest (already pinned in `inventory.json`).
- Phase 9 fingerprint/grouping identity — findings must carry a stable
  finding key so a cached finding and a re-scanned finding are identical.
- Phase 13 package manifest model — the same "canonical inputs → digest"
  pattern applies to the cache key construction.
- **Missing:** no cache layer exists yet. The worker writes raw outputs to the
  artifact store as derived artifacts of the input, but nothing reads them
  back to skip execution. Adding that read path is the work.
- **External dataset snapshot** — if any engine depends on an external dataset
  (e.g. a YARA pack update, a TI snapshot), the dataset's content digest
  becomes part of the key. This is a design requirement, not a blocker today,
  but it means the cache key cannot be finalized without a named dataset
  snapshot mechanism (card 007/008 corpus model).

## 4. Evidence to be produced (if built)

- A **cache-key schema**: a deterministic digest over `(input_artifact_digest,
  engine_name, engine_version_digest, ruleset_config_digest,
  environment_digest, dataset_snapshot_digest)`. Every component is a digest,
  never a timestamp or a wall-clock value.
- A **cache entry format**: the stored raw report digest + the stored
  normalized finding digests + the engine run's outcome enum + the cache-key
  components for traceability. Written only by a worker that *just* produced
  the run.
- A **hit/miss audit trail**: the job record records `engine_cached: true` (and
  the cache-key components) or `engine_cached: false` (a fresh run), and the
  decision is reproducible from the entry.
- A **safe invalidation path**: a `cache_invalidation` event with a reason
  (environment upgraded, ruleset rotated, dataset snapshot changed) that
  marks affected entries stale; old entries are not silently reused.

## 5. False-positive modes

- **Stale cache under an implicit dataset change.** If the cache key ommits an
  external dataset digest (e.g. a YARA pack silently updated), a hit returns
  a finding from the old pack. Mitigation: the key must include every external
  input digest; omitting one is a schema violation that fails the build of the
  key, not a silent cache hit.
- **Cache hit across a config-only change.** A rules-subset change that did not
  alter the engine image but did alter a config flag must miss. Mitigation:
  the config digest is part of the key, and the config digest covers the exact
  rule selection and flags, not the engine version alone.
- **Partial reuse of a multi-engine run.** A DAG with five engines where only
  three are cacheable (two depend on a revoked dataset) must not silently run
  two fresh and reuse three without the audit trail stating it. Mitigation:
  each engine run has its own cache key and its own `engine_cached` field.
- **Eviction mistaken for a clean result.** A cache miss under memory pressure
  is a fresh run, not "no findings"; the outcome enum is preserved verbatim,
  only the execution path differs.

## 6. Resource budget

- Cache entries are raw reports (already produced and stored by Phase 4) plus
  a small normalization record — no additional artifact size beyond what the
  store already holds.
- Cache key computation is a digest over a small fixed set of digests: O(1)
  per engine run, sub-millisecond.
- Cache hit lookup is a single store GET by digest: ≤ the Phase 2 raw-object
  fetch time (no separate budget claimed until measured).
- Memory budget is inherited from Phase 3's per-task cgroup limits; the cache
  adds no in-memory structure that is not already present.

## 7. Upstream / literature review (to complete when work starts)

- Content-addressed storage and caching (IPFS/libipld, Nix) for the
  input-digest → output pattern.
- Build systems (Bazel/Skyframe, Buck2) for DAG invalidation under partial
  input change.
- Academic work on deterministic memoization in analysis pipelines.
No upstream tool is assumed; the cache key schema is a first-party design
decision that must be consistent with the existing artifact store and the
Phase 13 package manifest model.

## 8. Licences

No new third-party dependency is anticipated. The cache is a layer over the
existing Phase 2 artifact store; any tooling chosen during implementation must
be added to `docs/third-party/inventory.json` with version, pin and licence.

## 9. Dataset requirements

None. The cache key is defined over digests of already-existing inputs; the
correct behavior can be demonstrated with the existing Phase 4 fixture corpus
(identical inputs and versions → cache hit; one component changed → cache
miss).

## 10. Test plan

- **Key determinism:** two fresh runs with identical inputs produce the same
  cache key and the hit path is exercised.
- **Key sensitivity:** each of the six key components (input, engine,
  ruleset, environment, dataset snapshot) changed independently must produce a
  *different* key and a cache miss.
- **Outcome preservation:** a cache hit produces the same finding digests,
  the same outcome enum, and the same audit trail as a fresh run.
- **Invalidation:** after a `cache_invalidation` event, the entry is refused
  and a fresh run is performed.
- **Eviction under pressure:** a full cache degrades to a miss, not a false
  "no findings".
- **Audit:** the job record records `engine_cached: true/false` and the cache
  key components used.

## 11. Acceptance threshold

Ship only when: (a) the cache key schema is documented and includes all six
digest components, none of them a timestamp; (b) the hit path preserves every
finding digest, outcome enum and provenance attribute of a fresh run; (c)
each key component changed independently forces a miss; (d) invalidation is
explicit and auditable; (e) the audit trail records the cache decision on the
job record. Until then, every run executes freshly as Phase 3 does today; the
card's value is the documented design that a future implementation must
follow, not a feature claim.
