# ADR-018: Offline-First Threat Intelligence and Case-Scoped Provider Lookups

**Status:** Accepted
**Date:** 2026-10-23
**Deciders:** Architecture, security, backend
**Technical Story:** Phase 14 — threat intelligence and data lifecycle

## Context

DroidTrace must enrich indicators without making network access a prerequisite for analysis. It must also keep a sample's existence from leaking to a third party, distinguish a negative answer from an unavailable or stale one, and retain enough provider provenance to explain a result later.

The phase plan names offline snapshots, fixed provider clients, per-indicator consent, separate provider states, bounded caching, and case deletion/export. It does not name providers or mandate a live external service. ADR-007 forbids egress by default. OQ-007 (mandated feeds/STIX profile) remains unresolved, so the importer must accept a documented subset rather than claim general STIX conformance.

## Decision

### Offline path is the primary path

- The deployment accepts an uploaded **STIX 2.1 JSON bundle** and imports a bounded equality subset. The supported object/property pairs are file hashes, URL, domain, IPv4, IPv6 and email. Compound patterns, unknown object types and unsupported hash algorithms are counted and warned about, never approximated.
- Canonicalisation and the SHA-256 comparison digest are the same ones used by the Phase 9 indicator normalizer (`droidtrace-indicator-v1`). A match is an identity, not a string coincidence.
- One snapshot is active at a time. Import and activation are separate, administrator-only, audited operations. Importing a bundle with the same SHA-256 is idempotent.
- The snapshot records source, source version, licence, redistribution notes, schema version, bundle digest, validity window, object/indicator/skipped counts and checksum status. Offline matching is a separate operation from any provider call.
- `valid_from`/`valid_until` are enforced for the snapshot and matched indicators. A result outside the validity window is reported as `stale` with a reason; it is never a hit or a miss. A case with no graph indicators is `not_queried`, never a miss.
- No snapshot is bundled or fetched at run time. `miss` means the active snapshot was queried and contained none of the case digests; it is not a benign verdict.

### External lookup is a separate, consented operation

- Only two adapters exist: MalwareBazaar (`sha256` only) and URLhaus (`url` or `domain`). Their URLs are constants; the caller cannot supply an endpoint, path, redirect target or query template.
- The request carries only the canonical indicator value and the provider credential. It never carries APK/DEX bytes, a trace, a report or an evidence bundle. A lookup value is not persisted in clear: query history stores its type and digest.
- Both `EXTERNAL_CALLS_ENABLED` and `THREAT_INTEL_ENABLED` must be on, the provider must be enabled, and a credential must exist. Each request additionally requires consent and a consent reference. Enabling a provider requires an administrator to accept its recorded terms.
- Responses are reduced to a fixed summary; the raw third-party document is not retained. The summary's digest, provider version, source record, HTTP status, duration, query digest, consent flag/reference and status are recorded.
- The state vocabulary is `hit`, `miss`, `not_queried`, `disabled`, `stale`, `rate_limited` and `error`. A definitive hit/miss may be cached. A timeout, rate limit or provider error uses the last cache entry as `stale` when one exists and otherwise returns `error`/`rate_limited`; it never becomes a miss.
- Cache entries are **case-scoped**, so a lookup in one case cannot reveal that another case already looked up the same value. They are encrypted with AES-256-GCM under a deployment key (`INTEL_CACHE_ENCRYPTION_KEY`); a missing or malformed key refuses the external call. TTL is bounded by `INTEL_CACHE_TTL_SECONDS`. Purging a case cache is audited and does not rewrite query history.
- Offline matching and local analysis do not depend on provider availability. Provider calls are user actions, not part of the analysis job.

### Lifecycle and authorization

- Every intelligence route resolves the case through the Phase 11 authorization service. Snapshot/provider/YARA configuration requires the `admin` role; case reads and exports require case access. Global feed contents are readable by authenticated principals but carry their licence and redistribution notes.
- Case-owned query rows and cache entries cascade with the case. Snapshot and YARA-pack rows are deployment-global. Permanent deletion writes durable tombstones; a backup made before deletion cannot be restored, and shared bytes referenced by another artifact are preserved.
- The intelligence JSON export contains matches, snapshot provenance, licences and query metadata with digests, not raw lookup values or cache ciphertext. The Phase 13 portable package remains the case-level export of reports and evidence.

## Alternatives Considered

- **A provider plug-in system or caller-supplied URL.** Rejected: it turns SSRF and data-egress review into runtime input validation and makes the approved endpoints unknowable.
- **A global provider cache keyed only by digest.** Rejected: it leaks that some other case has the same sample.
- **Plaintext cache.** Rejected: a third-party response is still case-adjacent data and must not become a clear copy.
- **Fetching snapshots from feed URLs at runtime.** Rejected by ADR-007 and by reproducibility: imports must be explicit, hashed and reviewable.
- **Treating provider failure as `miss`.** Rejected: it converts an unavailable answer into a negative one.
- **General STIX 2.1 support.** Deferred: the release supports a bounded, tested subset and reports everything it skipped.

## Consequences

### Positive

- Analysis and offline enrichment work with no network path.
- Provider contact is explicit, minimal, auditable and case-scoped.
- The same digest joins Phase 9 graph indicators, offline snapshots and lookups.
- Negative, unavailable and stale outcomes remain different states in the API, export and UI.

### Negative

- The STIX importer is deliberately narrow and will skip valid but unsupported patterns.
- Cache-key rotation invalidates old cache entries; there is no re-encryption migration.
- Provider responses are summarised, so an analyst cannot inspect the full third-party record.
- Cache TTL is per deployment, not per provider.

### Risks

- Provider terms and schemas can change; `api-v1` is a recorded adapter version, and a live provider call was not available in this environment. Treat live-provider behaviour as unverified until a credentialed run is recorded.
- An indicator can be sensitive. Offline snapshots and query digests are stored locally and must follow the case/deployment retention policy.
- A snapshot's licence may not permit redistribution. The metadata is recorded and surfaced; it is not automatically enforced.

## Validation

- `backend/tests/test_phase14_intel.py` covers the subset parser, digest parity, snapshot idempotency/activation, case matching, expiry/staleness, no-graph `not_queried`, fixed endpoints, request bodies, summary bounds, consent, missing keys, disabled providers, case-scoped encryption, stale-cache fallback, export redaction, YARA packs and tombstones.
- The fake HTTP transport asserts the exact URL, credential header and form body, so a changed endpoint or an accidental binary field fails the test.
- Provider and cache keys are configuration errors, not silent fallbacks.
- Frontend tests cover hit, miss, not-queried and stale presentation.

## References

- `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-14-THREAT_INTELLIGENCE_DATA_LIFECYCLE.md`
- ADR-007 (external network policy), ADR-014 (authorization), ADR-019 (YARA packs)
- `docs/reports/PHASE-14-REPORT.md`
