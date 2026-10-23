# Architecture Decision Records Index

This directory contains Architecture Decision Records (ADRs) for DroidTrace. Each ADR documents a significant architectural decision, its context, alternatives considered, and consequences.

## ADR List

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [ADR-001](ADR-001-monorepo-structure.md) | Monorepo Structure for Frontend, Backend, Worker | Accepted | 2026-10-18 |
| [ADR-002](ADR-002-technology-stack.md) | Core Technology Stack Selection | Accepted | 2026-10-18 |
| [ADR-003](ADR-003-artifact-storage.md) | Artifact Storage Abstraction and Local Filesystem Adapter | Accepted | 2026-10-18 |
| [ADR-004](ADR-004-job-queue-isolation.md) | Job Queue and Worker Isolation Model | Accepted | 2026-10-18 |
| [ADR-005](ADR-005-evidence-contract.md) | Normalized Evidence Contract and Engine Adapters | Accepted | 2026-10-18 |
| [ADR-006](ADR-006-auth-model.md) | Authentication and Authorization Model | Provisional | 2026-10-18 |
| [ADR-007](ADR-007-external-network-policy.md) | External Network Policy: Local-First, Opt-In Only | Accepted | 2026-10-18 |
| [ADR-008](ADR-008-deployment-mode.md) | Primary Deployment Mode: Local Workstation (Docker Compose) | Accepted | 2026-10-18 |
| [ADR-009](ADR-009-static-vs-dynamic.md) | Static vs Dynamic Analysis Boundaries | Accepted | 2026-10-18 |
| [ADR-010](ADR-010-ai-grounding.md) | AI-Generated Explanations: Evidence Grounding and Non-Modification | Accepted | 2026-10-18 |
| [ADR-011](ADR-011-durable-job-state-and-worker-interface.md) | Durable Job State Authority and the Worker Interface | Accepted | 2026-10-19 |
| [ADR-012](ADR-012-shared-evidence-contract-and-isolated-engines.md) | One Shared Evidence Contract, Separate Normalizer Versions, and Isolated Engine Environments | Accepted | 2026-10-20 |
| [ADR-013](ADR-013-triage-priority-opacity-and-coverage.md) | The Triage Priority, the Analysis Opacity and the Analysis Coverage Are Three Separate Values | Accepted | 2026-10-21 |
| [ADR-014](ADR-014-authorization-model.md) | The Authorization Model — Ownership Before Role, and the Append-Only Trail | Accepted | 2026-10-22 |
| [ADR-015](ADR-015-frontend-credential-boundary.md) | The Frontend Holds No Credential — A Server-Side Proxy and a Session | Accepted | 2026-10-22 |
| [ADR-016](ADR-016-backward-slice-context.md) | Backward-Slice Context Is Deferred; the Brief Stays Bounded to Persisted Finding Metadata | Accepted | 2026-10-22 |
| [ADR-017](ADR-017-package-signing.md) | Evidence Packages Stay Unsigned Until a Scoped Trust-Anchor Capability Exists | Accepted | 2026-10-22 |
| [ADR-018](ADR-018-offline-first-threat-intelligence.md) | Offline-First Threat Intelligence and Case-Scoped Provider Lookups | Accepted | 2026-10-23 |
| [ADR-019](ADR-019-yara-pack-lifecycle.md) | YARA Packs Are Stored by the API and Compiled Only in the Worker | Accepted | 2026-10-23 |
| [ADR-020](ADR-020-nextjs-16-security-upgrade.md) | Frontend Framework Security Upgrade to Next.js 16 | Accepted | 2026-10-23 |

## ADR Template

```markdown
# ADR-XXX: Title

**Status:** [Proposed | Accepted | Superseded | Deprecated]
**Date:** YYYY-MM-DD
**Deciders:** [Roles/names]
**Technical Story:** [Link to issue/PR]

## Context
What is the issue that we're seeing that is motivating this decision?

## Decision
What is the change that we're proposing and/or doing?

## Alternatives Considered
What other options were evaluated?

## Consequences
### Positive
- ...
### Negative
- ...
### Risks
- ...

## Validation
How will we verify this decision works?

## References
- Related ADRs:
- External docs:
```

## Status Definitions

- **Proposed** — Under discussion, not yet agreed
- **Accepted** — Agreed and implemented (or ready to implement)
- **Superseded** — Replaced by a later ADR (reference the new ADR)
- **Deprecated** — No longer relevant, but not replaced
- **Provisional** — Accepted tentatively; requires verification before finalizing

---

*Maintained as part of Phase 00 deliverables*