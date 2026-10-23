# ADR-020: Frontend Framework Security Upgrade to Next.js 16

**Status:** Accepted
**Date:** 2026-10-23
**Deciders:** Product Owner, Lead Architect
**Technical Story:** Phase 16 — Operational Maturity, Secure Deployment, Observability, Backup/Restore, Supply Chain and Release Engineering

## Context

The frontend was pinned to `next@14.2.3`. During the Phase 16 container
build, `npm ci` reported current advisories including critical Next.js
issues (image optimizer denial of service and remote code execution,
React Server Component cache poisoning and request smuggling, among
others). Updating to the newest 14.x release, `next@14.2.35`, did not
clear the critical advisory. The available patched release is
`next@16.4.2`; every release through `16.3.0-preview.10` is affected by
at least one of the advisories.

The project's baseline stack (ADR-002) named Next.js 14. A production
frontend cannot be described as securely deployable while it runs a
framework version with known critical vulnerabilities. The Product
Owner approved the major upgrade.

## Decision

- Upgrade `next` and `eslint-config-next` to **16.4.2**.
- Keep **React 18.3.1** for this phase because Next.js 16 still supports
  it. Next.js 16 warns that React 18 support is deprecated and will be
  removed in Next.js 17; React 19 is a required follow-up before any
  Next.js 17 upgrade.
- Migrate route parameters to the Next.js 16 asynchronous contract:
  layouts and route handlers await `params`; client pages read the case
  identifier through `useParams`.
- Upgrade the linter to ESLint 9 and a flat `eslint.config.mjs`.
  `next lint` was removed in Next.js 16.
- Move build-only packages (`tailwindcss`, `postcss`, `autoprefixer`,
  `typescript`) to `devDependencies`. They are used by the build and
  are not shipped in the standalone runtime.
- Keep Tailwind CSS 3 for this security release. Its remaining
  advisories are development/build-tool only; a Tailwind 4 migration is
  deferred to avoid changing rendered styles during an operations
  phase.
- Keep Vitest 1.6.1. Vitest 5 clears the remaining development
  advisories but requires Node.js 22.12+, while the verified Next.js 16
  build image is Node.js 20. The Node.js 22 and Vitest 5 migration is a
  follow-up.
- Disable Next.js telemetry in the container build.

## Alternatives Considered

| Alternative | Reason for Rejection |
|-------------|---------------------|
| Keep `next@14.2.35` and accept the risk | Current advisory range still marks it critical; no patched 14.x exists |
| Upgrade to Next.js 15 | The advisory range extends through `16.3.0-preview.10`; 15.x does not clear the critical findings |
| Upgrade React to 19 and all Radix packages in the same change | Expands the security fix into a UI dependency migration; React 18 remains supported by Next.js 16 |
| Upgrade Tailwind CSS to 4 | Build-time advisories only; Tailwind 4 changes styling defaults and would add visual-regression risk |
| Upgrade Vitest to 5 | Requires Node.js 22.12+; Node.js 20 is the current verified container base and Next.js 16 minimum |

## Consequences

### Positive

- `npm audit --omit=dev` reports **0 vulnerabilities**.
- The production dependency set no longer contains the known critical
  Next.js advisory range.
- The frontend builds and runs on the pinned Node.js 20 image.
- Telemetry is disabled during image builds.
- Route parameters follow the current Next.js contract.

### Negative

- The baseline stack changes from Next.js 14 to Next.js 16.
- React 18 is deprecated on Next.js 16; Next.js 17 will require React 19.
- Development dependencies retain 15 advisories (Tailwind 3 build
  tooling, ESLint's transitive `fast-glob`, and Vitest 1.6). They are
  not part of the standalone runtime image.
- ESLint now runs directly (`eslint src`) rather than through `next lint`.

### Risks

- React 19 and Radix UI compatibility must be verified before Next.js 17.
- Tailwind CSS 4 should be adopted with visual regression coverage.
- Vitest 5 requires a Node.js 22 migration and test-runner validation.
- The `useParams` migration must be exercised in an isolated live
  deployment, not only in jsdom tests.

## Validation

- [x] `npm run build` — Next.js 16.4.2 production build succeeds.
- [x] `npm run typecheck` — no TypeScript errors.
- [x] `npm run lint` — no ESLint errors.
- [x] `npm test` — 106 tests in 12 files pass.
- [x] `npm run contract:check` — 61 models match.
- [x] `npm run contrast:check` — every pair passes WCAG 2.2.
- [x] `npm audit --omit=dev --audit-level=moderate` — 0 vulnerabilities.
- [x] Frontend image builds and serves `/health` and a dynamic case
  route with no external network.
- [ ] React 19 / Radix compatibility.
- [ ] Node.js 22 and Vitest 5 migration.
- [ ] Tailwind CSS 4 migration with visual regression evidence.

## References

- ADR-002: Core Technology Stack Selection
- Next.js 16 upgrade guide
- npm advisory reports for `next` and `postcss`
- `frontend/package.json`, `frontend/package-lock.json`,
  `frontend/Dockerfile`
- Phase 16 report: `docs/reports/PHASE-16-REPORT.md`
