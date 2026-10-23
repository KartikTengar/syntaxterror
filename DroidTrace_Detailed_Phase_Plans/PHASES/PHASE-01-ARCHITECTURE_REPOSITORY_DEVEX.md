# Phase 1: Architecture, Repository and Developer Experience

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P01`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Sections 5–7, 11–12, 14, 16 (Phase 1), 23, and 26.
- **Prerequisites:** Phase 0 accepted. Repository audit must precede scaffolding.

## 1. Target outcome

A reproducible developer environment with a documented architecture, locked compatible dependencies, a working minimal frontend/API/worker/database stack, and automated checks.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 1 — Architecture, repository and developer experience

**Goals**
- Establish a monorepo or a clearly managed multi-repository structure.
- Set up frontend, API, analysis workers, PostgreSQL, queue, and persistent storage with Docker Compose.
- Define configuration loading, local `.env.example`, secret-handling rules, structured logging and service health.
- Add CI from the start: lint, format, type checks, unit tests, dependency lock validation and frontend production build.
- Use pinned versions only after clean-install compatibility tests.

**Deliverables**
- Architecture diagrams, development setup documentation and API conventions.
- CI workflow and reproducible local environment.
- Initial threat model and secure coding checklist.

**Exit gate**: A new developer can clone the repository, follow documented steps, launch the application and run its test suite without undocumented manual fixes.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Audit the repository and decide whether to preserve/adapt existing code or establish a monorepo. Record the decision before moving files. Suggested boundaries: `frontend/`, `backend/`, `worker/`, `docs/`, `tests/`, `infra/`—adapt to actual state.
2. Write `docs/ARCHITECTURE.md` with context diagram, component diagram, request/analysis sequence, trust zones, data flows, and the boundaries between API, worker, DB, queue, artifact storage, and optional external providers.
3. Choose and document the current stack from the dossier: Next.js/React/TypeScript/Tailwind frontend; Python/FastAPI API; PostgreSQL; Redis-backed worker queue if justified; persistent artifact-store interface; Docker Compose for local development. Keep decisions revisable through ADRs.
4. Create `.env.example` with safe placeholders only; validate required config at startup; fail closed for production secrets and external intelligence defaults. Never place a real key, APK sample, or personal data in Git.
5. Add a local Docker Compose environment for DB, queue, API, frontend, and analysis worker. Use healthchecks, persistent volumes for required state, separate service identities, explicit networks, and documented startup/teardown steps.
6. Create formatter, linter, type checking, unit-test and production-build commands. Add CI that runs these checks and verifies lockfiles. Do not pin tool/library versions solely from dossier claims; run clean-install and CLI/API smoke tests before locking them.
7. Create `AGENTS.md` or reconcile the existing one so it contains immutable security invariants, repository-first rules, test requirements, module boundaries, and instructions for OpenCode to report actual verification.
8. Add structured application logging and health/readiness endpoints, without logging uploaded file content, secrets, auth tokens, or sensitive full paths. Establish request IDs/correlation IDs.
9. Add a minimal “service skeleton” page and API endpoint that prove frontend-to-backend wiring without fake analysis metrics. Mark any demo/sample content explicitly.
10. Write a new-contributor setup procedure and prove it from a clean environment or clean checkout when practical.

## 4. Expected deliverables

- [ ] `docs/ARCHITECTURE.md` and initial trust-zone diagram
- [ ] `AGENTS.md` aligned with existing instructions
- [ ] `.env.example` and config validation
- [ ] Docker Compose and service health checks
- [ ] CI workflow and reproducible development commands
- [ ] Dependency compatibility/lock report and ADRs
- [ ] `docs/DEVELOPMENT.md`

## 5. Verification and acceptance checklist

- [ ] Fresh setup succeeds using documented commands without hidden manual steps.
- [ ] Frontend production build, backend lint/type/unit checks, and Compose smoke tests pass.
- [ ] No secrets or sample APKs are committed; logs are redacted by design.
- [ ] Containers do not run privileged or mount the Docker socket without a separately reviewed, justified exception.
- [ ] Dependency versions are pinned only after compatibility checks; license review is tracked rather than guessed.

## 6. Risks and non-negotiable guardrails

- Do not introduce every future engine into one shared environment before dependency conflicts are tested.
- Do not let development Compose silently stand in for a production security profile.
- Keep all existing user work and inspect diffs before removing or replacing files.

Common project-wide invariants also apply:

- Preserve raw evidence; normalization, display, AI narrative and scores never overwrite source data.
- Unknown, partial, skipped, failed and not-applicable states remain distinguishable.
- No uploaded APK is executed in the API process.
- No shell command uses user-derived interpolation; no automatic full-binary transfer to a third party.
- No detector is complete without positive, negative and edge-case tests and documented limitations.
- No UI control is treated as complete unless it performs a real action or is explicitly disabled with a reason.
- Do not claim tests passed unless the command actually ran successfully. Do not claim detection rates without a fit-for-purpose labelled corpus.

## 7. OpenCode prompt for this phase

Copy the prompt below into OpenCode. Keep the master dossier and project-root `AGENTS.md` available in the repository. The prompt instructs OpenCode to stop at this phase’s gate rather than generate all future phases at once.

> {p['prompt']}

## 8. Phase completion report template

When the work is finished, require OpenCode to report:

1. **Outcome:** pass, partial, blocked, or fail—with a brief evidence-based reason.
2. **Files changed:** source, tests, migrations, config and docs.
3. **Contracts changed:** schema/API/data model and backward-compatibility impact.
4. **Verification run:** exact commands and actual result; clearly label not-run tests.
5. **Security/forensics:** integrity, privacy, provenance, authorization and error-state implications.
6. **Known limitations:** unsupported inputs, remaining false-positive risks, unverified assumptions and operational constraints.
7. **Exit-gate table:** each checklist item marked pass/fail/blocked with evidence.
8. **Handoff:** next dependency and any follow-up work required before the next phase.

## 9. Decision rule

Do not mark this phase complete because code was generated or the UI looks finished. Mark it complete only when every required exit criterion has evidence. If a blocker depends on a real product decision, document it and ask one concise question; otherwise choose the safest reversible approach and record the ADR.
