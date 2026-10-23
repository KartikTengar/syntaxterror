# RESEARCH-CARD-013 — Collaborative Analyst Feedback and Tenant Controls

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "collaborative analyst feedback"; §3.10
- **Related:** Phase 11 (RBAC: admin/analyst/viewer/automation); Phase 12 (frontend
  workbench); Phase 13 (finding disposition — analyst conclusion recorded *beside*
  the finding, never inside it); ADR-014 (authorization); ADR-015 (credential
  boundary)

## 1. Problem statement

Today the analyst workflow is single-tenant: an API key is the identity, a case
is visible to the principal that created it, and a disposition (Phase 13) is
recorded as a row beside the finding it annotates — it never rewrites the
engine's observation. There is no concept of *multiple analysts collaborating
on one case*, no *tenant isolation* between teams, and no *annotation graph*
that distinguishes "this is my working note" from "this is the engine's finding".

The question: can a collaborative feedback layer be added so that (a) several
analysts can annotate, tag and disposition findings within a single case, (b)
each analyst's actions are auditable and attributed, and (c) in a multi-tenant
deployment, analysts in tenant A cannot read, search, or be confused into
writing against tenant B's cases, exports, graphs or AI context — while
analyst dispositions remain annotations, never source evidence?

The plan's boundary (§3.10) is precise: enforce tenant boundaries at DB/storage/API
and test cross-tenant search, graph, cache, AI retrieval, exports and audit.
Treat analyst dispositions as annotations, not source evidence. The current
system has no tenant dimension at all, so this card is about the *design* of
the boundary, not its implementation.

## 2. User value

- Multiple analysts can work a single complex case: one annotates findings,
  another runs AI briefs, a third reviews the package export — each action
  attributed and auditable.
- An analyst's "not relevant" or "tracked elsewhere" disposition is visible to
  the team as an *annotation on* the case, never as a rewrite of the finding.
- A multi-tenant deployment (future) keeps each team's cases, graphs, exports,
  AI contexts and audit separate, so a cross-tenant read is an error, not a
  data leak.
- The feedback loop from human review back to the analysis pipeline (e.g. a
  disposition that suppresses a noisy rule's findings) is explicit and revocable.

## 3. Dependency graph

- Phase 11 authorization (four roles, ownership-before-role, 404-on-mismatch) —
  the tenant boundary is an extension of the ownership rule: *the tenant
  dimension is checked before the role*, so a case belonging to another tenant
  is `404`, never `403`.
- Phase 13 finding disposition (append-only, attributed, beside-not-inside) —
  the collaborative layer stores *annotations* with the same append-only
  guarantee, and the disposition rows become the first annotation type.
- Phase 4 evidence contract and Phase 2 immutable store — annotations are
  derived, append-only records; they do not mutate findings or raw reports.
- **Missing:** the *tenant* field itself. No table in the current schema
  carries a tenant id; the API key is the identity, and cases are
  single-principal by construction. Adding a tenant dimension to
  `cases`, `findings`, `intel_snapshots`, `artifacts` and the audit stream is
  the first structural change, and it must be done before any
  cross-tenant test is meaningful.
- **Missing:** the annotation graph (threading, @mentions, resolution of an
  annotation to a finding). This is a new domain object, not a Phase 13
  disposition.
- **Blocking assumption:** the AI brief already enforces "claims cite findings
  in the same case" (ADR-016). The collaborative layer must not relax that to
  "cite findings in the same tenant" — cross-tenant evidence mixing would be a
  breach.

## 4. Evidence to be produced (if built)

- A **tenant_id** column on the relevant core tables, added as a migration
  with every query filtered by tenant, and a regression test that the filter
  is present on every read path.
- An **annotation** domain object: `id`, `tenant_id`, `case_id`, `author_id`,
  `target_type` (`finding`, `artifact`, `report`, `ai_brief`), `target_id`,
  `annotation_type` (`note`, `disposition`, `tag`, `todo`, `thread_reply`),
  `content`, `created_at`, `replaces_id` (for edit-by-replacement, never in
  place). Stored append-only like dispositions.
- A **cross-tenant test matrix**: search, graph query, AI context retrieval,
  package export, and audit log query — each attempted from tenant A against
  tenant B's object must return 404/refused, never a leak.
- An **attribution guarantee**: every annotation and every disposition carries
  the author's identity; the audit trail records `ANNOTATION_CREATED`,
  `ANNOTATION_EDITED`, `DISPOSITION_CHANGED`, all with the author id and the
  case id, and all append-only.

## 5. False-positive modes

- **Disposition read as engine finding.** An analyst's "confirmed malicious"
  note must never become a Phase 5/6 finding or a score input. The schema must
  separate annotation rows from finding rows so the scorer cannot join them
  accidentally.
- **Cross-tenant annotation leak.** An annotation on case X in tenant A must
  not appear in tenant B's view because of a missing `WHERE tenant_id = ?` on
  one read path. Mitigation: the tenant filter is part of the query-builder
  core, and a test probes every read path with a foreign-tenant id.
- **Thread confusion.** A reply in an annotation thread must resolve to the
  right parent; a cross-case or cross-tenant reply is a hard failure, not a
  silent re-parent.
- **Disposition overwriting the engine.** Phase 13 already records
  dispositions beside findings; the collaborative layer must not introduce a
  path that mutates the finding row itself. The append-only trigger on
  `findings` (ADR-011) must remain in effect.

## 6. Resource budget

- Per case: a bounded annotation store (target: ≤ 10,000 annotations per
  case; over that, new annotations are refused, not truncated).
- Cross-tenant query isolation: every read path adds a tenant predicate;
  the cost is a single indexed predicate, no separate scan.
- No new long-running process: annotations are written through the existing
  API transaction and the audit trigger.

## 7. Upstream / literature review (to complete when work starts)

- Multi-tenant SaaS data-isolation patterns (shared-database-with-discriminator
  vs. schema-per-tenant vs. database-per-tenant) and the trade-offs each
  imposes on query construction and migration.
- Annotation systems in prior forensic/review tools (case management, incident
  response platforms) for the annotation-graph model and the disposition-
  beside-not-inside invariant.
- Audit-log design for collaborative forensic workflows (attribution,
  append-only, tamper-evident).
No upstream tool is assumed; this is a first-party design decision on the
tenant dimension and the annotation domain object.

## 8. Licences

No new third-party dependency is anticipated. The tenant and annotation
layers are first-party schema and API changes; any library introduced during
implementation must be added to `docs/third-party/inventory.json`.

## 9. Dataset requirements

None. The cross-tenant guarantee is a *negative* guarantee (foreign-tenant
reads fail), demonstrable with the existing fixture corpus: two tenants, one
case each, and probes that every read path against the other tenant's objects
refuses.

## 10. Test plan

- **Annotation CRUD:** create, edit-by-replacement, thread reply, all on a
  finding/artifact/report; each carries author id and is auditable.
- **Discretionary disposition:** a disposition stays append-only and does not
  mutate the underlying finding row (the audit append-only trigger must still
  refuse the write).
- **Cross-tenant search:** a tenant-A analyst searches for a finding that
  exists only in tenant-B's case → 404/empty, never a result.
- **Cross-tenant graph:** a tenant-A analyst requests the graph for a
  tenant-B case id → 404, never edges.
- **Cross-tenant AI context:** a brief generated in tenant A cannot cite a
  finding from tenant B (the citation check is scoped to tenant).
- **Cross-tenant export:** a package export for a tenant-B case by tenant-A →
  404, never an archive.
- **Cross-tenant audit:** a tenant-A audit query returns no rows about
  tenant-B cases.

## 11. Acceptance threshold

Ship only when: (a) the tenant dimension exists on every relevant table with
the predicate present on every read path and verified by a regression test;
(b) the annotation object is append-only and attributed; (c) every
cross-tenant probe in §10 returns refused, never a leak; (d) dispositions
remain annotations beside findings and never feed the Phase 5/6 scorer;
(e) the AI brief citation check is scoped to tenant. Until then, the analyst
workflow remains single-principal and the case model is untenanted; no
collaboration UI is shipped, because a collaboration surface without the
tenant boundary is a guaranteed cross-tenant leak by design.
