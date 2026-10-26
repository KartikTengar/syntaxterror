# ADR-023: Local-First AI Analyst — One OpenAI-Compatible Client, Claim-Level Provenance, Withheld Statements

- **Status:** Accepted (implemented; live-verified 2026-10-25 against an
  opt-in external endpoint and a local Ollama model; human claim review closed
  2026-10-26 — see Validation)
- **Date:** 2026-10-25 (human-review update 2026-10-26)
- **Phase:** 13 extension — AI brief lineage, case-scoped AI Analyst surface
- **Technical Story:** AI subsystem plan (local + remote OpenAI-compatible providers, working end-to-end AI pipeline, new case-scoped `/cases/{caseId}/ai` page)
- **Related:** ADR-005 (evidence contract), ADR-007 (local-first / zero egress), ADR-014 (authorization), ADR-010 (AI must not modify canonical findings), ADR-016 (bounded metadata context, no backward slice), ADR-018 (consent-gated external calls)

## Context

The existing AI surface was one route family (`/reports/.../briefs`) with a
single hand-rolled HTTP client, a boolean "enabled" answer, and a claim
checker that dropped what it could not support. Extending it to a real
analyst-facing feature raised five problems that a straight build would have
hidden:

1. **Provider plurality without provider sprawl.** Operators wanted Ollama on
   a workstation, and OpenAI-compatible, OpenRouter, NVIDIA and Groq endpoints
   for teams that opt in. Five SDKs would mean five retry/timeout/error
   dialects and five chances to get SSRF and consent wrong.
2. **Configuration that lies.** A status endpoint that answers "connected"
   without connecting, or a health page that lumps "the socket opened", "the
   model exists" and "it produced text" into one boolean, teaches an analyst
   to trust a number the system never measured.
3. **Model output that reads like evidence.** A paragraph of fluent analysis
   with no claim-level distinction between *what the report recorded* and
   *what the model concluded* is indistinguishable from a finding, which
   ADR-010 and AGENTS.md forbid.
4. **Refusals rendered as results.** The old brief exposed rejected items in
   the same visual vocabulary as supported claims, so a *failure to support*
   could be read as a *weaker truth*.
5. **Where the call happens.** A page load must never become a network call
   or a bill; a probe must be an explicit operation; and a non-local endpoint
   must require the deployment's external-call switches **and** a
   per-operation consent with a recorded reference.

Environment facts constrain the design too: this deployment has no Ollama
binary, no model and no API key, so the automated suite exercises every live
path against a deterministic fake — and saying so is part of the design. A
live run became possible only when an operator supplied an external
OpenAI-compatible endpoint (NVIDIA) for opt-in testing on 2026-10-25; it was
gated by the same consent and external-call switches as any other deployment.

## Decision

**The AI subsystem is local-first, uses exactly one OpenAI-compatible client
for five equal providers, answers capability without contacting anything,
makes every remote operation explicit and consent-gated, and stores only
statements that survive a claim-level provenance and citation check — keeping
what it refused as an auditable refusal record rather than as output.**

1. **One client, five equal providers.** `ollama | openai_compatible |
   openrouter | nvidia | groq` are peers behind
   `services/ai/openai_compat.py`. Ollama is reached through its `/v1`
   compatibility endpoint rather than its native API. Legacy names
   (`openai`, `openai-compatible`, `external`) normalize to
   `openai_compatible` and are **always** treated as external, so an old
   environment variable can never turn a remote endpoint into a "local" one.
   No provider name is a fallback for another.

2. **Environment-first configuration, no provider admin screen.** Provider,
   model, base URL and key come from Pydantic settings (`_FILE` suffix for
   Docker secrets). The page and the API expose *capability*, never
   configuration editing. A DB-backed provider UI is explicitly future work,
   because it would add a credential store, a role and an audit surface this
   phase does not need.

3. **Capability and reachability are different routes.** `GET /ai/status`
   resolves configuration and returns capability with
   `connectivity="not_checked"` — it provably performs no I/O, so a page load
   can be a pure read. `POST /ai/health` is the only route that reaches out.

4. **One probe, four separate states.** The probe reports `connectivity_ok`
   (answered in time), `model_available` (the endpoint lists or reports the
   configured model), `generation_ok` (the model produced text) and
   `models_listing_supported` (whether a listing exists at all — a provider
   without one is not penalised: generation is the stronger evidence), plus a
   `status` and a stable `error_code`. It sends only a fixed "reply with
   exactly: OK" string and no case data. Results are cached 30 s (success)
   and 5 s (failure), and authorization is checked **before** the cache is
   read, so caching cannot be used to skip consent.

5. **Every remote operation is gated the same way.** A non-local endpoint
   requires `EXTERNAL_CALLS_ENABLED` + `AI_EXTERNAL_PROVIDER_ENABLED` for the
   deployment *and* this request's `consent` with a non-empty
   `consent_reference`. This applies to generation **and** to the health
   probe. Base URLs are validated by an SSRF guard: metadata/link-local
   addresses and internal hostnames are refused, and a public vendor hostname
   resolving to a private address is a misconfiguration, not a feature (only
   `ollama` and `openai_compatible` may legitimately point at a private
   address).

6. **Claim-level provenance is part of the contract.** Every statement carries
   one of `observed | inferred | hypothesis | unknown | limitation`, with the
   definitions used in the prompt and in the documentation coming from one
   constant (`PROVENANCE_DEFINITIONS`), so prompt and docs cannot drift.
   `observed`, `inferred` and `hypothesis` must cite at least one finding id
   that is present in the report that was actually read; `unknown` and
   `limitation` are first-class answers, never a silent empty success.

7. **Refusals are metadata, not output.** A statement that fails the check is
   *withheld*: the record keeps the reason, the provenance it claimed, the
   citations it used and (for audit) its text, and the response carries no
   sentence of it unless the caller explicitly asks for disclosure with
   `disclose_withheld=true` — and even then only inside a withheld record,
   never as a statement. The Phase 13 brief applies the same rule to
   `rejected_claims`: its stored payload keeps the refused text, ordinary
   generate/list/read responses replace it with `null`, and only the
   single-brief read with `disclose_withheld=true` returns it. If nothing
   passes, the assessment is stored with status `insufficient_evidence`, not
   as a clean result.

8. **Bounded, metadata-only context (no RAG, no back-slicing).** The model
   receives persisted finding metadata from one saved report, bounded by
   `AI_ASSESSMENT_MAX_FINDINGS` / `MAX_STATEMENTS` / `MAX_CONTEXT_BYTES`, and
   nothing else: no artifact bytes, no raw engine output, no call graph, no
   backward slice. This is ADR-016's boundary restated for the assessment, and
   the contract says so in `limitations` rather than letting a reader assume
   deeper analysis happened.

9. **Generation is synchronous, bounded, and repaired once.** An assessment is
   generated inside the API request behind `ExpensiveRateLimit` — no queue, no
   streaming, no background job. Malformed JSON gets exactly one repair call
   that keeps the original timeout and budget (temperature 0, bounded
   output); auth and rate-limit failures are **not** retried, because a
   credential problem is not a formatting problem.

10. **Persistence, audit, and a rollback-proof refusal trail.** Successful
    assessments are written to `ai_assessments`
    (migration `b7c8d9e0f1a2`, chained from the real head `a9b0c1d2e3f4`) with
    the report digest, prompt/response SHA-256, consent facts and limitations,
    and audited as `AI_ASSESSMENT_GENERATE`. A rejected generation is audited
    as `AI_ASSESSMENT_REJECTED` with its counts and **committed before the
    error is re-raised**, so the route's rollback cannot erase the refusal.

11. **Honest error envelopes.** AI failures keep the API's own `code`
    (`service_unavailable` for the brief route, preserving existing clients)
    and expose the finer `AIErrorCode` (`AI_TIMEOUT`, `AI_UNAVAILABLE`,
    `AI_AUTH_ERROR`, `AI_RATE_LIMITED`, `AI_MODEL_UNAVAILABLE`,
    `AI_INVALID_RESPONSE`, `AI_CONTEXT_TOO_LARGE`, `AI_INTERNAL_ERROR`) as
    `provider_code`, together with the retry semantics of that specific code.

12. **Case-scoped UI only.** The new tab is `/cases/{caseId}/ai`: capability,
    one explicit probe, and the case's assessments. Phase 14's
    `/intelligence` is untouched, and there is no global or
    provider-administration screen.

13. **Live tests are opt-in and honestly labelled.** All automated coverage
    runs against a deterministic fake provider — no key, no network. A live
    smoke test exists only as an explicitly opt-in path and was reported
    `BLOCKED` until an operator supplied a key on 2026-10-25; the run that
    followed is recorded in Validation below. An unrun test is reported as
    not run, never as a pass.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| One SDK/provider integration per vendor | Five error, retry, timeout and SSRF dialects; the OpenAI-compatible surface covers all five targets with one auditable code path. |
| DB-stored provider configuration with a settings UI | Adds a credential store, a new role and an admin audit surface; environment configuration is already the project's convention and is easier to review. Revisit as its own ADR if operators demand it. |
| Queue + streaming generation (jobs, SSE) | Assessment generation is one bounded request over one report; a queue would add a job lifecycle, partial-state UI and reconnection semantics for no analyst benefit at this scale. |
| RAG over raw evidence, call graphs, or backward slices | Violates ADR-016 and the honesty rules: the context would imply dynamic/call-level analysis the engines did not produce, and would move artifact bytes into a prompt. |
| Render rejected claims alongside supported claims in the same list | A refusal read as a weak claim is a fabricated finding. The reason/counts stay in the audit trail and in an explicitly-disclosed refusal record. |
| A single `healthy: true/false` health state | Collapses four different facts (config, connectivity, model, generation); "reachable but silent" would be reported as success. |
| Silent retry on auth/rate-limit errors | Repeats a call that cannot succeed, burns budget, and hides the real cause from the operator. |
| Probe automatically on page load | A page load must never become a network call or a bill (and for external endpoints it would bypass per-operation consent). |
| Global `/ai` dashboard with provider administration | Out of scope, and it would create a second, easier path to the same capability the case-scoped surface already exposes. |
| Hard-coding the migration parent from the plan (`f7a8b9c0d1e2`) | The real head was `a9b0c1d2e3f4`; chaining from a stale plan value would fork the migration history. |

## Consequences

### Positive

- One client means one place where timeouts, SSRF checks, consent, JSON
  extraction and error classification are enforced and tested; adding a sixth
  OpenAI-compatible endpoint is configuration, not code.
- Capability is a pure read, so the analyst page is safe to load on every
  visit; reachability is a deliberate act with its own audit and consent.
- Provenance at statement level, a citation check against the report that was
  actually read, and withheld-by-default refusals keep model output
  structurally distinguishable from evidence.
- The refusal audit surviving the route's rollback means every rejected
  generation is reviewable even though no response was produced.
- Everything is verifiable offline: 19 backend route/behaviour tests and 6
  frontend page tests run with a fake provider; the OpenAPI contract grew by
  exactly 8 schemas and 4 paths, and the frontend mirror checks 67 models.

### Negative

- Equal providers means no vendor-specific feature (tool calling, provider
  reasoning streams) is used; those would break the single-client invariant.
- Environment configuration requires a restart and a redeploy to change
  provider; there is no self-service switch in the product.
- Synchronous generation ties the request to the provider's latency, bounded
  by the rate limit and the configured timeout; a very slow model surfaces as
  a request timeout rather than as a background job that later completes.
- Refusing to render withheld statements means an analyst who wants to see
  *what* was refused must take a deliberate disclosure step.

### Risks

- **Live behaviour was verified once, against one vendor.** The 2026-10-25
  run (probe, generation, refusal path and the browser flow) used a single
  NVIDIA-compatible endpoint with `minimaxai/minimax-m3.1-flash`; other
  providers, real network faults and vendor-specific rate limits are still
  exercised only against the fake. The run is opt-in evidence for one
  configuration, not a claim about every provider.
- A citation check validates identifiers, not semantics: a statement can cite
  a finding that does not actually support its sentence. The limitation is
  printed with every assessment.
- Provenance labels are the model's own claim about its own sentence, checked
  for form (allowed value, resolvable citations) rather than for truth. They
  are not calibrated confidence.

## Validation

| Check | Command | Result |
|---|---|---|
| Backend suite | `cd backend && .venv/bin/python -m pytest -q` | 1003 passed, 8 skipped, 82.88% coverage (2026-10-25 re-run) |
| Assessment routes | `backend/.venv/bin/python -m pytest tests/test_ai_assessment.py tests/test_ai_provider.py -q` | 27 passed |
| Lint / format | `backend/.venv/bin/ruff check backend/src backend/tests` / `ruff format --check ...` | clean |
| Types | `backend/.venv/bin/python -m mypy backend/src` | Success, 103 files |
| Contract published | `backend/.venv/bin/python scripts/generate_api_contract.py --check` | in sync (101 paths, 145 schemas) |
| Frontend contract | `npm run check:frontend:contract` | 67 models compared, 0 disagreements |
| Frontend tests | `npm run test:frontend` | 136 passed (18 files), incl. 14 proxy tests |
| Brief/package remediation | `backend/.venv/bin/python -m pytest tests/test_brief_service.py tests/test_brief_eval.py tests/test_claim_review.py tests/test_pdf_service.py tests/test_report_export_service.py tests/test_report_schema.py tests/test_report_service.py tests/test_reports_api.py -q` | 103 passed; brief label/withholding, cross-case citation, malformed package metadata and stored-digest regressions included |
| Frontend lint / typecheck / build | `npm run lint:frontend`, `npm run typecheck:frontend`, `npm run build:frontend` | clean; `/cases/[caseId]/ai` builds |
| Contrast | `npm run check:frontend:contrast` | every pair passes |
| Live provider smoke (opt-in) | operator-supplied NVIDIA endpoint, 2026-10-25 | **PASS** — probe reports `available` with model listing; generation returns schema-valid JSON including the fenced/repair paths; HTTP workflow (case → report → brief → assessment, plus consent/403/404 negatives) all checks pass; browser run drives consent-gated probe and a real generation end-to-end |
| Live local model | Ollama `v0.40.11` + `qwen2.5:0.5b`, private Docker bridge, 2026-10-25 | **PASS** — forced health, brief and assessment through the API with `external_transfer=false`; stopped-server control returned `AI_UNAVAILABLE` with no stored output and no remote fallback; restart recovered. Evidence: `docs/reports/evidence/phase13-local-ai-2026-10-25/` |
| Live fixes found by that run | code review | probe reported a 401 as “not connected” (now `connectivity_ok` only for `APIStatusError`); the proxy origin check compared against `request.url`, which a deployed Next server builds from its bind address and so refused every browser POST (now compares `Origin` to `Host` + `x-forwarded-proto`) |
| Human claim review | `python -m droidtrace.tools.review_claims` | 8/8 records reviewed by Kartik Tengar; exported and evaluated: 7 compared, 6 agreements, 1 disclosed mismatch (`fabricated-reference`), 1 `manual_review` uncertain; 6/7 = 0.8571, not model accuracy. Phase 13 is **PASS (limited)** |

## References

- Related ADRs: ADR-005, ADR-007, ADR-010, ADR-014, ADR-016, ADR-018
- Code: `backend/src/droidtrace/services/ai/`, `services/ai_assessment_*.py`,
  `api/v1/ai.py`, migration `b7c8d9e0f1a2_phase15_ai_assessments.py`,
  `frontend/src/app/cases/[caseId]/ai/page.tsx`
- Contract: `shared/api-contracts/openapi-v1.json` (`AIAnalystStatusResponse`,
  `AIHealthResponse`, `Assessment`, `AssessmentStatement`,
  `WithheldStatement`, `AssessmentListResponse`)
- Rules: `AGENTS.md` §1.4 (honest state representation) and §9 (prohibited
  actions), `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`
