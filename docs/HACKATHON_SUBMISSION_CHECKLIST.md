# DroidTrace Hackathon Submission Checklist

**Phase:** 20 — Submission Recovery, Genuine Version Control, Video Readiness and Final Freeze
**Deadline:** 26 October 2026, 11:59 PM IST
**Repository:** <https://github.com/KartikTengar/droidtrace> (PRIVATE, `main`)
**Status:** ⚠️ **PARTIAL** — the repository, engineering evidence and CI are in
place. Video recording, Drive upload, portal submission, collaborator access and
the organiser clarification are human actions that are **not done**.

> This checklist records what actually happened. It does not instruct anyone to
> create retroactive commits or to claim evidence that was not produced.

---

## 1. What is already done

### 1.1 Repository and source control

- [x] Private GitHub repository named after the registered team
      (`KartikTengar/droidtrace`).
- [x] Default branch `main`; real commits with conventional messages.
- [x] No APKs, databases, generated corpora, `.env` files, secrets or runtime
      artifacts are tracked (`.gitignore` covers them; the audit re-checked the
      tree).
- [x] CI workflow committed: lint/typecheck, backend/worker/frontend tests,
      cross-component quality suite, dependency audit, licence check, image
      build and Compose smoke test.
- [x] The smoke test uses the verified RustFS S3-compatible overlay because the
      MinIO product image is no longer publicly pullable.

### 1.2 Engineering evidence

| Gate | Result |
|------|--------|
| Backend tests | **966 passed, 8 skipped** in 430.99 s |
| Worker tests | **178 passed, 1 skipped** in 23.50 s |
| Frontend tests | **114 passed** (13 files), no `act()` warnings |
| Cross-component quality suite | **36 passed** |
| Backend mypy | **95 source files, 0 issues** |
| Worker mypy | **72 source files, 0 issues** |
| Ruff lint / format | clean (169 backend/shared + 86 worker files) |
| Frontend lint / typecheck / format | clean |
| Contract check | **61 models** match the published OpenAPI |
| Contrast check | every tested pair meets WCAG 2.2 |
| Production build | pass (19 routes) |
| Research evaluation | **20/20** checks |
| Live workflow probe | **25/25** checks |
| Live security probe | **11/11** checks |
| Live static-engine job | finding `DT-MANIFEST-005`; raw format `droidtrace.static.report/1.0` |
| Disposable Compose smoke | all six services healthy; `/health/live`, `/health/ready`, `/api/v1/health` and `/` answered |

The full evidence index and per-phase verdicts are in
[`docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md`](reports/PROJECT-STATUS-AUDIT-2026-10-24.md).

### 1.3 Documentation

- [x] `README.md` — overview, verified quick start (RustFS overlay), phase index.
- [x] `docs/DEVELOPMENT.md` — development, testing, troubleshooting, air-gap
      bundle.
- [x] `docs/FEATURE_STATUS.md` — reconciled phase/feature status.
- [x] `docs/reports/PHASE-01..20` — phase evidence, with reconciliation notes
      where an earlier report overstated completion.
- [x] `docs/HACKATHON_VIDEO_SCRIPT.md` — ~9-minute recording script.
- [x] `docs/HACKATHON_RECORDING_CHECKLIST.md` — capture checklist.
- [x] `docs/ORGANISER_CLARIFICATION_MESSAGE.md` — drafted clarification about
      the development-window commit requirement.
- [x] `docs/COLLABORATOR_ADDITION_STEPS.md` — exact collaborator steps.

---

## 2. Registration and team eligibility (team leader)

These require the portal account and cannot be verified from the repository.

- [ ] Team registration confirmed on the official portal.
- [ ] Team leader credentials verified and associated with the registered team.
- [ ] Every member profile complete and matching its portal account.
- [ ] Eligibility criteria confirmed (higher-education students; no
      professional practitioners, if that is the stated rule).
- [ ] The case-confirmation checkbox accepted on the problems page.

---

## 3. Repository access (team leader)

- [x] Repository is private.
- [x] Repository is named after the registered team.
- [ ] Every registered member added as a collaborator
      (`docs/COLLABORATOR_ADDITION_STEPS.md`).
- [ ] At least one non-leader collaborator has accepted the invitation and can
      open the repository.
- [ ] The repository URL recorded in the submission form.

---

## 4. Development-window commit history (organisers)

The project was developed locally and imported into GitHub near the deadline.
The repository therefore contains real commits but **not** a commit for every
day of the development window. Creating back-dated commits would fabricate
history, so that has not been done.

- [ ] Send `docs/ORGANISER_CLARIFICATION_MESSAGE.md` to the organisers.
- [ ] Keep the written reply with the submission records.
- [ ] If the organisers require a different artefact (for example a development
      log or dated evidence bundle), provide it; do not rewrite Git history.

---

## 5. Video (team leader)

- [ ] Record the 8–10 minute demo using `docs/HACKATHON_VIDEO_SCRIPT.md`.
- [ ] Show: sign-in, case creation, APK upload, analysis, findings with evidence,
      coverage/opacity, report generation, PDF download, portable package and
      verifier, AI brief with citations (or an honest “AI disabled” state), and
      the limitations slide.
- [ ] Keep the recording free of secrets, API keys, personal data and real
      malware.
- [ ] Upload to Google Drive.
- [ ] Set sharing to **Viewer** for `hackathonccsubihar@gmail.com`.
- [ ] Verify the link opens in a private browser window.
- [ ] Record the link in the submission form.

---

## 6. Portal submission (team leader)

- [ ] Open the official portal before the deadline.
- [ ] Fill in team, repository, video and project-description fields.
- [ ] Paste the Google Drive link (not a local path).
- [ ] Confirm the repository is private and accessible to the organisers if they
      request access.
- [ ] Submit before **26 October 2026, 23:59 IST**.
- [ ] Save the submission confirmation (screenshot or PDF).

---

## 7. Claims that must not be made

The evidence does **not** support these statements, and the submission must not
make them:

- ❌ “Vulnerability-free”, “100% detection”, “zero false positives” or any
  calibrated malware probability.
- ❌ “Fully integrated certificate/SCA/evasion engines” — Phases 06 and 07 are
  **PASS (limited)** as of 2026-10-26: supervised runners, normalizers and live
  jobs exist. SCA vulnerability matching remains unavailable without an OSV
  snapshot (X-02), so no vulnerability-coverage claim is made.
- ❌ “Live AI inference verified” as a general claim — one local model
  (`qwen2.5:0.5b` on one host) and one opt-in external NVIDIA configuration
  were verified; this is not a claim about all models/providers, production
  reliability or model accuracy.
- ❌ “Live threat-intelligence lookups verified” as a general claim — Phase 14
  verified MalwareBazaar/URLhaus on 2026-10-26; schemas/terms are point-in-time
  and no full-binary transfer occurs.
- ❌ “Production-grade sandbox/detonation” — not implemented.
- ❌ “Phases 13 and 15–17 complete without limits” — Phases 13/14 closed PASS
  and Phases 15–17 closed **PASS (limited)** on 2026-10-26 under the external
  exceptions X-03…X-14. Phase 08 remains PARTIAL (no live ADB/Frida capture).
- ❌ “Daily commit history” — the repository does not contain one.
- ❌ “MinIO path verified” — the MinIO product image is unpullable; the verified
  store is the RustFS S3-compatible fallback.

---

## 8. Pre-submission verification (run these, then submit)

```bash
cd "/run/media/ma1nduck/College & Tools/droidtrace-project"

# 1. Working tree is clean and pushed
git status --short
git log --oneline -10
git push origin main

# 2. CI is green on the pushed commit
gh run list --limit 1 --json headSha,status,conclusion,url

# 3. Core gates (expected: 966/8, 178/1, 114, 36, 0 mypy issues)
uv run --project backend pytest backend/tests -q
uv run --project worker pytest worker/tests -q
uv run --project worker pytest tests/quality -q
npm --prefix frontend run test
uv run --project backend mypy backend/src
uv run --project worker mypy --config-file worker/mypy.ini worker/src

# 4. Static catalogue is in sync
python3 scripts/sync_static_rules.py --check

# 5. No secrets or binaries are tracked
git ls-files | grep -Ei '\.(apk|db|sqlite3|env)$|(^|/)secrets/' || true
```

Then complete sections 3–6 and submit.

---

## 9. Final gate

- [x] CI green: run
      [`40063703809`](https://github.com/KartikTengar/droidtrace/actions/runs/40063703809)
      on commit `7112a86` passed all six jobs; the follow-up is docs-only.
- [ ] Repository private; collaborators added.
- [ ] Video recorded, uploaded and link-verified.
- [ ] Portal submitted before the deadline with the confirmation saved.
- [ ] Organiser clarification sent (or a written decision recorded not to send
      it).
- [ ] No claim from section 7 appears in the submission text.
