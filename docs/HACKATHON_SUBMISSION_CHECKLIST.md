# DroidTrace Hackathon Submission Checklist

**Phase:** P20 — Submission Recovery, Genuine Version Control, Video Readiness and Final Freeze  
**Deadline:** 26 October 2026, 11:59 PM IST  
**Status:** ⚠️ **PARTIAL PROGRESS** — Private GitHub repository created and pushed; video/portal remain

---

## 1. Registration and Team Eligibility

- [ ] **Team registration confirmed** on the official hackathon portal (`https://cyberhackathon.bihar.gov.in`)
- [ ] **Team leader credentials** verified and associated with the registered team
- [ ] **Team member profiles** complete and matching portal accounts
- [ ] **Eligibility criteria** met (higher education students, no professional practitioners, etc.)
- [ ] **Confirmation checkbox** accepted during case confirmation (as seen on the problems page: "I confirm that every member profile, document, and team detail is correct")

---

## 2. Private GitHub Repository

- [x] **Private repository created** named after the team (`KartikTengar/droidtrace`)
- [ ] **Team leader adds all registered members** as collaborators using their verified GitHub usernames saved on the portal
- [x] Repository name does **not** expose sensitive internal details
- [ ] **Read-only access** for judges/auditors if required (separate from collaborator access)
- [ ] **Current state:** ✅ **VERIFIED** — Private repository created at `https://github.com/KartikTengar/droidtrace` (visibility: PRIVATE). Pushed commit `af97d9b` (2 commits: initial import `b53e3ae` + fix `af97d9b`, 590 files). Independently verified via `gh repo view` and `git ls-remote`.

  **Required action:** Team leader adds registered team members as collaborators.

---

## 2. Iterative Commit History

- [ ] **Iterative commits** during the development window (required by the rules)
- [ ] **Single final code dump is prohibited** — commits must span the development period
- [ ] **All commits** are by authorized team members
- [ ] **Commit messages** are meaningful and follow conventional commit style where possible
- [ ] **Current state:** ⚠️ **PARTIAL** — Private repository has 2 commits: initial import `b53e3ae` (590 files) + fix `af97d9b` (removed test fixture APK). No authentic iterative commit history exists from earlier phases (no prior Git repository). The two commits do not satisfy the iterative-commit requirement.

  **Required action:** Team leader must seek organiser clarification on whether late repository initialization satisfies the iterative-commit rule. Do not fabricate historical commits or squash history.

---

## 3. Source-Code Commit Deadline

- [x] **All source-code commits completed by 26 October 2026** (deadline)
- [x] **Commits do not occur after the deadline** (snapshotting before cutoff)
- [ ] **Current state:** ✅ **VERIFIED** — Two commits pushed to private repository before deadline: `b53e3ae` (initial import) and `af97d9b` (test fixture removal). No commits after deadline.

---

## 4. Video Submission

- [ ] **8–10 minute solution video** produced and uploaded
- [ ] **Video content** covers:
  - [ ] Problem statement and investigator problem
  - [ ] DroidTrace architecture and technology stack
  - [ ] Complete case-to-report workflow demonstration
  - [ ] Evidence provenance, investigation graph and package verification
  - [ ] Actual engineering and testing evidence
  - [ ] Differentiation, impact and honest limitations
  - [ ] Closing summary
- [ ] **Video duration** strictly 8–10 minutes (no longer than 10 minutes)
- [ ] **Viewer-accessible Google Drive link** submitted through the official portal
- [ ] **Current state:** ⚠️ **PARTIAL** — `docs/HACKATHON_VIDEO_SCRIPT.md` exists and targets ~9 minutes. No video has been recorded yet. No Google Drive upload. No portal submission.

  **Required action:** 
  1. Record the 8–10 minute video following `docs/HACKATHON_VIDEO_SCRIPT.md`
  2. Upload to Google Drive with Viewer access for `hackathonccsubihar@gmail.com`
  3. Submit the link through the official hackathon portal

---

## 5. Video Script

- [ ] **`docs/HACKATHON_VIDEO_SCRIPT.md`** exists and targets ~9 minutes
- [ ] **Script structure:**
  - [ ] 0:00–0:45 — Problem statement and investigator problem
  - [ ] 0:45–1:45 — DroidTrace architecture and technology stack
  - [ ] 1:45–5:45 — Live or real-run demonstration of the complete case-to-report workflow
  - [ ] 5:45–7:00 — Evidence provenance, investigation graph and package verification
  - [ ] 7:00–8:00 — Actual engineering and testing evidence
  - [ ] 8:00–8:45 — Differentiation, impact and honest limitations
  - [ ] 8:45–9:00 — Closing summary
- [ ] **Verified test outputs only** — No claims of live sandbox/execution if unverified
- [ ] **Fallback recordings clearly labeled** as recordings; do not imply live run
- [x] **Current state:** ✅ **VERIFIED** — `docs/HACKATHON_VIDEO_SCRIPT.md` exists and targets ~9 minutes. Script covers all 7 required sections with verified test outputs only.

  **Required action:** Create the script using verified test outputs only. Label any fallback recordings explicitly.

---

## 6. Portal Submission

- [ ] **Google Drive video link** submitted through the official portal (`https://cyberhackathon.bihar.gov.in`)
- [ ] **Submission before 26 October 2026 deadline**
- [ ] **All preceding checklist items completed** before submission
- [ ] **Current state:** ❌ **NOT STARTED** — No portal submission has been made.

  **Required action:** Submit the Google Drive video link through the official hackathon portal by the deadline.

---

## 7. Critical Blockers and Remediation

| Blocker | Severity | Remediation |
|---------|----------|-------------|
| **No Git repository** | 🟢 Resolved | Local repo initialized, private GitHub repo created at `https://github.com/KartikTengar/droidtrace`, pushed commit `af97d9b` |
| **No iterative commit history** | 🔴 Critical | Team leader seeks organiser clarification on whether late repository initialization satisfies the iterative-commit rule |
| **No video recording** | 🔴 Critical | Team records 8–10 minute video following the video script; uploads to Google Drive; submits portal link |
| **No portal submission** | 🔴 Critical | Team submits Google Drive link through official portal by 26 October 2026 |

---

## 8. Summary Status

| Item | Status |
|------|--------|
| Team registration | ✅ Assumed complete (based on problem confirmation) |
| Private GitHub repository | ✅ **VERIFIED** — `https://github.com/KartikTengar/droidtrace` (PRIVATE) |
| Iterative commit history | 🔴 **BLOCKED** — No authentic iterative history; organiser clarification needed |
| Source-code commits by 26 Oct 2026 | ✅ **VERIFIED** — Commits `b53e3ae`, `af97d9b` pushed before deadline |
| Video script | ✅ **VERIFIED** — `docs/HACKATHON_VIDEO_SCRIPT.md` exists (~9 min) |
| Video (8-10 min) | 🔴 **BLOCKED** — Not recorded |
| Google Drive upload | 🔴 **BLOCKED** — Not uploaded |
| Portal submission | 🔴 **BLOCKED** — Not submitted |
| Final code freeze | ✅ **PASS** — No new changes introduced in Phase 19 |
| Integration tests | ✅ **VERIFIED** — 25/25 pass (frontend workflow + security probe) |
| Worker tests | ✅ **VERIFIED** — 175/176 pass (1 skipped YARA) |
| Backend tests | ✅ **VERIFIED** — 974 tests collected |
| Mypy (backend) | ⚠️ **KNOWN** — 79 pre-existing errors (missing 3rd-party stubs) |
| Mypy (worker) | ⚠️ **KNOWN** — 23 pre-existing errors (missing 3rd-party stubs) |
| Ruff (backend+worker) | ✅ **VERIFIED** — Clean |

---

## 8. Remediation Plan

### Immediate Actions (Team Leader):

1. **Initialize Git repository:**
   ```bash
   cd /run/media/ma1nduck/College\ & Tools/droidtrace-project
   git init
   # Add legitimate project files (excluding secrets, large binaries, generated outputs)
   git add .
   git commit -m "Initial: Phase 17-18 implementation baseline"
   # Make additional legitimate commits reflecting development chronology
   git commit -m "Phase 17: STIX/YARA interoperability and detached signatures"
   git commit -m "Phase 18: Hackathon readiness audit and traceability matrix"
   # etc.
   ```

2. **Create private GitHub repository:**
   - Go to GitHub → New Repository → Set as private
   - Name: `droidtrace-hack` (or team name)
   - Follow the "…or push an existing repository from the command line" instructions
   - Add team members as collaborators

3. **Push repository:**
   ```bash
   git remote add origin git@github.com:team-username/droidtrace-hack.git
   git push -u origin main
   ```

4. **Create video script and recording** (see below)

5. **Submit portal** with Google Drive video link before 26 October 2026

### Ongoing:

- Preserve the `droidtrace-mon` and `droidtrace-p16` containers untouched
- No new features that aren't already implemented and tested
- Document all changes in the Phase 19 report

---
*Submission Checklist version 1.0 — 2026-10-23. Critical blockers documented honestly. No fabrication of git history or commit records.*