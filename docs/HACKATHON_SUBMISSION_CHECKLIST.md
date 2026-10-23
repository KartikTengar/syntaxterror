# DroidTrace Hackathon Submission Checklist

**Phase:** P20 — Submission Recovery, Genuine Version Control, Video Readiness and Final Freeze  
**Deadline:** 26 October 2026, 11:59 PM IST  
**Status:** ❌ CRITICAL BLOCKERS — See details below

---

## 1. Registration and Team Eligibility

- [ ] **Team registration confirmed** on the official hackathon portal (`https://cyberhackathon.bihar.gov.in`)
- [ ] **Team leader credentials** verified and associated with the registered team
- [ ] **Team member profiles** complete and matching portal accounts
- [ ] **Eligibility criteria** met (higher education students, no professional practitioners, etc.)
- [ ] **Confirmation checkbox** accepted during case confirmation (as seen on the problems page: "I confirm that every member profile, document, and team detail is correct")

---

## 2. Private GitHub Repository

- [ ] **Private repository created** named after the team (e.g., `droidtrace-hack`)
- [ ] **Team leader adds all registered members** as collaborators using their verified GitHub usernames saved on the portal
- [ ] Repository name does **not** expose sensitive internal details
- [ ] **Read-only access** for judges/auditors if required (separate from collaborator access)
- [ ] **Current state:** ❌ **CRITICAL BLOCKER** — The workspace is **not a Git repository**. No remote exists. No iterative commit history can be provided.

  **Required action:** Team leader must create a private GitHub repository and upload the project's legitimate files. Do not fabricate commit history or push deceptive retrospectives.

---

## 2. Iterative Commit History

- [ ] **Iterative commits** during the development window (required by the rules)
- [ ] **Single final code dump is prohibited** — commits must span the development period
- [ ] **All commits** are by authorized team members
- [ ] **Commit messages** are meaningful and follow conventional commit style where possible
- [ ] **Current state:** ❌ **CRITICAL BLOCKER** — The workspace has **no Git repository** and **no commit history**. `fatal: not a git repository`.

  **Required action:** Team leader initializes a git repo at the project root, adds the project files (excluding secrets, binary artifacts, and generated outputs), makes legitimate commits reflecting the development process, then pushes to the private repository. No `git merge --squash` or history-rewriting that disguises the true development timeline.

---

## 3. Source-Code Commit Deadline

- [ ] **All source-code commits completed by 26 October 2026** (deadline)
- [ ] **Commits do not occur after the deadline** (snapshotting before cutoff)
- [ ] **Current state:** ⚠️ **No git repo** — commits cannot be made until the repo is initialized. The Phase 19 report documents this blocker and documents the team leader's action plan.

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
- [ ] **Current state:** ❌ **NOT STARTED** — No video script, no recording, no Google Drive upload.

  **Required action:** 
  1. Create `docs/HACKATHON_VIDEO_SCRIPT.md` (see below)
  2. Record the 8–10 minute video following the script
  3. Upload to Google Drive with sharing permissions set for viewers
  4. Submit the link through the official hackathon portal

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
- [ ] **Current state:** ❌ **NOT STARTED** — `docs/HACKATHON_VIDEO_SCRIPT.md` does not exist.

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
| **No Git repository** | 🔴 Critical | Team leader initializes git repo, makes legitimate commits, pushes to private GitHub repo |
| **No iterative commit history** | 🔴 Critical | Team leader creates legitimate commit history spanning the development window |
| **No video recording** | 🔴 Critical | Team records 8–10 minute video following the video script; uploads to Google Drive; submits portal link |
| **No portal submission** | 🔴 Critical | Team submits Google Drive link through official portal by 26 October 2026 |

---

## 8. Summary Status

| Item | Status |
|------|--------|
| Team registration | ✅ Assumed complete (based on problem confirmation) |
| Private GitHub repository | 🔴 **BLOCKED** — Repo does not exist |
| Iterative commit history | 🔴 **BLOCKED** — No git repo |
| Source-code commits by 26 Oct 2026 | 🔴 **BLOCKED** — No git repo |
| Video script | 🔴 **BLOCKED** — Not created |
| Video (8-10 min) | 🔴 **BLOCKED** — Not recorded |
| Google Drive upload | 🔴 **BLOCKED** — Not uploaded |
| Portal submission | 🔴 **BLOCKED** — Not submitted |
| Final code freeze | ✅ **PASS** — No new changes introduced in Phase 19 |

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