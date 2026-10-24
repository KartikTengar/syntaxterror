# Organiser Clarification — Ready-to-Send Message

**Channel:** Use official hackathon contact channel (email, portal message, or Discord)  
**From:** KartikTengar (Team Leader, team `droidtrace`)  
**Repository:** `https://github.com/KartikTengar/droidtrace` (private — can grant read access)

---

## Subject Line Options

- **Option 1:** Clarification Request: Iterative Commit History Requirement — Team droidtrace (PS-02)
- **Option 2:** Question re: Git History Requirement for Late Repository Initialization — DroidTrace (PS-02)
- **Option 3:** [PS-02/droidtrace] Iterative Commit Rule Clarification Needed

---

## Message Body

---

**To:** Cyber Hackathon 2026 Organisers  
**From:** Team `droidtrace` (Team Leader: KartikTengar)  
**Problem Statement:** PS-02 (Android Application Security & Forensic Analysis Platform)  
**Repository:** `https://github.com/KartikTengar/droidtrace` (PRIVATE)

---

Dear Organisers,

We are preparing our submission for PS-02 (DroidTrace) and need clarification on the **iterative commit history requirement**.

### Our Situation

Our team has been developing DroidTrace since the hackathon began, but **no Git repository was initialized during the development window**. The workspace was managed without version control until the submission preparation phase (this week).

**Current repository state:**
- Repository created: 2026-10-23 (this week)
- A genuine commit series created during submission preparation: initial reviewed import, CI repairs, encrypted stateless session support, static-engine integration, and documentation/audit reconciliation
- No commit predates repository initialization; no history was rewritten or backdated
- Repository: `https://github.com/KartikTengar/droidtrace` (PRIVATE)
- All development work completed before repository initialization

### Specific Questions

1. **Does a repository initialized at submission time, containing a genuine commit series created after initialization (no backdated commits), satisfy the "iterative commit history spanning the development window" requirement?**

2. **What constitutes "iterative"?** Must commits be made *during* active development, or is a single comprehensive commit representing the full development output sufficient?

3. **Are fabricated historical commits prohibited?** We want confirmation that creating backdated/synthetic commits to simulate iterative history would be a violation.

4. **If the requirement cannot be met due to late initialization, what alternative evidence is accepted?** We have:
   - Phase reports documenting work per phase (Phases 00–20)
   - ADRs recording architectural decisions with timestamps
   - Test evidence: 966 backend tests passed (8 skipped), 178 worker tests passed (1 skipped), 114 frontend tests, 36 quality/fuzz/security tests and 25 integration tests
   - Preserved container stacks from each development phase (`droidtrace-mon`, `droidtrace-p16`)
   - Research evaluation cards with timestamps

### Our Commitment

- **We will not fabricate history.** No backdated commits, no synthetic commit sequences, no history rewriting.
- **We have genuine development evidence** — 21 phases of documented work, 1,300+ executed checks (966 backend, 178 worker, 114 frontend, 36 quality, 25 integration), preserved stacks, and an ADR trail.
- **We seek your guidance** to comply with the spirit of the rule (demonstrate genuine iterative development) while being honest about the late Git initialization.

### Request

Please confirm:
1. Whether late repository initialization with a genuine post-initialization commit series satisfies the requirement
2. If not, what remediation is acceptable (without fabrication)
3. Deadline for any required remediation

---

**Repository for verification:** `https://github.com/KartikTengar/droidtrace` (private — we can grant read access to organisers)

**Contact:** KartikTengar (team leader)

---

Thank you for your clarification.

---

## Short Version (for Discord/Slack/Chat)

> **Team droidtrace (PS-02) — Clarification needed on iterative commit history rule.**
> 
> Our repo was initialized this week; all development happened before Git init, and all commits since are genuine (no backdated history). Does this satisfy the "iterative commits during development window" requirement? We will NOT fabricate history. We have 21 phases of docs, 1,300+ executed checks, preserved stacks as evidence. Please advise what's acceptable. Repo: github.com/KartikTengar/droidtrace (private)

---

## Follow-Up Template (if no response in 24 hours)

**Subject:** Follow-up: Iterative Commit History Clarification — Team droidtrace (PS-02)

> Dear Organisers,
> 
> Following up on our clarification request below. The submission deadline is 26 October 2026, and we need to finalize our submission approach. Could you please advise on the iterative commit history requirement for late repository initialization?
> 
> Thank you,
> KartikTengar (team droidtrace)

---

*Save this file and send via the official hackathon contact channel. Keep a copy of the sent message for your records.*