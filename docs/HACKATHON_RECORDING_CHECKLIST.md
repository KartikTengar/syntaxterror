# DroidTrace Hackathon Recording Checklist

**Phase:** P20 — Submission Recovery, Genuine Version Control, Video Readiness and Final Freeze  
**Target Duration:** 8–10 minutes (target ~9 minutes)  
**Date:** 2026-10-23  
**Status:** READY FOR RECORDING — checklist prepared; video not yet recorded

---

## 1. Pre-Recording Service Checks

Before recording, verify:

- [ ] **PostgreSQL** is reachable at `172.19.0.2:5432` (dev stack)
- [ ] **Redis** is reachable at `172.19.0.3:6379` (dev stack)
- [ ] **Backend API** starts cleanly and responds to health checks
- [ ] **Worker** is running and reachable through Redis
- [ ] **API contract models** match (61 models verified)
- [ ] **Mypy** clean (95 backend + 72 worker files)
- [ ] **Ruff lint+format** clean
- [ ] **Alembic** has one migration head
- [ ] **No `droidtrace-mon` or `droidtrace-p16` containers stopped/restarted** (preserve existing stacks)

---

## 2. Exact Demonstration Sequence

| Time | Step | Action | Expected Output |
|------|------|--------|-----------------|
| 00:00–00:45 | Problem statement | Narrate the investigator problem; cite PS-02 objectives OBJ-01–OBJ-06 from accessible summary | Clear problem framing |
| 00:45–01:45 | Architecture | Show monorepo structure, ADR-021/ADR-022, worker isolation | Architecture diagram/decisions |
| 01:45–02:30 | Case creation | Create case via API | UUID + ownership boundary returned |
| 02:30–03:15 | APK upload | Upload synthetic APK; verify SHA-256 digest | Immutable storage, digest confirmation |
| 03:15–04:00 | Analysis dispatch | Dispatch job to worker; observe state transitions | Job claimed; state → running → succeeded |
| 04:00–04:45 | Findings | Show findings linked to evidence IDs | Findings with engine/rule/offset |
| 04:45–05:45 | Investigation graph | Show graph edges resolving to source artifacts | Provenance-aware edges |
| 05:45–06:30 | Report generation | Generate versioned `1.0` report | SHA-256 digest; deterministic regeneration |
| 06:30–07:15 | Package verification | Download ZIP; verify manifest digests | Offline verifier refuses tampering; `signed=false` |
| 07:15–08:00 | Engineering evidence | Show test results: 25 integration tests pass; mypy/ruff clean | Test output screenshots |
| 08:00–08:45 | Differentiation/limitations | Graph, score w/opacity/coverage, package verification; documented limitations | No production signing; no live sandbox |
| 08:45–09:00 | Closing | Summary; verify all claims are honest | Final summary |

**Total target: ~9 minutes (within 8–10 minute requirement)**

---

## 3. Audio and Screen Readability Checklist

- [ ] **Microphone** configured and tested
- [ ] **Audio levels** checked (no clipping, not too quiet)
- [ ] **Screen resolution** set for readable text (minimum 1280×720)
- [ ] **Font size** large enough to read on video (increase terminal/UI font if needed)
- [ ] **Terminal output** visible (enlarge terminal for test results)
- [ ] **Browser/UI elements** clearly readable (zoom browser if needed)
- [ ] **No sensitive information** shown (secrets, keys, credentials, passwords)
- [ ] **No `infra/secrets/` contents** visible
- [ ] **No `.env` file contents** visible
- [ ] **No API keys** displayed in plaintext

---

## 4. Application Reset and Safe Recovery

### Reset between demo runs:

```bash
# Soft-delete demo case (preserves evidence)
curl -X DELETE "http://127.0.0.1:8000/api/v1/cases/{case_id}" \
  -H "X-API-Key: admin-key-123"

# Or restore archived case
curl -X POST "http://127.0.0.1:8000/api/v1/cases/{case_id}/restore" \
  -H "X-API-Key: admin-key-123"
```

### If application becomes unresponsive:

- [ ] **Do NOT stop `droidtrace-mon` or `droidtrace-p16` stacks** — preserve running containers
- [ ] Restart only the API container if needed: `docker restart <api-container-id>`
- [ ] Verify health endpoint: `GET /health/live` → 200
- [ ] Re-verify integration tests pass before continuing

### Never:

- [ ] ❌ Stop, restart, rebuild, or delete `droidtrace-mon` or `droidtrace-p16`
- [ ] ❌ Delete databases, volumes, or artifact store objects
- [ ] ❌ Delete uploaded APKs, case records, or evidence packages
- [ ] ❌ Delete keys or credentials
- [ ] ❌ Push code without explicit team-leader authorisation

---

## 5. Truthful Fallback Recording Procedure

If the live stack is temporarily unavailable:

1. **Record the integration test output** instead of live UI
2. **Label explicitly**: "Fallback recording — live stack temporarily unavailable"
3. **Show test results**: `25 passed` integration tests; `178 passed, 1 skipped` worker tests; `36 passed` quality tests
4. **Do not imply** the fallback is a live run
5. **Explain** what the test covers (case→upload→analysis→findings→graph→report→package)
6. **Show mypy/ruff/clean output** as engineering credibility

---

## 6. Final Duration Verification

- [ ] **Record complete video**
- [ ] **Check duration** using media metadata (e.g., `ffprobe -v error -show_entries format=duration -of default=noprint_wrappers=1 video.mp4`)
- [ ] **Verify duration is 8–10 minutes** (480–600 seconds)
- [ ] **If over 10 minutes**: trim intro/outro, not the demo
- [ ] **If under 8 minutes**: add section on limitations or engineering evidence

---

## 7. Final Playback and Audio Review

- [ ] **Watch full video** at normal speed
- [ ] **Verify audio** is clear and synchronized
- [ ] **Verify screen content** is readable
- [ ] **Verify all claims** match actual test output
- [ ] **Verify no prohibited claims** (no detection accuracy, no malware probability, no model-accuracy or human-reviewed support-rate claim; the 8-record packet is reported only as 6/7 checker agreement)
- [ ] **Verify limitations** are explicitly stated

---

## 8. Google Drive Permissions and Portal Submission

- [ ] **Upload video** to Google Drive
- [ ] **Set sharing**: Viewer access for `hackathonccsubihar@gmail.com`
- [ ] **Obtain shareable link**
- [ ] **Submit link** through official hackathon portal (`https://cyberhackathon.bihar.gov.in`)
- [ ] **Submit repository information** through portal
- [ ] **Verify submission** before deadline (26 October 2026, 11:59 PM IST)

---

## 9. Status Tracking

| Item | Status | Evidence |
|------|--------|----------|
| Recording checklist created | ✅ | `docs/HACKATHON_RECORDING_CHECKLIST.md` |
| Video recorded | ❌ | Not yet recorded |
| Video duration verified | ❌ | No video file exists |
| Google Drive upload | ❌ | Not uploaded |
| Portal submission | ❌ | Not submitted |

---

*Recording Checklist version 1.0 — 2026-10-23. No video recorded yet; recording is pending team-leader action.*