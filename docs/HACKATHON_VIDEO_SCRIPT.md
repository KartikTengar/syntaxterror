# DroidTrace Hackathon Video Script

**Phase:** P19 — Submission Compliance, PS-02 Verification, Worker Regression and Demo Freeze  
**Target Duration:** 9 minutes (8:00–9:00)  
**Date:** 2026-10-23  
**Audience:** Hackathon judges  
**Recording format:** Screen capture + narration (or live demo with recording)

---

## 0:00–0:45 — Problem Statement and Investigator Problem

**Narration:**
> "Android application security analysis is fundamentally fragmented. Conventional single-APK scanners produce isolated findings with no traceability to source artifacts, no investigation graph, and no standardized evidence package. For a forensic investigator or analyst, the key questions are never answered: Where did this finding come from? Can the evidence be verified? How do findings relate to one another across artifacts?"

> "DroidTrace was built to answer these questions. It is an AI-assisted Android application security and forensic analysis platform for the Cyber Hackathon 2026, problem statement PS-02. The official problem defines six high-level objectives: APK analysis, suspicious-functionality identification, application-behaviour examination, IoC extraction, explainable findings and risk scores, and an integrated forensic dashboard."

> "Our central investigator problem is this: *How can an analyst achieve full traceability from APK upload through to verified evidence package, with provenance-preserving graphs and scores that are honest about their limitations?*"

> "In this demonstration, we will walk through the complete end-to-end workflow — from case creation to verified evidence package — and show exactly where every piece of data comes from, and where the present boundaries lie."

---

## 0:45–1:45 — Architecture and Technology Stack

**Narration:**
> "DroidTrace is architected as a monorepo of four components — frontend, backend, worker, and shared — following ADR-001. The backend is FastAPI/Python; the worker is a supervised, resource-constrained Python process; the frontend is Next.js/TypeScript; and shared contracts govern all API schemas and evidence formats."

> "Key technology decisions are documented as ADRs — for example, ADR-017 explicitly decides that case packages remain unsigned until a scoped trust-anchor capability exists; ADR-021 specifies Ed25519 key-possession proof only; ADR-022 defines the bounded `droidtrace-stix-2.1-subset/1.0` STIX profile."

> "The worker enforces isolation by design: `network_mode: none`, `--cpus`, `--memory`, `--pids-limit`, read-only root filesystem, tmpfs for `/tmp`, no Docker socket, no network egress (ADR-007). No uploaded APK is ever executed in the API process."

> "All state changes are audited at the database level — a trigger refuses every UPDATE and every DELETE, with no escape hatch (ADR-014)."

---

## 1:45–5:45 — Complete Case-to-Report Workflow Demonstration

**Narration:**
> "Let us run through the complete investigation workflow that our integration test suite verifies — 25 tests passing with a real PostgreSQL and Redis stack."

> "(Step 1) Case creation. I'll create a case — the unit of ownership. The system records the owner principal, and every record under the case inherits that boundary. Another principal's case is not found — it returns 404, never 403. This ownership-before-role enforcement is the first differentiator from conventional scanners."

> "(Step 2) APK upload. I'm uploading a synthetic APK. The system computes SHA-256 on ingest, stores the artifact immutably as a content-addressed object, and returns the digest. The original bytes are never modified — derived artifacts have parent lineage and their own digest."

> "(Step 3) Analysis dispatch. I dispatch an analysis job to the worker — Androguard in a supervised subprocess, argv-only, with wall-clock timeout, resource limits, read-only rootfs, and no network egress. The job enters the Redis queue; the worker claims it via `SELECT ... FOR UPDATE`; the state machine transitions it from created to running to succeeded."

> "(Step 4) Findings extraction. The worker produces findings, each linking to its artifact, engine run, and engine via content-addressed digests. No finding appears without a source. The investigation graph builds edges that resolve to their finding, engine run, artifact, and evidence item — every edge, nothing fabricated."

> "(Step 5) Graph traversal. I open the investigation graph. These edges show relationships between findings, and every edge resolves to its source. Note the legend: this is what a conventional scanner does not provide — provenance-aware edges with explicit 'what it does NOT establish' annotations."

> "(Step 6) Report generation. I generate a versioned `1.0` report from the persisted evidence. The SHA-256 digest is deterministic — regenerate from the saved row and you get the exact same output. The PDF is rendered from the report only, no system HTML renderer needed. The artifact text is delimited as untrusted data."

> "(Step 7) Portable package and verification. I download the portable package — a deterministic ZIP containing `manifest.json`, `report.json`, `report.pdf`, and digest-addressed artifact files. The manifest records `signed=false` — integrity is digest-based, not authenticity. I can verify with the offline verifier: tamper with any file and verification fails. This is what a package that only proves digest integrity (not authorship) looks like."

---

## 5:45–7:00 — Evidence Provenance, Graph and Package Verification

**Narration:**
> "Let us examine the three differentiating capabilities more closely."

> "First, evidence provenance. Every finding tells you the exact artifact digest, the engine version, the ruleset digest, and the location. No finding floats free — it is always grounded in a source. The investigation graph makes this explicit: edges are typed, provenance-aware, and limited in what they claim. An edge legend explains what relationships the graph does NOT establish — no causal order is inferred from unordered findings."

> "Second, the triage score. It is not a single malware probability. It is three separate values — priority, opacity, and coverage — versioned and digest-identified. The same input under the same policy digest produces the same score and explanation. Opacity measures the extent of analysis gaps; coverage measures the analyzed surface. Thresholds are provisional (no labelled corpus exists), and no accuracy or probability claim is made."

> "Third, the portable evidence package. The ZIP's manifest contains every object digest. The offline verifier genuinely checks integrity — if I tamper with any file, verification fails. The package records `signed=false` — it proves digest integrity, not authenticity. Production signing is blocked until key custody, rotation, revocation distribution, trust-root publication, and trusted timestamp/authorization semantics exist (ADR-017)."

---

## 7:00–8:00 — Engineering and Testing Evidence

**Narration:**
> "All of this rests on actual executed tests, not roadmap ambition."

> "Twenty of twenty research evaluation checks pass with a fresh timestamp, confirming reproducibility. Nine hundred sixty-six backend tests pass and eight are skipped, including the upload/analysis/report/package pipeline. One hundred seventy-eight of one seventy-nine worker tests pass, with one skipped YARA test. Strict mypy is clean across 95 backend and 72 worker files. Ruff lint and formatting are clean. Thirty-six of thirty-six cross-component quality tests pass. Twenty-five of twenty-five integration tests pass with a real PostgreSQL and Redis stack — the golden-path workflow."

> "The worker-test story: Phase 16 had 34 mypy errors in 17 worker files (pre-existing Phase 04–08 debt). After the worker-typing slice: zero errors in 72 worker files. The 178/179 worker test count includes one skipped YARA test. No regression failures were introduced in Phase 17 or 18."

> "All claims in this video are grounded in executed tests. Unknown or provisional outcomes are explicitly labelled."

---

## 8:00–8:45 — Differentiation, Impact and Honest Limitations

**Narration:**
> "What differentiates DroidTrace from a conventional APK scanner? Five capabilities, each with documented limitations:"

> "1. Investigation graph with provenance — every edge resolves to its source; no 'related_to'; edge legend explains what it does NOT establish."

> "2. Scored priority with opacity and coverage — three separate values, not a probability; provisional thresholds; no accuracy claim."

> "3. Portable evidence package with offline verification — digest integrity only; `signed=false` explicit; production signing blocked."

> "4. Role-based access with ownership-before-role — a case of another principal is 404, never 403; no RLS, no hash chain (rejected in ADR-014)."

> "5. STIX/YARA bounded interoperability — profile `droidtrace-stix-2.1-subset/1.0`; YARA observation tags with `x-droidtrace-yara-observation` and `x_droidtrace_not_an_indicator=true`; never indicators or verdicts."

> "What does DroidTrace not do? It does not claim detection accuracy or malware probability without a labelled corpus. It does not execute uploaded APKs in the API process. It does not perform live sandbox detonation (Phase 08 unverified, no controlled device). It does not claim a human-reviewed AI support rate or model accuracy: the 8-record packet is complete, and the checker agrees with 6 of 7 determinate labels, but that is a small single-reviewer check, not a benchmark. It does not produce production-trusted signatures (key custody absent). It does not produce a vulnerability-free or production-ready product."

> "The honest limitations are not a bug — they are the boundary conditions that keep this work forensic-grade, not marketing-grade."

---

## 8:45–9:00 — Closing Summary

**Narration:**
> "DroidTrace solves the problem of fragmented, untraceable Android security analysis. It provides investigation graph provenance, scored priority with opacity and coverage, offline-verifiable evidence packages, and role-based access with ownership-before-role enforcement. All claims are grounded in executed tests — 25 integration tests, 966 backend tests with 8 skips, 178 worker tests with 1 skip, and 36 quality tests — and all limitations are explicitly documented."

> "The official PS-02 full specification remains OQ-001 unresolved — the accessible summary confirms six high-level objectives, but the detailed specification requiring portal authentication is not available. All mappings are to the six verified objectives from the accessible summary page."

> "This demonstration is the work of a small, disciplined team that chose demonstrable correctness over feature count. The submission window is 26 October 2026. The video and supporting materials will be filed through the official portal. Thank you for your attention."

---

## Judge Questions — Prepared Answers

> **Q: What differentiates DroidTrace from a conventional APK scanner?**
> A: Investigation graph with provenance, scored priority with opacity/coverage, offline-verifiable packages, ownership-before-role ACL, bounded STIX/YARA interoperability. Each has documented limitations.

> **Q: How does the platform determine risk?**
> A: Through a versioned triage score composed of priority, opacity, and coverage — not a malware probability. Thresholds are provisional (no labelled corpus).

> **Q: What constitutes evidence for a finding?**
> A: Every finding links to its artifact digest, engine run, engine version, and rule — via content-addressed digests. No finding floats free.

> **Q: What happens when an engine fails or cannot analyse the APK?**
> A: Engine failure produces `FAILED` status, not "clean". Distinct states (UNKNOWN, PARTIAL, SKIPPED, FAILED, NOT_APPLICABLE) are first-class throughout the pipeline.

> **Q: How are AI explanations checked?**
> A: AI briefs are read-only, off by default, and every claim must cite a finding in the same report context. Unknown or uncited claims are rejected; "insufficient evidence" is first-class. The AI cannot modify canonical findings or scores.

> **Q: How can investigators verify an exported package?**
> A: The portable ZIP carries a manifest with every object digest. The offline verifier refuses tampering. The package records `signed=false` — integrity is digest-based, not authenticity.

> **Q: What is currently implemented, and what remains experimental?**
> A: Implemented: end-to-end workflow, investigation graph, triage score w/opacity/coverage, portable package w/verification, STIX/YARA bounded interoperability, RBAC ownership-before-role, honest failure states, read-only AI brief with a live local-model path and a completed 8-record human review. Experimental/deferred: live sandbox/detonation, production signing, AI model-accuracy or support-rate claims, DEX similarity without labelled corpus, native ARM64 expansion.

---

## Timing Notes

- Total targeted duration: 9:00
- Section 1–2 (0:45): Problem statement + architecture — 4:30 remaining
- Section 3 (1:45–5:45): Demo — 3:15 remaining
- Section 4 (5:45–7:00): Provenance/graph/package — 1:15 remaining
- Section 5 (7:00–8:00): Engineering evidence — 1:00 remaining
- Section 6 (8:00–8:45): Differentiation/limitations — 0:45 remaining
- Section 7 (8:45–9:00): Closing + judge questions — 1:15 remaining

**Fallback: If the live stack is momentarily unavailable, the recorded narration over screenshots of the 25 integration test results and the test report outputs substitutes for the demo. Each fallback is explicitly labelled as a recording — never implied to be a live run.**

---
*Video script version 1.1 — 2026-10-26. All claims grounded in actual test output. No live sandbox, no production signing, no model-accuracy or human-reviewed support-rate claim; the 8-record review is reported as checker agreement only.*