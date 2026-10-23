# RESEARCH-CARD-006 — Optional Live Sandbox Orchestration

- **Status:** `blocked` (planning document; hard external dependency absent — do not build)
- **Source:** Phase 17 plan §2 "Optional live sandbox orchestration"; §3.5
- **Related:** ADR-007 (worker isolation), ADR-009, plan §5 item 4

## 1. Problem statement

Can DroidTrace optionally detonate a sample in an isolated lab and record
the resulting traces (syscall sequences, network egress attempts, file
system writes) as first-class evidence? The plan is explicit: **the
feature is disabled by default until the safety boundary in §3.5 of the
plan has been documented and tested**. The blocker is that no approved
isolation boundary, reset/rollback mechanism, egress-control verification,
or escape-response procedure exists in this workspace today.

## 2. User value

- Closes the gap between "what the binary says it does" (static) and
  "what the binary does" (dynamic).
- Feeds card 007 (ATT&CK mapping) with observed behavior, not inferred.

## 3. Dependency graph

- A documented trust boundary: sandbox lab profile, network policy
  (egress allow-list), instrumentation coverage, host hardening baseline,
  and a defined response to an escape attempt. **None of these exist
  today.**
- A reset/rollback mechanism for the lab environment after each run.
  **Not implemented.**
- An operational approval process: who authorizes which samples, under
  which conditions. **Not defined.**
- The worker already runs with no egress (ADR-007); the sandbox would
  run in a *separate* lab profile, not in the worker.

## 4. Evidence to be produced (if/when built)

Per-detonation run: the lab profile version, the sample digest, the
instrumented trace (syscall sequence, egress attempts, file writes),
the run's exit state (completed, timeout, crash, escaped), and the
trace's raw artifact digests. No verdict on maliciousness from the trace
alone; verdicts come from the analyst's reading of the trace against
the static findings.

## 5. False-positive / false-confidence modes

- **Lab bias:** a sample that checks for a known sandbox (VMX detection,
  timing probes) will behave differently in a lab than in the wild.
  The trace is only as good as the lab's anti-evasion coverage, which
  must be documented per-run.
- **Trace incompleteness:** without full instrumentation coverage,
  a negative ("no network egress observed") is not a safe claim — the
  sample may have exfiltrated data before the trace started.
  The trace report must state the instrumentation start time.
- **Escape risk:** if a sample escapes the lab, the host may be
  compromised. The escape-response procedure must exist and be tested
  before the first detonation; "the sandbox worked" without a tested
  escape scenario is not a safety claim.
- **Reproducibility:** a run that took 40 s at timestamp T is not
  necessarily reproducible at T+1h; the lab profile and OS version must
  be recorded with the trace.

## 6. Resource budget

The budget is undefined by design: a detonation lab requires
a dedicated host, a defined network policy, and an instrumentation
profile that is itself a research artifact. No budget can be set
until the lab profile is written.

## 7. Upstream / literature review (to complete when work starts)

The plan §3.5 list is the checklist: trust boundaries, reset/rollback,
network policy, instrumentation coverage, host hardening, and
escape-response procedure. Upstream sandbox tooling (sandboxie, Qubes,
dedicated detonation platforms) must be evaluated before any
implementation choice; none is in use today.

## 8. Licences

No tooling decision has been made. Any sandbox product selected must be
added to `inventory.json` with licence, version, pin and
`network_at_runtime` (expected to be `false` — the lab has no egress
by design; the instrumentation may be an out-of-band channel, not a
network channel).

## 9. Dataset requirements

Synthetic or authorized samples only — no production malware.
The plan explicitly names "synthetic/authorized samples" as the
corpus. A test sample suite with known ground-truth behavior
(e.g. a test binary that attempts a blocked egress) is required
before the first live detonation.

## 10. Test plan (pre-build safety gates)

Before any detonation code is written:
- [ ] The lab trust boundary document exists and is signed off
- [ ] Reset/rollback mechanism demonstrated on the lab host
- [ ] Network egress policy verified: lab host cannot reach any
      external address except the instrumentation channel
- [ ] Escape-response procedure documented and at least one
      controlled escape test run in the lab
- [ ] A synthetic test sample with known behavior run end-to-end,
      trace verified against ground truth

If any box is unchecked, the feature stays `blocked`.

## 11. Acceptance threshold

Ship only when every gate in §10 is met with evidence, the feature is
disabled by default, and the first-run report includes the lab profile
version, the trust-boundary document digest, and the escape-response
procedure digest alongside every trace. No detonation is run against
a sample without a recorded authorization.

**Current status: blocked. The trust boundary does not exist in this
workspace; the first step is to write it, not to build the orchestrator.**
