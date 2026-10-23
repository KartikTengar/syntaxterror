# Phase 8: Dynamic Evidence Schema, Replay and Controlled Capture

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P08`
- **Status:** Planned until its acceptance gate is verified
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Feature 10, Features 36–37; Sections 8, 14, 16 (Phase 8), 22–25.
- **Prerequisites:** Phases 2–4 accepted. Only controlled, authorized lab devices/emulators; sandboxing requires a separate readiness decision.

## 1. Target outcome

A versioned dynamic-trace pipeline where imported/replayed evidence works deterministically before optional live ADB/Frida capture or sandbox orchestration.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 8 — Dynamic evidence: schema, replay, capture and controlled execution

**Goals**
- Define a versioned trace schema for timestamp, process/package, event type, source tool, method/file/network details, capture device and instrumentation state.
- Implement deterministic trace import, validation and replay before live capture.
- Add a host-side ADB/Frida capture helper against a controlled test device/emulator with documented compatibility and authorization requirements.
- Preserve trace-file hashes and capture metadata; distinguish imported/replayed traces from live observations.
- Introduce sandbox orchestration only after the capture and evidence schemas are stable. Do not rely on nested virtualization unless it has been proven reliable on the target environment.
- Record the limits of instrumentation, observation window, missing permissions and unobserved behavior.

**Deliverables**
- `dynamic_trace_schema.py`, `trace_importer.py`, `trace_replay.py`, optional capture helper and documented test profiles.

**Exit gate**: A known controlled test produces a repeatable trace; replay results are stable; static and dynamic evidence are visibly distinct; failed or incomplete capture cannot be reported as “no suspicious behavior.”

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Define a versioned trace event schema with event ID, timestamp/time basis, package/process, event type, source tool/version, capture mode (imported/replayed/live), device/emulator profile, instrumentation state, event payload, integrity metadata and parse warnings.
2. Use typed event families for network connections/requests, file/permission/process activity, method/API events, dynamic-code loading, and `runtime_exec_tampering` where the supported observation source justifies it. Do not label a generic runtime event as tampering without evidence.
3. Implement deterministic trace bundle import, schema validation, normalization, hash verification and replay before connecting to a real device. Preserve the original trace bundle and parser output.
4. Create controlled test trace bundles that demonstrate known benign and suspicious events without containing harmful payloads. Include malformed and partial traces.
5. Add an opt-in host-side ADB/Frida capture helper with version/capability checks, explicit target selection, authorization reminder, timeout, capture stop, and clear distinction between failed instrumentation and no events observed.
6. Keep dynamic evidence separate from static analysis findings; create cross-references/correlations rather than rewriting static facts. Record the observation window, permissions, hooked methods, lost events, instrumentation failures and environmental limitations.
7. Design sandbox orchestration behind an interface, but do not ship a claimed sandbox unless isolation, networking, reset, telemetry and escape-risk controls have been demonstrated. Never rely on nested virtualization until tested on target hardware/host.
8. Prevent dynamic capture from connecting to arbitrary public targets or installing/running user samples without explicit operator confirmation and an authorized lab profile.
9. Add fixtures for event ordering, timezone/timestamp precision, duplicate events, dropped events, missing device metadata, interrupted capture, parser failure and tampered trace hashes.
10. Document that unobserved behavior is not proof that behavior does not exist.

## 4. Expected deliverables

- [ ] Versioned dynamic event schema and data dictionary
- [ ] Trace importer/validator/replay service
- [ ] Synthetic/curated safe trace bundle corpus
- [ ] Optional bounded ADB/Frida capture helper
- [ ] Dynamic capture profiles and sandbox readiness decision
- [ ] Static/dynamic correlation references

## 5. Verification and acceptance checklist

- [ ] Same trace fixture replays to the same normalized events in repeat tests.
- [ ] Trace bytes are hash-verified and original bundle retained.
- [ ] Imported/replayed/live capture modes are visibly distinct.
- [ ] Capture interruption, instrumentation failure, and missing telemetry do not become “no suspicious behavior”.
- [ ] `runtime_exec_tampering` is emitted only when typed evidence satisfies its rule.
- [ ] Live capture can only target configured/confirmed lab devices and has a stop/cleanup path.

## 6. Risks and non-negotiable guardrails

- Instrumentation can alter app behavior or miss events; document that limitation.
- A trace is evidence of observed behavior in one environment/window, not proof of all app behavior.
- Do not start with unrestricted malware detonation or public network access.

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
