# RESEARCH-CARD-011 — Plugin / CLI Integration

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "Plugin/CLI integration"; §3.7; §3.2 "plugin/CLI integration"
- **Related:** ADR-007 (worker isolation); ADR-014 (authorization)

## 1. Problem statement

The current engine integration is fixed: three engines (androguard,
apkid, quark) wired through the worker's subprocess runner with a
bounded input/output contract. The question: can a **plugin
interface** be added so that new engines or analysis passes can be
introduced without a core change, and a **CLI surface** so that an
operator can invoke a single engine's pass directly against an
artifact outside the full workflow (e.g. "run just the quark pass
on this APK for a quick check")?

The hard part is not the CLI — it is the plugin boundary. A plugin
that can read the raw artifact but also write to the case store
crosses the authorization boundary in ADR-014; a plugin that runs
arbitrary code in-process violates the subprocess isolation in
ADR-007. The plugin contract must be narrow: input (artifact digest
+ engine config), output (raw report artifact + derived findings),
and a bounded resource envelope — no network, no case-store write,
no execution of the analyzed code.

## 2. User value

- **Plugin interface:** a new engine (or a new version of an
  existing engine's pass) can be added without touching the core
  runner; the worker discovers the plugin at start, verifies its
  contract version, and refuses an incompatible one at load time.
- **CLI surface:** an operator with a single APK and a question
  ("does quark flag this?") gets a bounded, digest-verified answer
  without creating a case, uploading through the API, and waiting
  for the full harness. The CLI output is a raw report artifact —
  the same format the worker would produce — so it is directly
  importable into a case later.

## 3. Dependency graph

- Phase 4 engine adapters (the existing androguard/apkid/quark
  adapters are the first plugins; the plugin interface is the
  generalization of what they already do).
- ADR-007 isolation: the plugin runs as a subprocess with the same
  no-egress, no-Docker-socket, read-only-FS constraints as the
  worker. The plugin cannot have more privileges than the worker.
- ADR-014 authorization: the CLI must authenticate against the
  backend's API (an API key with the engine's `Action.RUN` scope)
  before the pass runs; a CLI with no auth is a backdoor.
- The plugin contract version (input schema, output schema,
  resource envelope) must be a versioned, published contract —
  not a Python import — so that a plugin written in another language
  is not excluded by the interface.

## 4. Evidence to be produced (if built)

- A **plugin contract** (versioned): the input schema (artifact
  digest, engine config with its own version), the output schema
  (raw report artifact digest, derived findings in the DroidTrace
  evidence contract), the resource envelope (max time, max memory,
  max output size), and the isolation constraints (no egress, no
  case-store write). The contract is a document, not an API
  endpoint.
- A **CLI binary** (or a `droidtrace-engine` subcommand) that
  authenticates, fetches the artifact by digest, runs the pass in a
  subprocess with the envelope, verifies the output's digest, and
  prints the report. No network fetch of the *analyzed* binary to
  a third party (ADR-007 / ADR-010 invariant).
- A **test fixture** per plugin: the input, the expected output
  digest, and the envelope limits, run as a CI gate.

## 5. False-positive modes

- **Plugin scope creep:** a plugin that reads the artifact and *also*
  POSTs to a remote service (e.g. a "cloud analysis" plugin) violates
  ADR-007's no-egress rule and ADR-010's no-third-party-transfer
  invariant. The envelope must include a network policy, and
  violating it is a hard failure, not a warning.
- **Contract drift:** a plugin built against contract v1 that
  silently produces output in a v2 shape will pass a loose
  verifier. The contract version is checked at load time; a
  mismatch is a refusal, not a warning.
- **CLI auth bypass:** a CLI that runs the pass against a local
  file path without going through the API's authorization check
  bypasses ADR-014. The CLI's local-path mode (if it exists) is
  explicitly *outside* the case store and *outside* the audit log;
  it is an operator tool, not a case operation, and it must say
  so in its output.
- **Resource envelope bypass:** a plugin that forks a subprocess
  to escape its envelope (a common trick in the "sandbox escape"
  literature) is a case for card 006's isolation research; this
  card's envelope is a limit, not a sandbox — the lab boundary for
  a truly untrusted plugin is a different, harder problem.

## 6. Resource budget

The plugin's resource envelope is *per-pass*, not per-case: max
time (default 120 s, configurable in the engine config), max memory
(2 GB), max output size (100 MB). The CLI's authentication round-trip
is a single API call; the artifact fetch is by digest from the raw
store (no re-upload). The plugin's subprocess inherits the worker's
isolation profile; no new container is started for the plugin.

## 7. Upstream / literature review (to complete when work starts)

The plugin contract design is informed by existing engine-plugin
patterns (YOLO's plugin interface, ClamAV's plugin model, YARA's
language as a plugin-like extension) and by the existing
subprocess-isolation pattern already in `droidtrace.engines.programs`.
No upstream tool is assumed; the contract is a first-party design
decision.

## 8. Licences

The plugin interface is a versioned contract, not a dependency.
Any plugin brought in as a third-party engine (e.g. a new version
of an existing tool, or a new tool entirely) must be added to
`inventory.json` with its licence, version, pin, and
`network_at_runtime: false`. The CLI is first-party.

## 9. Dataset requirements

Per-plugin test fixtures: ≥ 3 positive cases (artifact + expected
output digest), ≥ 2 negative cases (artifact + expected `no_findings`
or `unsupported_input`), and ≥ 2 edge cases (envelope-exceeding
input, malformed output, contract-version mismatch). The corpus is
the same fixture corpus already used for the three existing engines
in Phase 4; no new data is required for the *interface* to be
demonstrated.

## 10. Test plan

Fixtures: (a) a plugin with the correct contract version against a
known artifact (must produce the expected output digest);
(b) a plugin with a mismatched contract version (must be refused at
load time, not at run time);
(c) a CLI invocation with a valid API key (must authenticate, fetch
the artifact, run the pass, and print the report);
(d) a CLI invocation with an expired key (must refuse and print the
auth error, not run the pass);
(e) a plugin that exceeds its resource envelope (must be killed and
recorded as `timeout` or `memory_exceeded`, not silently truncated);
(f) a plugin that attempts a network egress (must be blocked and
recorded as `egress_blocked`, not `succeeded`).

## 11. Acceptance threshold

Ship only when: (a) the plugin contract is a versioned, published
document in `docs/`; (b) all three existing engine adapters pass
the contract's test fixtures without modification; (c) the CLI
authenticates against the API and the audit log records CLI-
invoked runs; (d) the resource envelope is enforced in code, not
documented as a guideline; (e) a deliberately-malformed plugin
(wrong contract version, network egress attempt) is refused with
a named error, not a silent failure. Until then, the engine
integration remains the fixed three-engine set.
