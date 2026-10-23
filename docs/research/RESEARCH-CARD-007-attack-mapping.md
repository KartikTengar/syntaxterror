# RESEARCH-CARD-007 — ATT&CK Mobile Mapping and Behavior-Chain Visualization

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "ATT&CK Mobile mapping and validated behavior-chain visualization"; §3.6
- **Related:** Phase 5–6 findings; card 006 (dynamic traces); card 010 (AI claims)

## 1. Problem statement

The plan is explicit about the boundary: **map only behaviors actually
supported by findings/traces, and cite the mapping rationale**.
The risk is the opposite of a missing mapping: a UI that displays a
"MITRE ATT&CK technique" next to a permission string, where the
mapping is asserted by the tool without evidence of the technique's
preconditions being met. The question this card addresses: what is the
minimum evidence required to attach a technique ID to a finding or
trace segment, and how is the "validated" part of the behavior-chain
visualization validated?

## 2. User value

- Analysts can read a report in two registers at once: DroidTrace's
  own finding taxonomy and ATT&CK's tactic/technique structure, which
  is the shared vocabulary in most threat-intel workflows.
- Behavior-chain visualization: a chain of findings/trace segments
  ordered by ATT&CK tactic progression (initial access → execution →
  persistence → …), which is a *display* of the mapping, not a
  detection capability.

## 3. Dependency graph

- Phase 5–6 finding types (the mappings attach to *existing* findings,
  not new detectors).
- Phase 14 trace contract for the trace-segment mappings.
- Card 006 (dynamic traces) improves mapping confidence; in its absence,
  mappings are inferred from static findings only and must say so.
- A mapping-table artifact (technique → DroidTrace finding type, with
  rationale and the precondition check) must exist *before* any UI
  shows the mapping.

## 4. Evidence to be produced (if built)

A **mapping table** is the first artifact, not a UI. Per row: the
ATT&CK technique ID (versioned — ATT&CK updates technique IDs; the
table pins a version), the DroidTrace finding type or trace-segment
pattern it maps to, the rationale (which precondition of the technique
the finding satisfies), and the confidence class (confirmed from
observed behavior vs. inferred from static signature). The UI then
renders only rows in the table; a finding with no table row is
rendered without a technique tag, not with a guessed one.

## 5. False-positive modes

- **Permission ≠ technique:** `INTERNET` permission does not establish
  `T1132` (Application Access) or `T1041` (Exfiltration Over C2
  Protocol); the mapping must cite the finding that shows the
  exfiltration, not the permission. Plan §3.6 explicitly forbids
  mapping "every permission/API to a technique without context".
- **Stale technique IDs:** ATT&CK Mobile retires and renumbers
  techniques; the mapping table must pin the ATT&CK version it was
  built against, and the UI must not silently render a retired ID
  without a warning.
- **Inferred vs. observed conflation:** a mapping from a static finding
  is *inferred* (the app *could* do X); a mapping from a trace is
  *observed* (the app *did* do X). The two must be visually
  distinguished, or analysts will read an inferred mapping as
  confirmed behavior.
- **Visualization over-claims:** a "behavior chain" in a UI implies a
  causal sequence; the mapping table's order is a *display order*, not
  an assertion that the app executed the techniques in that sequence
  unless a trace supports it.

## 6. Resource budget

The mapping table is a static data artifact: no runtime cost beyond
rendering. The behavior-chain visualization is a graph layout over
existing findings: bounded by the case's finding count, no new
computation.

## 7. Upstream / literature review (to complete when work starts)

The MITRE ATT&CK Mobile framework itself (version and technique
status pages), and how prior tools (MalwareBazaar tags, VirusTotal's
ATT&CK annotations) handle the mapping-confidence problem. The card's
position differs from most: **no mapping without a written rationale
row**, which is stricter than most commercial tools.

## 8. Licences

MITRE ATT&CK is MITRE-licensed; the framework's content may be used
and cited under MITRE's terms (ATT&CK is freely available; check the
current license page when the table is built — the licence terms have
shifted between versions). The mapping table itself is a first-party
artifact; the technique IDs and names are cited from MITRE with the
version pinned.

## 9. Dataset requirements

A mapping table built and reviewed against the ATT&CK version in use,
with every row's rationale written. No labelled dataset is required
for the table itself; the *confidence class* per row (observed vs.
inferred) requires card 006's traces for the "observed" rows.
Without card 006, all rows are "inferred" and the UI must say so.

## 10. Test plan

Fixtures: a case with only `INTERNET` permission (must not render a
technique tag); a case with a network-egress trace (may render an
"observed" mapping); a case spanning an ATT&CK version change (must
flag the retired ID, not silently drop the mapping).

## 11. Acceptance threshold

Ship only when: (a) the mapping table exists as a versioned artifact in
`docs/research/` with rationale for every row; (b) the UI distinguishes
"observed" (trace-backed) from "inferred" (static-only) mappings with
different visual treatment; (c) the ATT&CK version is pinned and a
retired-technique warning path is tested; (d) no finding renders a
technique tag without a table row. Until then, the visualization does
not exist — a mapping without rationale is not shipped.
