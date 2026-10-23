# RESEARCH-CARD-005 — Advanced Payload Carving / String Decoding / Recursive Deobfuscation

- **Status:** `deferred` (planning document; no implementation, no benchmark, no accuracy claim)
- **Source:** Phase 17 plan §2 "More advanced payload carving/string decoding"
  and "Controlled recursive deobfuscation or unpacking"
- **Related:** Phase 5 string extraction; ADR-009; plan §3.4

## 1. Problem statement

DroidTrace's current string extraction is a bounded scanner. Two gaps:
(a) **payload carving** — detecting and extracting embedded archives
(ZIPs inside DEXs, base64 blobs in resources, encrypted blobs with
recovered keys); and (b) **recursive deobfuscation** — applying a
decoding transform, then re-scanning the output, repeated under a
bounded depth, with each layer's input and output preserved as raw
evidence. The question: what bounded transforms are safe to apply
automatically, and what does the result *prove*?

## 2. User value

- Recovers hidden payloads that the current scanner misses, with a
  reproducible chain: "blob at offset X → base64-decoded → ZIP containing
  Y, extracted to path Z, digest D".
- Each layer is raw evidence (ADR-005): the decoding is a *transformation*
  recorded as a derived artifact, never a replacement of the source.

## 3. Dependency graph

- Phase 2 raw store (each layer is a derived artifact of the prior layer
  with the transform name and input digest recorded).
- Phase 5 string scanner as the first layer.
- No execution of extracted code — carving produces *files*, not
  *behavior*; a deobfuscation layer never runs the result in-process.

## 4. Evidence to be produced (if built)

A carving report listing every layer found: input artifact digest,
transform name, output artifact digest, and the scanner's observations on
the output (new strings, new archives, new DEX headers). No verdict on
the *meaning* of the extracted payload — only that it is there and
what it is structurally.

## 5. False-positive modes

- **Base64 false positives:** any sufficiently long ASCII string looks
  base64-encodable; a decode-then-validate step (the output must be
  structurally valid — ZIP header, DEX magic, JSON structure) is
  mandatory, not optional.
- **Infinite-loop / explosion risk:** a 1 KB blob that decodes to 500 KB
  that decodes to 500 MB — the depth cap (target: 3 layers) and a
  per-layer size cap (target: 100 MB) are hard limits, not soft ones.
  Exceeding either stops the transform; the partial result is recorded,
  not dropped silently.
- **Decoding ≠ understanding:** a carved ZIP with a second encrypted
  layer inside is "encrypted layer at depth 2", not "the malware's
  next stage". No semantic claim is made at the carving layer.
- **Recursive unpacking crosses into execution:** if a deobfuscation
  step requires *running* the code to decode itself (a self-decrypting
  unpacker), that is no longer carving — that is detonation, which is
  card 006, not this card.

## 6. Resource budget

Hard caps: depth ≤ 3 layers; each output ≤ 100 MB; total time ≤ 30 s
across all layers for a single artifact. The caps are enforced in code,
not documented as guidelines.

## 7. Upstream / literature review (to complete when work starts)

Base64/binary-blob carving prior art, ZIP-in-Dex detection in Android,
and the known limits of static string-decoding for encrypted payloads.
No upstream tool is assumed; this is largely a transform-pipeline
question, not a library question.

## 8. Licences

No new third-party dependency is anticipated for the carving transforms
themselves (base64, ZIP, DEX header parsing are all in-repo or
standard-library). Any new tool must be added to `inventory.json`
before use.

## 9. Dataset requirements

A labelled corpus of (a) artifacts with known embedded payloads at
known depths, (b) artifacts with no embedded payloads (negative control),
and (c) artifacts with truncated/malformed payloads (edge control).
The corpus does not exist in the repository.

## 10. Test plan

Positive: known base64 ZIP, known double-encoded blob. Negative: a
random binary that is not base64-encodable. Edge: a payload that hits
the depth cap (record `truncated_at_depth=3`); a payload that hits the
size cap (record `truncated_at_size`); a payload with a malformed ZIP
header at depth 2 (the scanner reports the layer's content as
`unknown_binary` and stops, not `valid_zip`).

## 11. Acceptance threshold

Ship only when: (a) all three cap types are enforced and tested;
(b) a labelled corpus of ≥ 50 artifacts with known ground truth exists;
(c) every layer in the report carries the transform name and input/output
digest; (d) no semantic claim ("this is the malicious payload") is made
beyond "a ZIP archive was extracted at depth 1".
