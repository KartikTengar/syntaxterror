# Third-Party Notices

**Project:** DroidTrace — Android application security and forensic analysis platform
**Date:** 2026-10-20
**Scope:** the components DroidTrace integrates as part of Phase 04 (the
evidence contract and the static analysis engines).

This file records the third-party components DroidTrace **redistributes or
executes**, the licence they are under, and how they are integrated. The
machine-readable inventory is `docs/third-party/inventory.json`; the two are
kept in step by the review checklist in `docs/DEVELOPMENT.md`.

> **Important — the licence obligations of Phase 04 are not settled by this
> file.** Two of the integrated engines are copyleft (GPL-3.0). Whether
> DroidTrace may redistribute them, and under which terms, is a product
> decision that is still open (see §4). This file records the facts; it does
> not resolve the question.

---

## 1. The integrated analysis engines

### 1.1 Androguard

| | |
|---|---|
| Component | `androguard` |
| Version | **3.3.5** (pinned in `worker/pyproject.toml`, `worker/uv.lock`) |
| Upstream | https://github.com/androguard/androguard |
| Licence | **Apache License 2.0** (`LICENCE-2.0` in the distribution) |
| Integration | **Library**, imported by the worker venv |
| How it is executed | The runner program `droidtrace.engines.programs.androguard_runner`, started as a **subprocess** under the supervisor (`/app/engines/droidtrace-androguard`) |
| Raw output | `droidtrace.androguard.report/1.0` — a JSON document the runner writes (ADR-005: "JSON (custom serializer)") |
| Notices required | The Apache-2.0 licence text and the attribution notice of the upstream project must be reproduced in any distribution of DroidTrace that contains this component |

### 1.2 APKiD

| | |
|---|---|
| Component | `apkid` |
| Version | **2.1.3** (pinned in `worker/pyproject.toml`, `worker/uv.lock`) |
| Upstream | https://github.com/rednaga/APKiD |
| Licence | **GPL-3.0** (`LICENSE.GPL`) **or a commercial licence** (`LICENSE.COMMERCIAL`), at the user's choice |
| Integration | **Executable**, installed in the worker venv and started through the fixed wrapper `/app/engines/apkid` |
| How it is executed | `apkid -j <artifact>` — the native JSON mode, as a subprocess under the supervisor |
| Raw output | `apkid.json/1.0` — APKiD's own JSON document, preserved byte for byte |
| Notices required | GPL-3.0 requires that the licence and the source offer be reproduced when the binary is distributed. APKiD's dual licence permits the use of the commercial licence instead, **but that licence has not been obtained for this release** |
| Known fact | The `rules_sha256` field of the APKiD report is the digest of the *uncompiled* YARA sources. The distributed build ships the compiled `rules.yarc`, so the field is the digest of an empty byte string and cannot identify the rule set. DroidTrace computes its own digest of the compiled rules |

### 1.3 Quark Engine

| | |
|---|---|
| Component | `quark-engine` |
| Version | **26.10.1** (pinned in `worker/Dockerfile`) |
| Upstream | https://github.com/quark-engine/quark-engine |
| Licence | **GPL-3.0** |
| Integration | **Executable**, installed in an **isolated environment inside the worker image** (`/app/engines/quark-venv`) and started through the fixed wrapper `/app/engines/quark` |
| How it is executed | `quark -a <artifact> -o <report> -r <rule directory>` — as a subprocess under the supervisor |
| Raw output | `quark.json/1.0` — Quark's own JSON report, preserved byte for byte |
| Why an isolated environment | Quark 26.10.1 requires `androguard==4.1.4`; the worker pins `androguard==3.3.5`. Isolating Quark keeps the worker stable (ADR-011) instead of forcing one version on both. The environment is created by the image build, not by the runtime |
| Notices required | GPL-3.0 obligations apply to the distribution of the isolated environment |

### 1.4 The Quark rule set

| | |
|---|---|
| Component | `quark-rules` |
| Version | commit **`80c902f420cf0b7d70ef9e41a9095e445171d01e`**, 280 rule files |
| Upstream | https://github.com/quark-engine/quark-rules |
| Licence | **No licence file is present in the upstream repository** and the repository metadata declares no licence. The rules are distributed under the licence of the Quark project (GPL-3.0) |
| Integration | Vendored into the worker image at build time (`/app/engines/quark-rules/rules`), never downloaded at run time (the worker has no egress, ADR-007) |
| Pinning | The commit **and** the digest of the rule files themselves (`sha256:80f76e69…`) are pinned in `worker/Dockerfile`. The build fails loudly when the rules change |
| Notices required | The absence of an explicit licence in the upstream repository is recorded here as an **open question**, not as a permission |

---

## 2. The evidence contract (first-party)

| | |
|---|---|
| Component | `droidtrace_evidence` |
| Version | contract `1.0`, normalizer `1.0.0` / `1.1.0` |
| Location | `shared/evidence-contracts/python/droidtrace_evidence/` (the source of truth), generated into `backend/src/droidtrace_evidence/` and `worker/src/droidtrace_evidence/` |
| Licence | First-party. It is **not** derived from any third-party code; the vocabulary of ADR-005 (which is first-party) is the only influence |

---

## 3. The build-time downloads

| Component | When | Pinning | Licence |
|---|---|---|---|
| `quark-rules` archive | While the worker image is built | commit + digest of the rule files | see §1.4 |
| `quark-engine` 26.10.1 and its dependencies | While the worker image is built | pinned version, resolved by `uv` | GPL-3.0 and the licences of the dependencies |

No third-party component is downloaded or contacted **at run time**: the
worker has no network egress (ADR-007), and the analysis of an artifact never
leaves the machine.

---

## 4. Open questions about the licences

1. **The copyleft engines.** Androguard is Apache-2.0, but APKiD and Quark
   Engine are GPL-3.0. DroidTrace invokes them as **separate programs** and
   does not link their code into its own; on the reading of the GPL this is
   mere aggregation, and the worker image does not become a GPL work. A
   distribution of the worker image must nevertheless reproduce the GPL text
   and offer the corresponding source of both components. **Whether that is
   acceptable for the intended distribution is a product decision that is
   still open.**
2. **APKiD's commercial licence.** APKiD is dual-licensed. The commercial
   alternative exists and would remove the copyleft obligation for that
   component; it has not been purchased for this release.
3. **The quark-rules repository declares no licence.** The rules are used
   under the licence of the Quark project. A clarification from the upstream
   project would remove the ambiguity.

---

## 5. The other components of the repository

The components of Phases 01 to 03 (FastAPI, SQLAlchemy, Alembic, asyncpg,
Redis, MinIO, httpx, Pydantic, structlog, Next.js, React, TypeScript,
Tailwind, Vitest, and their dependencies) are not enumerated here. They are
resolved from `backend/uv.lock`, `worker/uv.lock` and
`frontend/package-lock.json`, and the CI workflow
(`.github/workflows/ci.yml`, jobs `dependency-audit` and `license-check`)
reports their licences on every run. That report is advisory: it lists the
copyleft and restrictive licences for a manual review, because DroidTrace has
not yet fixed its open-source policy.

---

*Created in Phase 04. The versions, the licences and the integration modes
above are the ones that are actually in the repository and in the images that
were built and run.*
