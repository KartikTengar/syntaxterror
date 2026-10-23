# Worker mypy stubs

Small, **source-verified** `.pyi` stubs for third-party analysis libraries that
ship without type information. They exist so `mypy --strict` can genuinely
check the worker modules that consume these libraries instead of skipping the
imports — errors at *call sites* must never be hidden behind
`import-untyped`/`import-not-found`.

## Scope and honesty rules

* Every member typed here was checked against the **installed version** of the
  library at the time of writing:
  * `androguard` 3.3.5 (installed in `worker/.venv`; docstrings/source read
    from `worker/.venv/.../site-packages/androguard/`)
  * `yara-python` (installed in `worker/.venv`)
* The stubs cover **the API surface the worker actually uses**, not the whole
  library. They are deliberately small: a stub that claims more than it
  verifies is worse than a documented gap.
* Types that are genuinely dynamic in the vendor library (e.g. the lxml
  element returned by `APK.get_android_manifest_xml`) are annotated `Any`
  *with a comment saying why* — workers must keep treating them as
  protocol-conforming opaque objects and must keep the defensive
  `getattr(..., default)` reads they already use.
* A runtime upgrade of an underlying library should re-check this directory.

## Layout

```
worker/stubs/
├── androguard/          # partial stubs for androguard 3.3.5
│   ├── __init__.pyi
│   ├── py.typed
│   └── core/
│       ├── __init__.pyi
│       ├── py.typed
│       └── bytecodes/
│           ├── __init__.pyi
│           ├── py.typed
│           ├── apk.pyi
│           ├── dvm.pyi
│           └── axml/
│               ├── __init__.pyi
│               └── py.typed
└── yara/
    ├── __init__.pyi
    └── py.typed
```

The directory is wired into the strict type check through the root
`pyproject.toml` (`[tool.mypy].mypy_path`), so the normal check command from
the repository root (`npm run typecheck:python`) picks it up.
