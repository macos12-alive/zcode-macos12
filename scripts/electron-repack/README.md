# electron-repack CLI

Offline, dependency-free repack pipeline (plan/run/detect/build) used by the
ZCode macOS-12 downgrade and the installer's compatibility advisor.

## Commands

- `electron-repack plan <app> [--runtime <x64.app>] [--target-macos 12] [--readiness dsh|generic|zcode]`
  Read-only. Emits stable JSON plan (no build).
- `electron-repack detect <app> ...` — alias of plan (read-only inspection).
- `electron-repack run <app> ...` — inspect source metadata without building.
- `electron-repack build <app> --runtime <x64.app> --out <dir> [--signing ad-hoc|none|identity:<id>] [--target-macos 12]`
  Builds a new output bundle from the runtime shell; inputs are never modified.

## JSON contract (top-level fields)

`schema`, `status`, `verdict`, `blockers`, `accepted`, `source_app`, `runtime_source`,
`source_identity`, `source_metadata`, `runtime_metadata`, `abi_evidence`, `gate`,
`updater`, `signing`, `identity`, `integrity`, `native_dependencies`, `smoke`.

## Exit codes

- 0: plan/build pipeline completed (plan GO).
- 2: build produced no launch-ready output (BLOCKED/generic probe or soft blockers).
- other: internal error.

## Tests

`python3 -m unittest discover -s scripts/electron-repack/tests -p 'test_*.py'`
