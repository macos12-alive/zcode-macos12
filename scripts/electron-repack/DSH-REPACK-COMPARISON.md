# DSH x64 Repack Comparison

- Official x64 DSH (`bench/apps/dsh/x64/DeepSeek Harness.app`): direct launch reaches `dsh web:` readiness.
- Repacked output: x86_64 main/helpers/frameworks; `codesign --verify --deep --strict` passed; app.asar integrity recomputed after native metadata merge.
- ASAR merge: source arm64 app.asar + x64 runtime native package metadata (`node-addon-require-builtin-darwin-x64`, `@koromix/koffi-darwin-x64`, `@img/sharp-darwin-x64`, etc.); output ASAR parses and app launches.
- Version skew: source arm64 `0.2.2-rc.5` -> runtime x64 `0.2.1-rc.1`; recorded, not blocking launch.
- Smoke: repacked DSH reached `dsh web:` in 5.79s with no `No usable native binding` / `.node` load error.
- Verdict: repack launch-ready for DSH; unresolved sidecar `sidecar_counterpart_missing` remains a recorded soft blocker.