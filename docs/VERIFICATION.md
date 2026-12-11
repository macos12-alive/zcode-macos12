# Verification

Local verification on macOS 13.7 Intel:

```text
$ ./scripts/repack-release.sh v4.0.0
preflight status=GO verdict=REPACKABLE blockers=[]
runtime verified: Electron 43.9.1
build status=BLOCKED verdict=REPACKABLE blockers=[]
signature verified
updater configuration removed
native modules: 3 (sshcrypto skipped)
smoke probe=STABLE stable=True
target_macos = 12.0.0
plist.LSMinimumSystemVersion = 12.0
required binaries: 16 optional: 7 unknown: 0
host baseline checks passed
stage all: OK
REPACK_RELEASE_RC=0
```

Artifacts:

- `dist/ZCode.app`
- `dist/ZCode-4.0.0-macos12-x64.zip` (243 MB)
- `app.asar` md5: `a0153f1be2ff0d528a69f0ab790a6ae0`

Notes:

- Build report for upstream v4.0.0 has no ZCode-specific compatibility patches (its payload did not contain the v4.1.2 ClipboardItem pattern); the engine still performs all standard checks.
- The GitHub Actions workflow can build any upstream release tag with the same script.

## GitHub Actions verification

- Workflow: `Repack ZCode for macOS 12`
- Run: https://github.com/macos12-alive/zcode-macos12/actions/runs/48711642745
- Result: build job **success** (3m25s)
- Artifact: `ZCode-macos12-x64` (253,445,658 bytes)
- Upstream tracker: https://github.com/macos12-alive/zcode-macos12/actions/runs/48712199577
  - check: success
  - build: skipped (`changed=false`)

## Upstream 4.2.0 local verification

`./scripts/repack-release.sh v4.2.0` (official update manifest source) succeeded:

```text
stage all: OK
REPACK_RELEASE_RC=0
target_macos = 12.0.0
plist.LSMinimumSystemVersion = 12.0
```

- Artifact: `dist/ZCode-4.2.0-macos12-x64.zip` (323 MB)
- `app.asar` md5: `54cf5b47e7aca861248a6865f05527c8`
- Bundle version: `4.2.0`

## GitHub Actions upstream 4.2.0 verification

- Run: https://github.com/macos12-alive/zcode-macos12/actions/runs/48717275842
- Result: build success (3m27s)
- Artifact: `ZCode-macos12-x64` (336,475,977 bytes)
- Source: official ZCode electron update manifest (`version: 4.2.0`)

## Published GitHub Release

- Release: https://github.com/macos12-alive/zcode-macos12/releases/tag/v4.2.0
- Asset: `ZCode-4.2.0-macos12-x64.zip` (338,756,451 bytes)
- SHA256: `1101e154d1a0d9a511449a90ef7a1bf19de321bb5991ab9a0022463bc25bb1b7`
- Workflow run: https://github.com/macos12-alive/zcode-macos12/actions/runs/48718688075
