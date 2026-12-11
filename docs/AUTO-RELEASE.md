# ZCode 自动发布流程

本文说明 `macos12-alive/zcode-macos12` 如何跟踪上游 [zai-org/ZCode](https://github.com/zai-org/ZCode)，自动 repack 成 macOS 12 兼容版本，并发布 GitHub Release。

## 1. 目标

- 跟踪上游 ZCode 的**官方 electron 更新 manifest**（版本真相源）；
- 跟踪上游 GitHub `main` commit（源码/代码变化）；
- 下载上游 **x64** macOS DMG；
- 用 Electron 43.9.1 x64 运行时 repack，目标最低系统版本 12.0；
- 构建、签名、验证后自动发布 GitHub Release。

> 注意：上游 GitHub Tags/Releases 可能滞后。例如当前 GitHub Release 只到 `v4.0.0`，但官方 manifest 已是 `4.2.0`。本项目以官方 manifest 为准。

## 2. 总体流程

```text
  schedule (每天 03:23 UTC) / workflow_dispatch
                    |
                    v
  .github/workflows/track-upstream.yml
                    |
                    v
  scripts/check-upstream.sh
     |-- GET https://zcode.z.ai/api/v1/releases/electron/manifest
     |        ?platform=darwin-x86_64&channel=1
     |-- GET GitHub API: zai-org/ZCode commits/main
     |-- compare upstream.lock.json
                    |
          changed=false ----------> skip build
                    |
          changed=true
                    v
  .github/workflows/track-upstream.yml :: build (macos-15-intel)
                    |
                    v
  scripts/repack-release.sh <tag>
     |-- download ZCode-<version>-mac-x64.dmg
     |-- download electron-v43.9.1-darwin-x64.zip
     |-- scripts/repack/repack-zcode-macos12.sh --stage all
     |-- scripts/repack/verify.sh --target 12
                    |
                    v
  GitHub Actions artifact + GitHub Release
     |-- artifact: ZCode-<version>-macos12-x64.zip
     |-- release tag: v<version>
     |-- update upstream.lock.json (tag / main commit)
```

## 3. 文件与职责

| 文件 | 作用 |
|---|---|
| `upstream.lock.json` | 上游版本锁：manifest 版本、DMG/ZIP URL、GitHub main commit |
| `scripts/check-upstream.sh` | 查询官方 manifest + main commit，输出 `version/tag/commit/dmg_url/zip_url/changed` |
| `scripts/repack-release.sh` | 按版本下载 DMG/runtime，执行 repack、verify，并生成 zip |
| `scripts/repack/repack-zcode-macos12.sh` | 分阶段编排：preflight/runtime/build/sign/updater/saved-state/native/host-baseline |
| `scripts/repack/verify.sh` | Mach-O 最低系统版本、required/optional/unknown 分类检查 |
| `.github/workflows/track-upstream.yml` | 定时/手动检查上游，变化时构建并发布 |
| `.github/workflows/repack-release.yml` | 手动指定版本构建并发布 |

## 4. 版本真相源

### 4.1 官方 manifest

`scripts/check-upstream.sh` 使用的 URL：

```text
https://zcode.z.ai/api/v1/releases/electron/manifest?platform=darwin-x86_64&channel=1
```

示例字段：

```text
version: 4.2.0
files:
  - url: .../ZCode-4.2.0-mac-x64.dmg
  - url: .../ZCode-4.2.0-mac-x64.zip
```

### 4.2 upstream.lock.json

关键字段：

```json
{
  "latest_version": "4.2.0",
  "release_tag": "v4.2.0",
  "dmg_url": "https://cdn-zcode.z.ai/.../ZCode-4.2.0-mac-x64.dmg",
  "zip_url": "https://cdn-zcode.z.ai/.../ZCode-4.2.0-mac-x64.zip",
  "default_branch_commit": "82a618d4..."
}
```

版本变化或 `main` commit 变化时，`track-upstream.yml` 会触发构建；构建完成后由 bot 更新 lock 并提交。

## 5. 手动构建/发布

### 5.1 GitHub Actions（推荐）

打开：

```text
https://github.com/macos12-alive/zcode-macos12/actions/workflows/repack-release.yml
```

点击 **Run workflow**，输入版本（例如 `v4.2.0`）。流程会自动：

1. checkout 仓库；
2. `Resolve version`；
3. `scripts/repack-release.sh`；
4. 上传 artifact；
5. 创建/更新 GitHub Release。

### 5.2 本地

```sh
./scripts/repack-release.sh v4.2.0
```

本地产物：

```text
dist/ZCode.app
dist/ZCode-4.2.0-macos12-x64.zip
```

### 5.3 只检查上游，不构建

```sh
./scripts/check-upstream.sh
```

输出示例：

```text
version=4.2.0
tag=v4.2.0
commit=82a618d43999f50b22115cfba5d602ec2c6b9e8b
dmg_url=https://cdn-zcode.z.ai/.../ZCode-4.2.0-mac-x64.dmg
zip_url=https://cdn-zcode.z.ai/.../ZCode-4.2.0-mac-x64.zip
changed=false
```

## 6. Release 规则

| 项 | 规则 |
|---|---|
| tag | `v<version>`，例如 `v4.2.0` |
| 标题 | `ZCode v<version> for macOS 12 (x64)` |
| 资产 | `ZCode-<version>-macos12-x64.zip` |
| 签名 | ad-hoc；未 notarize |
| 系统下限 | `LSMinimumSystemVersion=12.0` |
| 重复发布 | `overwrite_files: true`，同 tag 重跑会覆盖资产 |

Release 页面：

```text
https://github.com/macos12-alive/zcode-macos12/releases
```

## 7. 构建验证标准

`repack-release.sh` 成功应看到：

```text
preflight status=GO
runtime verified: Electron 43.9.1
build status=BLOCKED verdict=REPACKABLE blockers=[]
signature verified
updater configuration removed
native modules: 3 (sshcrypto skipped)
smoke probe=STABLE stable=True
target_macos = 12.0.0
plist.LSMinimumSystemVersion = 12.0
host baseline checks passed
stage all: OK
```

说明：`build status=BLOCKED` 是 ZCode readiness 的非应用级验收语义；只要 `blockers=[]`、`smoke probe=STABLE`，脚本按通过处理。

## 8. 权限与 runner

- `repack-release.yml` / `track-upstream.yml` 的 build job 需要 `permissions: contents: write` 才能发布 Release；
- 使用 **`macos-15-intel`** runner（GitHub 的 `macos-13` 已退役，排队会一直等待）；
- 构建需要 Python 3 与 Xcode Command Line Tools；
- 不需要提交 ZCode DMG/E43 runtime 到仓库；脚本自动下载并缓存到 `upstream/` / `~/.maclator/repack-runtimes/`。

## 9. 常见问题

### 9.1 GitHub tag 不是最新

GitHub Tags/Releases 可能滞后，例如 GitHub Release 只有 `v4.0.0`，官方 manifest 已经是 `4.2.0`。以 `check-upstream.sh` / `upstream.lock.json` 的 manifest 版本为准。

### 9.2 CI 一直 queued

检查是否使用了已退役的 `macos-13`；本项目使用 `macos-15-intel`。

### 9.3 Release 已存在

`softprops/action-gh-release` 使用 `overwrite_files: true`，会在相同 tag 上更新资产；也可以手动删除旧 Release 后重跑。

### 9.4 上游版本有 tag 但没有 DMG

`repack-release.sh` 先从官方 manifest 取 `dmg_url`；manifest 没有对应版本时才回退到 GitHub release URL。

## 10. 已验证记录

- 上游 `4.2.0` 本地构建：`stage all: OK`，`ZCode-4.2.0-macos12-x64.zip`（323 MB）；
- GitHub Actions 构建：run `48718688075`，build success（3m15s），发布 Release `v4.2.0`；
- Release asset：`ZCode-4.2.0-macos12-x64.zip`，`338,756,451` bytes。
