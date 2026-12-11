# ZCode macOS 12 Alive

把上游 [zai-org/ZCode](https://github.com/zai-org/ZCode) 的 macOS 构建自动 repack 成兼容 **macOS 12 (Monterey)** 的版本，并跟踪上游代码/官方更新源。

> 注意：GitHub Releases/Tags 可能滞后；当前官方 electron 更新 manifest 已提供 **4.2.0**，本项目以该 manifest 为版本真相源，同时用 GitHub `main` commit 跟踪源码。

## 目标

- 跟踪上游 `main` 分支和 GitHub Releases；
- 下载上游 **x64** macOS release（Intel 分发目标）；
- 用 `scripts/electron-repack` 将 Electron 44 运行时替换为 **Electron 43.9.1 x64**（`minos=12.0`），并自动应用最小兼容补丁；
- 对产物做 `codesign` / Mach-O minOS / 启动 smoke 验证；
- 通过 GitHub Actions 在 macOS Intel runner（`macos-15-intel`）上生成可下载 artifact。

## 目录

```text
scripts/
  electron-repack/        # 通用 Electron runtime repack 引擎（含测试）
  repack/                 # ZCode 编排脚本 + verify.sh
  check-upstream.sh       # 检查 zai-org/ZCode 最新 release / main commit
  repack-release.sh       # 下载 upstream release + E43 runtime + repack + verify
docs/
  REPACK-USER-MANUAL.md   # 使用手册
patches/                  # 源码/兼容补丁说明（当前主要使用引擎内置 D20 等长补丁）
upstream.lock.json        # 上游版本锁（official manifest version / GitHub main commit）
.github/workflows/        # 跟踪更新 + 手动/自动构建
```

## 快速开始

### 前置

- macOS（Intel 构建机，或能执行 x64 的 Apple Silicon + Rosetta 2）
- Python 3、Xcode Command Line Tools
- 磁盘空间约 3 GB
- 网络可访问 GitHub / Electron release

### 手动构建最新上游 release

```sh
# 1) 查看上游是否有更新
./scripts/check-upstream.sh

# 2) 构建（默认取 upstream.lock.json 的 release tag）
./scripts/repack-release.sh

# 或指定版本
./scripts/repack-release.sh v4.0.0
```

产物：

```text
dist/ZCode.app
dist/ZCode-<version>-macos12-x64.zip
```

### 使用已有 release DMG / runtime

```sh
scripts/repack/repack-zcode-macos12.sh \
  --source /path/to/ZCode-<version>-mac-x64.dmg \
  --runtime ~/.maclator/repack-runtimes/43.9.1/Electron.app \
  --out dist/ZCode.app \
  --stage all --signing ad-hoc --target-macos 12
```

## 自动更新机制

`.github/workflows/track-upstream.yml` 每天检查：

1. 上游 `releases/latest` 的 tag / 发布时间；
2. 官方 electron 更新 manifest 的版本/资产 URL；
3. 上游 `main` 的最新 commit；
3. 与 `upstream.lock.json` 对比，发现变化时在 macOS runner 上执行 `repack-release.sh` 并上传 artifact。

`.github/workflows/repack-release.yml` 提供手动 `workflow_dispatch`，输入版本即可构建。

## macOS 12 兼容补丁

ZCode 4.1.2 / 上游 v4.0.0 使用 Electron 44 的 W3C 剪贴板 API（`ClipboardItem`）。Electron 43 没有该导出，ESM 在模块链接阶段直接 `SyntaxError`。引擎在构建阶段对 `app.asar` 做**等长、可审计**的 D20 补丁：

1. `ClipboardItem as tG` → `nativeImage as tG`；
2. `clipboard.write([new ClipboardItem(...)])` → `clipboard.write({image: NativeImage})`。

补丁记录在构建报告 `app_resources.compat_patches`；原输入文件不修改。详见 `docs/REPACK-USER-MANUAL.md` 和 `scripts/electron-repack/README.md`。

## 验证

```sh
scripts/repack/verify.sh dist/ZCode.app --target 12
/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' dist/ZCode.app/Contents/Info.plist
codesign --verify --deep --strict dist/ZCode.app
```

在 macOS 12 实机上启动 `dist/ZCode.app`；首次启动前如遇旧 Saved State，可清理 `~/Library/Saved Application State/<bundle-id>.savedState`。

## Releases

GitHub Releases：https://github.com/macos12-alive/zcode-macos12/releases

当前最新：`v4.2.0`（macOS 12 x64，`ZCode-4.2.0-macos12-x64.zip`）。

## 注意

- 本项目发布的是**重打包产物**，不修改上游源码；上游代码/二进制仍遵循其许可证；
- 默认 **ad-hoc** 签名，不生成或导入自签证书；正式分发请用 Developer ID 重新签名并 notarize；
- 不提交 DMG/ZIP/构建产物到 git；GitHub Actions 生成 artifact；
- macOS 12 是目标下限；Electron 43 EOL 约为 2027-01，之后需要重新评估运行时。
