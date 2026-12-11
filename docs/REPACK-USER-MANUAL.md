# ZCode macOS 12 Repack 使用手册

本手册说明如何使用 **ZCode macOS 12 Repack Kit**：把原版 ZCode 4.1.2（x64、Electron 44.7.0）替换为 Electron 43.9.1 运行时，生成可在 **macOS 12（Monterey）** 启动的 `.app`。

> 已验证范围：在 macOS 13.7 Intel 上完整执行 `--stage all` 成功（`SCRIPT_RC=0`），输出应用主进程完成初始化并出现 1200x800 主窗口。macOS 12 实机仍建议按第 8 节做一次实际启动检查。

---

## 1. 交付物

Repack Kit 包含：

```text
repack-zcode-macos12.sh              # 便携入口
scripts/repack/repack-zcode-macos12.sh
scripts/repack/verify.sh
scripts/electron-repack/electron-repack
scripts/electron-repack/electron_repack.py
README.md
MANUAL.md                            # 本文件
```

Kit 不包含 ZCode DMG 和 Electron 43.9.1 运行时，使用方需要自备（见第 3 节）。

---

## 2. 环境要求

- macOS（Intel x64；Apple Silicon 需要 Rosetta 2）
- Python 3
- Xcode Command Line Tools（提供 `codesign`、`lipo`、`plutil`）
- 至少约 3 GB 可用磁盘空间（输出约 1 GB，构建期间还有临时文件）
- 原版 **ZCode 4.1.2 mac-x64.dmg**
- **Electron 43.9.1 darwin-x64** 的 `Electron.app`

检查环境：

```sh
python3 --version
xcode-select -p
codesign --version
lipo -version
```

---

## 3. 准备 Electron 43.9.1 运行时

从 Electron 官方 release 下载：

```text
https://github.com/electron/electron/releases/tag/v43.9.1
文件名：electron-v43.9.1-darwin-x64.zip
```

解压得到 `Electron.app`，推荐放到固定缓存：

```sh
mkdir -p ~/.maclator/repack-runtimes/43.9.1
# 把解压出的 Electron.app 放到：
# ~/.maclator/repack-runtimes/43.9.1/Electron.app
```

脚本会检查它确实是 Electron 43.9.1，否则 runtime 阶段直接退出。

---

## 4. 快速开始

```sh
tar -xzf repack-zcode-macos12-kit.tar.gz
cd repack-zcode-macos12-kit
chmod +x repack-zcode-macos12.sh
```

先 dry-run：

```sh
./repack-zcode-macos12.sh --source /path/to/ZCode-4.1.2-mac-x64.dmg --runtime ~/.maclator/repack-runtimes/43.9.1/Electron.app --out ./ZCode.app --stage all --signing ad-hoc --target-macos 12 --dry-run
```

正式构建：

```sh
./repack-zcode-macos12.sh --source /path/to/ZCode-4.1.2-mac-x64.dmg --runtime ~/.maclator/repack-runtimes/43.9.1/Electron.app --out ./ZCode.app --stage all --signing ad-hoc --target-macos 12
```

成功时最后会显示 `stage all: OK`。

---

## 5. 参数说明

| 参数 | 说明 | 默认值 |
|---|---|---|
| `--source <dmg|app>` | 原版 ZCode 的 DMG 或 .app | 仓库自带 DMG 路径 |
| `--runtime <Electron.app>` | Electron 43.9.1 darwin-x64 运行时 | `~/.maclator/repack-runtimes/43.9.1/Electron.app` |
| `--out <ZCode.app>` | 输出应用路径 | `bench/apps/zcode/repacked/ZCode.app` |
| `--stage <name>` | 分阶段执行，见第 6 节 | `all` |
| `--signing <mode>` | `ad-hoc` 或 `none`；有真实 Developer ID 时可用 `identity:<id>` | `ad-hoc` |
| `--target-macos <v>` | 目标最低系统版本 | `12` |
| `--probe-timeout <s>` | 通用启动探针等待秒数 | `3` |
| `--dry-run` | 只打印命令，不做破坏性操作 | 关闭 |

> 不要使用自签名证书。输出默认 ad-hoc 签名；正式分发请使用真实 Developer ID Application 证书重签。

---

## 6. 阶段说明

| 阶段 | 作用 |
|---|---|
| `preflight` | 检查源架构、Electron 版本、ABI、目标 macOS；必须 `status=GO` |
| `runtime` | 校验 Electron 43.9.1 运行时主程序及版本 |
| `build` | 用运行时外壳重建 app，写入包身份、处理 ASAR 完整性、移除 updater、签名并启动探针 |
| `sign` | `codesign --verify --deep --strict` 检查输出 |
| `updater` | 断言 `Contents/Resources/app-update.yml` 已删除 |
| `saved-state` | 清理 `~/Library/Saved Application State/<bundle-id>.savedState` |
| `native` | 检查 Electron 43.9.1、至少一个 `.node` 模块、arm64-only `sshcrypto.node` 已跳过 |
| `host-baseline` | 读取通用探针结果并执行 `verify.sh --target 12` |

一般使用 `--stage all`；中断后可单独重跑 `sign`、`native`、`host-baseline` 等阶段。

---

## 7. 输出与成功判据

成功日志应包含：

```text
preflight status=GO verdict=REPACKABLE blockers=[]
runtime verified: Electron 43.9.1
build status=BLOCKED verdict=REPACKABLE blockers=[]
signature verified
updater configuration removed
native modules: 3 (sshcrypto skipped)
smoke probe=STABLE stable=True
target_macos = 12.0.0
plist.LSMinimumSystemVersion = 12.0
required binaries: N optional: M unknown: 0
host baseline checks passed
stage all: OK
```

说明：`build status=BLOCKED` 是 ZCode readiness 的非应用级验收语义；只要 `blockers=[]` 且 `smoke probe=STABLE`，脚本按通过处理。`unknown: 0` 是 `verify.sh` 的 Mach-O 最低版本分类结果。

### 7.1 产物检查

```sh
APP=./ZCode.app
/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Contents/Info.plist"
codesign --verify --deep --strict "$APP"
md5 -q "$APP/Contents/Resources/app.asar"
```

### 7.2 启动检查（建议在 macOS 12 实机做）

```sh
pkill -x ZCode 2>/dev/null || true
open ./ZCode.app
```

终端查看主进程日志：

```sh
ELECTRON_ENABLE_LOGGING=1 ./ZCode.app/Contents/MacOS/ZCode --user-data-dir=/tmp/zcode-check --no-sandbox > /tmp/zcode-check.log 2>&1
grep -E 'electron initialized|Uncaught|SyntaxError' /tmp/zcode-check.log
```

成功时出现类似：`[main] [arms] electron initialized env=prod version=4.1.2`。

---

## 8. 常见问题

### 8.1 source not found / no .app inside

- 确认 `--source` 路径存在且是 ZCode 的 `.dmg` 或 `.app`；
- DMG 必须可被 `hdiutil attach` 挂载；
- 若 `/tmp/zcode-repack-mnt` 被占用，先执行 `hdiutil detach /tmp/zcode-repack-mnt -force`。

### 8.2 runtime not found / runtime is not Electron 43.9.1

- `--runtime` 必须指向 `Electron.app`，不是 ZIP/DMG；
- 检查版本：`ELECTRON_RUN_AS_NODE=1 .../Electron.app/Contents/MacOS/Electron -e 'console.log(process.versions.electron)'`。

### 8.3 preflight not GO

查看脚本打印的 plan JSON。常见原因：源不是 x64 ZCode 4.1.2；没有 Electron 43.9.1 运行时；主可执行文件无法解析。

### 8.4 build produced blockers

按 blocker 名称处理：运行时架构/版本不匹配、源 app.asar 缺失/损坏、输出目录已有不可用内容。换正确的 runtime 或空的 `--out` 路径重试。

### 8.5 启动时出现 Uncaught Exception 或旧错误

先排除旧进程/旧状态：

```sh
pkill -x ZCode 2>/dev/null || true
rm -rf "$HOME/Library/Saved Application State/dev.zcode.app.savedState"
```

再确认打开的是本次新产物（核对 `app.asar` md5），不要打开旧的 `/Applications` 副本。ZCode 是单实例应用：旧实例运行期间双击新包只会聚焦旧实例。

### 8.6 macOS 12 权限弹窗/功能不可用

重新签名后需要重新授权 TCC：系统设置 → 隐私与安全性 → 屏幕录制/辅助功能/摄像头/麦克风。测试时可执行：

```sh
tccutil reset ScreenCapture dev.zcode.app
tccutil reset Accessibility dev.zcode.app
tccutil reset All dev.zcode.app
```

Keychain 首次读取会提示 ZCode 想使用钥匙串机密信息，选择始终允许；必要时重新登录一次。

### 8.7 `local database startup failed / startup_status_timeout`

如果日志出现：

```text
local database startup failed ... Storage preparation failed: startup_status_timeout
```

这表示 Host 的本地任务索引数据库初始化在 30 秒内没有上报 ready，**不是 JS/ESM 启动失败**。先按顺序处理：

1. 完全退出所有 ZCode（活动监视器强制退出）；确认没有 `ZCode` / `zcode-host` 进程；
2. App 完全关闭后，清理 SQLite 临时文件（不要删除主库）：

```sh
rm -f "$HOME/.zcode/v2/tasks-index.sqlite-shm" "$HOME/.zcode/v2/tasks-index.sqlite-wal"
```

3. 确认磁盘空间充足，关闭其它高负载构建/备份任务后重试；
4. 仍然失败且主库确认损坏时，先把 `tasks-index.sqlite*` 移到备份目录让应用重建；这会丢失本地任务索引（不影响其他用户数据，具体以应用提示为准）。

上游 ZCode 的数据库启动设计也明确要求 SQLite 从打开时启用有限 busy timeout，并对多进程并发迁移做等待/重试；如果问题反复发生，请把新的完整日志和 `startup attempt` id 发回来。

---

## 9. 构建做了什么

### 9.1 运行时降级

- 应用外壳、Electron Framework 和 Helpers 来自 Electron 43.9.1；
- 主可执行文件重命名为 `ZCode`；
- 输出 `LSMinimumSystemVersion = 12.0`。

### 9.2 ASAR 兼容补丁

ZCode 4.1.2 使用 Electron 44-only 的 W3C 剪贴板 API。构建会对 `app.asar` 做两处等长、可审计的补丁：

1. 命名导入：`ClipboardItem as tG` → `nativeImage as tG`；
2. 调用点：`clipboard.write([new ClipboardItem({...})])` → `clipboard.write({ image: NativeImage })`。

如果不打导入补丁，Electron 43 会在模块链接阶段抛 `SyntaxError: The requested module 'electron' does not provide an export named 'ClipboardItem'`。

补丁记录在构建报告的 `app_resources.compat_patches`；原始输入文件不会修改。详见主仓库 `docs/repack-js-error-clipboarditem.md`。

### 9.3 更新器与 Saved State

- 删除 `Contents/Resources/app-update.yml`，避免拉回官方不兼容更新；
- 清理旧 `Saved Application State`，避免 Electron 44 的恢复状态在 43 上触发崩溃。

---

## 10. 已知限制

- Electron 43 已接近 EOL（2027-01），之后没有上游安全修复；
- Chromium 150（43）与 152（44）可能有渲染差异，必须用真实 macOS 12 Intel 机器做功能验收；
- generic probe 只验证启动稳定性，不代表终端/图像/浏览器等功能全部通过；
- 输出默认 ad-hoc、未公证；正式分发需要 Developer ID 和 notarization；
- 不要生成或导入自签名证书；Kit 不包含 ZCode 二进制和 Electron runtime，请遵守对应许可证。

---

## 11. 交接给他人

发送 `repack-zcode-macos12-kit.tar.gz`（本 MANUAL.md 已包含），并告知对方自备 ZCode 4.1.2 x64 DMG 和 Electron 43.9.1 darwin-x64 `Electron.app`。

对方执行：

```sh
tar -xzf repack-zcode-macos12-kit.tar.gz
cd repack-zcode-macos12-kit
./repack-zcode-macos12.sh --source /path/to/ZCode-4.1.2-mac-x64.dmg --runtime /path/to/Electron.app --out ./ZCode.app --stage all --target-macos 12
```

---

## 12. 本仓库验证记录（参考）

对应本仓库的实际运行（macOS 13.7 Intel）：

```text
preflight status=GO verdict=REPACKABLE blockers=[]
runtime verified: Electron 43.9.1
build status=BLOCKED verdict=REPACKABLE blockers=[]
signature verified
updater configuration removed
native modules: 3 (sshcrypto skipped)
smoke probe=STABLE stable=True
required binaries: 20 optional: 15 unknown: 0
stage all: OK
SCRIPT_RC=0
```

输出：`bench/apps/zcode/repacked/ZCode.app`；`LSMinimumSystemVersion = 12.0`；`app.asar md5 = 492338d0d2e6e7865ded5e36aa67dc1e`。
