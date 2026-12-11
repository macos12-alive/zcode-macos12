# electron-repack 缺口清单（zcode-macos12-repack / Task 1.1）

对照 design D10/D13/D14/D17 与现有实现（electron_repack.py + installer）列出缺口与对应任务：

| 缺口 | 现状（代码） | 目标 | 任务 |
|---|---|---|---|
| ABI 表与实测不符 | `44.7.0:148, 43:145, 44:148` | 44.7.0=149、43.9.1=148 | 1.2 |
| 缺 Electron 43.9.1 指纹 | 仅 152→44.7.0 | 150.0.7871.250→43.9.1 | 1.3 |
| 位置参数偏 arm64 | 位置参数 `arm64_app`（必填） | `--source-app` 别名 + 可空位置参数 | 1.4 |
| readiness 缺 zcode | `dsh|generic` | `dsh|generic|zcode`（zcode 首版走 generic 稳定性探针） | 1.4 |
| 无目标版本门控 | `check_minimum_macos_version` 仅比较宿主 | `--target-macos` + 产物 min 断言 | 2.1 |
| 无逐二进制 minOS | `inspect_binary` 只解析 arch/format | 解析 LC_BUILD_VERSION / LC_VERSION_MIN_MACOSX | 11.1 |
| runtime 无降级/缓存 | oracle/sibling 查找 | `MACLATOR_REPACK_RUNTIME_DIR` + 版本校验 | 2.2 / 11.4 |
| gate 无策略 | hard/soft blocker | native/maclator/repack/refuse 策略映射 | 11.3 |
| 安装器自身 minOS=13 | `Package.swift .macOS(.v13)`、build-installer plist 13.0 | 降到 12（plist + 编译标志） | 12.6 |
| 脚本未随 bundle | `InstallerTool.bundled()` 用 `#filePath` | 复制 Resources/scripts + 双路径解析 | 12.7 |
| state arch 退化 | `recordState` 只写 arm64-only/universal；读取二元解析 | 写/读 `x64-repacked` 四态 | 12.1 |
| 安装器无第 4 路由 | `SourceInspector` 三态 + 两处 intelOnly 拒绝 | InstallRoute + compat-plan + UI/搬运 | 12.1 / 12.2 |
| 规划依赖 python3 | CLI `#!python3` | Swift CompatibilityAdvisor + CLI 模式 | 12.9 |
| updater 仅架构改写 | 资源层 yml + arm token 改写 | remove 配置 + feed 护栏 + ZCODE_UPDATE_FEED | 5.1–5.4 |
