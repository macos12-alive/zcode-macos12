# Patches

当前 ZCode 的 macOS 12 兼容主要依靠 `scripts/electron-repack/electron_repack.py` 内置的
等长 ASAR 兼容补丁（D20）。补丁必须满足：

- 等长，不改变 ASAR 文件表/头哈希；
- 唯一匹配，出现次数异常时 blocker；
- 写入构建报告 `app_resources.compat_patches`；
- 通过 smoke 与启动验证。

如后续需要上游源码级补丁，请在此目录按 `patches/<upstream-version>/` 归档，并在 README 记录适用版本与验证结果。
