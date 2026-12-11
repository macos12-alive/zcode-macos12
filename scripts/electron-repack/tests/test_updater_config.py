#!/usr/bin/env python3
"""Task 3.3 updater-output tests for the electron-repack CLI.

Coverage uses the real DSH arm64/x64 bundles plus synthetic app-update.yml
fixtures so copy, rewrite, absence, and unsafe-link paths are all exercised.
"""

import hashlib
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
CLI = REPO_ROOT / "scripts" / "electron-repack" / "electron-repack"
ARM64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"
X64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "x64" / "DeepSeek Harness.app"
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"
UPDATER_RELATIVE = Path("Contents") / "Resources" / "app-update.yml"
ASAR_RELATIVE = Path("Contents") / "Resources" / "app.asar"


def invoke(*args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop(ORACLE_ENV, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def build(*args: str, extra_env: dict[str, str] | None = None) -> tuple[int, dict, str]:
    result = invoke("build", *args, extra_env=extra_env)
    if not result.stdout.strip():
        raise AssertionError(f"build produced no JSON: {result.stderr}")
    return result.returncode, json.loads(result.stdout), result.stderr


def write_minimal_asar(path: Path, package: dict) -> None:
    payload = json.dumps(package).encode("utf-8")
    header = json.dumps(
        {"files": {"package.json": {"size": len(payload), "offset": "0"}}}
    ).encode("utf-8")
    header_size = len(header) + 8
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)


def write_shell_bundle(
    path: Path,
    bundle_id: str,
    version: str,
    main_arch: bytes,
    update_yml: str | None = None,
    helpers: tuple[str, ...] = ("Helper",),
) -> Path:
    """Create a synthetic Electron-shaped bundle with an updater fixture."""
    contents = path / "Contents"
    resources = contents / "Resources"
    frameworks = contents / "Frameworks"
    framework_root = frameworks / FRAMEWORK
    framework = framework_root / "Versions" / "A"
    macos = contents / "MacOS"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    macos.mkdir()
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleName": path.stem,
                "CFBundleShortVersionString": version,
                "CFBundleExecutable": path.stem,
            },
            handle,
        )
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    if update_yml is not None:
        (resources / "app-update.yml").write_text(update_yml, encoding="utf-8")
    main = macos / path.stem
    main.write_bytes(main_arch)
    main.chmod(0o755)
    (framework / "Electron Framework").write_bytes(
        b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    for helper in helpers:
        helper_app = frameworks / f"{helper}.app"
        helper_contents = helper_app / "Contents"
        helper_macos = helper_contents / "MacOS"
        helper_macos.mkdir(parents=True)
        executable = helper_macos / helper
        executable.write_bytes(main_arch)
        executable.chmod(0o755)
        with (helper_contents / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": f"{bundle_id}.helper.{helper.lower()}",
                    "CFBundleName": helper,
                    "CFBundleShortVersionString": version,
                    "CFBundleExecutable": helper,
                },
                handle,
            )
    return path


def source_and_runtime(root: Path, source_yml: str | None, runtime_yml: str | None):
    source = write_shell_bundle(
        root / "source" / "Source.app",
        "com.example.updater",
        "1.0.0",
        MACHO_ARM64,
        update_yml=source_yml,
    )
    runtime = write_shell_bundle(
        root / "runtime" / "Runtime.app",
        "com.example.updater",
        "2.0.0",
        MACHO_X86_64,
        update_yml=runtime_yml,
    )
    return source, runtime


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RealDshUpdaterConfigTests(unittest.TestCase):
    def test_build_copies_x64_feed_and_records_stable_to_nightly_skew(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload, stderr = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, stderr)
            stage = payload["updater_config"]
            self.assertTrue(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertEqual(stage["mitigation"], "copy_runtime_resources_config")
            self.assertEqual(stage["active_config_source"], "runtime_resources")
            self.assertFalse(stage["rewritten_arm64_feed"])

            written = out / UPDATER_RELATIVE
            self.assertTrue(written.is_file())
            expected = X64_APP / UPDATER_RELATIVE
            self.assertEqual(written.read_bytes(), expected.read_bytes())
            text = written.read_text(encoding="utf-8")
            self.assertIn("mac-x64", text)
            self.assertNotIn("mac-arm64", text.lower())

            output_config = stage["output_config"]
            self.assertTrue(output_config["verified"])
            self.assertFalse(output_config["arm64_feed_active"])
            self.assertEqual(output_config["channel"], "nightly")
            self.assertEqual(output_config["url"], stage["runtime_config"]["url"])
            self.assertEqual(output_config["sha256"], sha256(written))

            self.assertEqual(stage["source_config"]["channel"], "stable")
            self.assertEqual(stage["runtime_config"]["channel"], "nightly")
            self.assertEqual(
                stage["channel_skew"],
                {"source": "stable", "runtime": "nightly", "skewed": True},
            )
            self.assertIn("updater_channel_skew_stable_to_nightly", stage["notes"])
            self.assertIn("no_mac_arm64_feed_active_in_output", stage["notes"])
            merge = payload.get("asar_native_merge") or {}
            if merge.get("applied"):
                self.assertTrue(stage["app_asar"]["unchanged"])
                self.assertEqual(
                    sha256(out / ASAR_RELATIVE), merge["output_sha256"]
                )
            else:
                self.assertTrue(stage["app_asar"]["unchanged"])
                self.assertEqual(
                    sha256(out / ASAR_RELATIVE), sha256(ARM64_APP / ASAR_RELATIVE)
                )


class SyntheticUpdaterConfigTests(unittest.TestCase):
    def test_runtime_arm64_feed_is_rewritten_to_x64_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = source_and_runtime(
                root,
                source_yml=(
                    "provider: generic\n"
                    "url: https://example.invalid/feeds/mac-arm64/\n"
                    "channel: stable\n"
                ),
                runtime_yml=(
                    "provider: generic\n"
                    "url: https://example.invalid/feeds/mac-arm64/\n"
                    "channel: nightly\n"
                ),
            )
            out = root / "out" / "Output.app"
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["updater_config"]
            self.assertTrue(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertTrue(stage["rewritten_arm64_feed"])
            self.assertEqual(stage["mitigation"], "copy_runtime_resources_config")

            written = out / UPDATER_RELATIVE
            text = written.read_text(encoding="utf-8")
            self.assertIn("https://example.invalid/feeds/mac-x64/", text)
            self.assertNotIn("arm64", text.lower())
            self.assertTrue(stage["output_config"]["verified"])
            self.assertFalse(stage["output_config"]["arm64_feed_active"])
            self.assertEqual(stage["output_config"]["channel"], "nightly")
            self.assertTrue(stage["channel_skew"]["skewed"])
            self.assertTrue(stage["app_asar"]["unchanged"])
            self.assertIn("updater_arm64_feed_rewritten_to_x64", stage["notes"])

    def test_source_only_arm64_feed_is_neutralized_without_runtime_config(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = source_and_runtime(
                root,
                source_yml=(
                    "provider: generic\n"
                    "url: https://example.invalid/feeds/mac-arm64/stable/\n"
                    "channel: stable\n"
                ),
                runtime_yml=None,
            )
            out = root / "out" / "Output.app"
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["updater_config"]
            self.assertTrue(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertEqual(stage["mitigation"], "neutralize_source_resources_config")
            self.assertEqual(stage["active_config_source"], "source_resources")
            self.assertTrue(stage["rewritten_arm64_feed"])
            written = out / UPDATER_RELATIVE
            self.assertIn("mac-x64", written.read_text(encoding="utf-8"))
            self.assertFalse(stage["output_config"]["arm64_feed_active"])
            self.assertTrue(stage["output_config"]["verified"])
            self.assertEqual(stage["output_config"]["channel"], "stable")
            self.assertFalse(stage["channel_skew"]["skewed"])

    def test_absent_updater_config_is_verified_as_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = source_and_runtime(root, None, None)
            out = root / "out" / "Output.app"
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["updater_config"]
            self.assertTrue(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertEqual(stage["mitigation"], "remove_updater_configuration")
            self.assertFalse((out / UPDATER_RELATIVE).exists())
            self.assertFalse(stage["output_config"]["present"])
            self.assertFalse(stage["output_config"]["arm64_feed_active"])
            self.assertTrue(stage["output_config"]["verified"])
            self.assertTrue(stage["app_asar"]["unchanged"])

    def test_runtime_config_symlink_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = source_and_runtime(root, None, None)
            outside = root / "outside.yml"
            outside.write_text(
                "provider: generic\n"
                "url: https://example.invalid/feeds/mac-arm64/\n"
                "channel: stable\n",
                encoding="utf-8",
            )
            runtime_config = runtime / UPDATER_RELATIVE
            runtime_config.parent.mkdir(parents=True, exist_ok=True)
            runtime_config.symlink_to(outside)
            out = root / "out" / "Output.app"
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            stage = payload["updater_config"]
            self.assertFalse(stage["performed"])
            self.assertIn("source_symlink_escapes_bundle", stage["blockers"])
            self.assertFalse((out / UPDATER_RELATIVE).exists())
            self.assertEqual(
                outside.read_text(encoding="utf-8"),
                "provider: generic\n"
                "url: https://example.invalid/feeds/mac-arm64/\n"
                "channel: stable\n",
            )


if __name__ == "__main__":
    unittest.main()
