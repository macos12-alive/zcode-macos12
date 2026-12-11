#!/usr/bin/env python3
"""Electron fuse and updater-strategy tests for the electron-repack CLI."""

import hashlib
import importlib.util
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

spec = importlib.util.spec_from_file_location(
    "electron_repack",
    REPO_ROOT / "scripts" / "electron-repack" / "electron_repack.py",
)
electron_repack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(electron_repack)

SENTINEL = electron_repack.FUSE_SENTINEL
DISABLE = electron_repack.FUSE_STATE_DISABLE
ENABLE = electron_repack.FUSE_STATE_ENABLE
REMOVED = electron_repack.FUSE_STATE_REMOVED
INHERIT = electron_repack.FUSE_STATE_INHERIT
MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"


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


def plan(*args: str, extra_env: dict[str, str] | None = None) -> dict:
    result = invoke("plan", *args, extra_env=extra_env)
    if result.returncode != 0:
        raise AssertionError(f"plan failed: {result.stderr}")
    return json.loads(result.stdout)


def fuse_wire_bytes(
    states,
    version: int = 1,
    trailing: bytes = b"",
    arch: bytes | None = None,
) -> bytes:
    """Build a framework binary carrying an official sentinel fuse wire."""
    wire = bytes(states)
    prefix = arch if arch is not None else MACHO_MAGIC
    prefix = prefix[:32]
    return (
        prefix + b"\x00" * (32 - len(prefix))
        + SENTINEL
        + bytes([version, len(wire)])
        + wire
        + b"Electron/44.7.0 Chrome/152.0.7977.130"
        + trailing
    )


def write_minimal_asar(path: Path, package: dict, extra_files: dict | None = None) -> None:
    payload = json.dumps(package).encode("utf-8")
    files = {"package.json": {"size": len(payload), "offset": "0"}}
    for name, content in (extra_files or {}).items():
        files[name] = {"size": len(content), "offset": "0"}
    header = json.dumps({"files": files}).encode("utf-8")
    header_size = len(header) + 8
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)
        for content in (extra_files or {}).values():
            handle.write(content)


def write_app(
    path: Path,
    bundle_id: str,
    version: str,
    fuse_states: list[int] | None = None,
    fuse_wire_version: int = 1,
    update_yml: str | None = None,
    asar_embedded_update_config: bool = False,
) -> Path:
    """Create a minimal bundle the CLI can inspect, with fuse/updater knobs."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = (
        contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
    )
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleName": path.stem,
                "CFBundleShortVersionString": version,
            },
            handle,
        )
    extra_files = (
        {"app-update.yml": b"provider: generic\nurl: https://example.invalid/arm64/\n"}
        if asar_embedded_update_config
        else None
    )
    write_minimal_asar(
        resources / "app.asar",
        {"name": bundle_id, "version": version},
        extra_files=extra_files,
    )
    if update_yml is not None:
        (resources / "app-update.yml").write_text(update_yml, encoding="utf-8")
    if fuse_states is None:
        (framework / "Electron Framework").write_bytes(
            b"Electron/44.7.0 Chrome/152.0.7977.130"
        )
    else:
        (framework / "Electron Framework").write_bytes(
            fuse_wire_bytes(fuse_states, version=fuse_wire_version)
        )
    return path


def write_build_app(
    path: Path,
    bundle_id: str,
    version: str,
    fuse_states: list[int],
    arch: bytes,
) -> Path:
    """Create a full Electron-shaped bundle whose framework carries a fuse wire."""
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
                "CFBundleDisplayName": path.stem,
                "CFBundleExecutable": path.stem,
                "CFBundleShortVersionString": version,
                "CFBundleVersion": version,
                "LSMinimumSystemVersion": "13.0",
            },
            handle,
        )
    write_minimal_asar(
        resources / "app.asar", {"name": bundle_id, "version": version}
    )
    main = macos / path.stem
    main.write_bytes(arch)
    main.chmod(0o755)
    (framework / "Electron Framework").write_bytes(
        fuse_wire_bytes(fuse_states, arch=arch)
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    for name, role in (("Helper", "helper"), ("Helper (GPU)", "gpu")):
        helper = frameworks / f"{name}.app"
        helper_macos = helper / "Contents" / "MacOS"
        helper_macos.mkdir(parents=True)
        executable = name.replace(" ", "")
        binary = helper_macos / executable
        binary.write_bytes(arch)
        binary.chmod(0o755)
        helper_id = bundle_id + ".helper"
        if role != "helper":
            helper_id += "." + role
        with (helper / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": helper_id,
                    "CFBundleName": name,
                    "CFBundleDisplayName": name,
                    "CFBundleExecutable": executable,
                    "CFBundleShortVersionString": version,
                    "CFBundleVersion": version,
                },
                handle,
            )
    return path


def named_fuse_states(states: list[int]) -> dict[str, str]:
    return {
        name: electron_repack.FUSE_STATE_NAMES[state]
        for name, state in zip(electron_repack.FUSE_V1_OPTION_NAMES, states)
    }


class FuseWireUnitTests(unittest.TestCase):
    def test_read_fuse_wire_parses_official_layout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "Electron Framework"
            states = [ENABLE, DISABLE, REMOVED, INHERIT, 0x41]
            binary.write_bytes(fuse_wire_bytes(states))
            evidence = electron_repack.read_fuse_wire(binary)
            self.assertTrue(evidence["present"])
            self.assertEqual(evidence["version"], 1)
            self.assertEqual(evidence["wire_length"], 5)
            self.assertEqual(evidence["sentinel_count"], 1)
            self.assertEqual(
                evidence["fuses"],
                {
                    "RunAsNode": "ENABLE",
                    "EnableCookieEncryption": "DISABLE",
                    "EnableNodeOptionsEnvironmentVariable": "REMOVED",
                    "EnableNodeCliInspectArguments": "INHERIT",
                    "EnableEmbeddedAsarIntegrityValidation": "unknown_0x41",
                },
            )

    def test_read_fuse_wire_without_sentinel_reports_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "Electron Framework"
            binary.write_bytes(b"plain binary without sentinel")
            evidence = electron_repack.read_fuse_wire(binary)
            self.assertFalse(evidence["present"])
            self.assertEqual(evidence["error"], "fuse_sentinel_absent")

    def test_diff_reports_removed_fuse_as_not_flippable(self) -> None:
        source = {
            "version": 1,
            "fuses": {"RunAsNode": "ENABLE", "EnableCookieEncryption": "DISABLE"},
        }
        runtime = {
            "version": 1,
            "fuses": {"RunAsNode": "REMOVED", "EnableCookieEncryption": "DISABLE"},
        }
        diff = electron_repack.diff_electron_fuses(source, runtime)
        self.assertEqual(diff["blockers"], ["fuse_mismatch_not_flippable"])
        self.assertEqual(diff["non_flippable"][0]["reason"], "fuse_removed")
        self.assertEqual(diff["changes"], [])

    def test_diff_records_flippable_change_between_enable_and_disable(self) -> None:
        source = {"version": 1, "fuses": {"RunAsNode": "ENABLE"}}
        runtime = {"version": 1, "fuses": {"RunAsNode": "DISABLE"}}
        diff = electron_repack.diff_electron_fuses(source, runtime)
        self.assertEqual(diff["blockers"], [])
        self.assertEqual(len(diff["changes"]), 1)
        change = diff["changes"][0]
        self.assertTrue(change["flippable"])
        self.assertEqual(change["source_state"], "ENABLE")
        self.assertEqual(change["runtime_state"], "DISABLE")

    def test_diff_version_mismatch_blocks_every_difference(self) -> None:
        source = {"version": 1, "fuses": {"RunAsNode": "ENABLE"}}
        runtime = {"version": 2, "fuses": {"RunAsNode": "DISABLE"}}
        diff = electron_repack.diff_electron_fuses(source, runtime)
        self.assertEqual(diff["blockers"], ["fuse_wire_version_mismatch"])

    def test_diff_source_wire_absent_is_informational(self) -> None:
        source = {"version": None, "fuses": None}
        runtime = {"version": 1, "fuses": {"RunAsNode": "DISABLE"}}
        diff = electron_repack.diff_electron_fuses(source, runtime)
        self.assertEqual(diff["blockers"], [])
        self.assertIn("source_fuse_wire_absent", diff["notes"])


class FuseUpdaterIntegrationTests(unittest.TestCase):
    def test_dsh_source_and_runtime_fuses_are_identical(self) -> None:
        payload = plan(str(ARM64_APP))
        self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        self.assertEqual(payload["blockers"], ["sidecar_counterpart_missing"])
        source = payload["fuses"]["source"]
        runtime = payload["fuses"]["runtime"]
        self.assertTrue(source["present"])
        self.assertTrue(runtime["present"])
        self.assertEqual(source["version"], 1)
        self.assertEqual(runtime["version"], 1)
        self.assertEqual(source["wire_length"], 9)
        self.assertEqual(source["fuses"], runtime["fuses"])
        self.assertEqual(payload["fuse_changes"], [])
        self.assertEqual(payload["fuses"]["non_flippable"], [])

    def test_dsh_updater_uses_x64_runtime_feed_with_channel_skew(self) -> None:
        payload = plan(str(ARM64_APP))
        updater = payload["updater"]
        self.assertEqual(updater["blockers"], [])
        self.assertTrue(updater["supported"])
        self.assertEqual(updater["mitigation"], "copy_runtime_resources_config")
        self.assertFalse(updater["feed_arm64_active"])
        self.assertIn("mac-x64", updater["active_feed_url"])
        self.assertTrue(updater["channel_skew"]["skewed"])
        self.assertEqual(updater["channel_skew"]["source"], "stable")
        self.assertEqual(updater["channel_skew"]["runtime"], "nightly")
        self.assertIn(
            "updater_channel_skew_stable_to_nightly",
            payload["notes"],
        )

    def test_dsh_run_does_not_mutate_app_asar_and_creates_no_output(self) -> None:
        asar = ARM64_APP / "Contents" / "Resources" / "app.asar"
        digest_before = hashlib.sha256(asar.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "output.app"
            result = invoke("plan", str(ARM64_APP), "--out", str(out))
            self.assertEqual(result.returncode, 0)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
            self.assertTrue(payload["accepted"])
            self.assertEqual(payload["fuse_changes"], [])
            self.assertTrue(payload["updater"]["supported"])
            self.assertFalse(out.exists())
        digest_after = hashlib.sha256(asar.read_bytes()).hexdigest()
        self.assertEqual(digest_before, digest_after)

    def test_flippable_fuse_difference_is_recorded_without_blocker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            runtime = write_app(
                oracle / "Runtime.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[DISABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["blockers"], [])
            self.assertEqual(len(payload["fuse_changes"]), 1)
            change = payload["fuse_changes"][0]
            self.assertEqual(change["fuse"], "RunAsNode")
            self.assertTrue(change["flippable"])
            self.assertEqual(change["runtime_state"], "DISABLE")
            self.assertEqual(change["source_state"], "ENABLE")
            self.assertEqual(payload["runtime_source"], str(runtime.resolve()))

    def test_removed_fuse_difference_is_not_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            write_app(
                oracle / "Runtime.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[REMOVED, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("fuse_mismatch_not_flippable", payload["blockers"])
            self.assertEqual(len(payload["fuses"]["non_flippable"]), 1)
            self.assertEqual(
                payload["fuses"]["non_flippable"][0]["reason"],
                "fuse_removed",
            )
            self.assertEqual(payload["fuse_changes"], [])

    def test_fuse_wire_version_mismatch_is_not_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            write_app(
                oracle / "Runtime.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[DISABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
                fuse_wire_version=2,
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("fuse_wire_version_mismatch", payload["blockers"])

    def test_runtime_fuse_wire_absent_is_not_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.fuses",
                "1.0.0",
                fuse_states=[ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            write_app(
                oracle / "Runtime.app",
                "com.example.fuses",
                "1.0.0",
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_fuse_wire_absent", payload["blockers"])

    def test_updater_embedded_in_asar_requires_unsupported_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.updater",
                "1.0.0",
                asar_embedded_update_config=True,
            )
            write_app(
                oracle / "Runtime.app",
                "com.example.updater",
                "1.0.0",
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("updater_requires_asar_mutation", payload["blockers"])
            self.assertFalse(payload["updater"]["supported"])
            self.assertEqual(
                payload["updater"]["source_embedded_config"]["entries"],
                ["app-update.yml"],
            )

    def test_updater_arm64_feed_in_runtime_config_is_flagged_not_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_app(
                root / "source" / "Source.app",
                "com.example.updater",
                "1.0.0",
                update_yml=(
                    "provider: generic\n"
                    "url: https://example.invalid/feeds/mac-arm64/\n"
                    "channel: stable\n"
                ),
            )
            runtime = write_app(
                oracle / "Runtime.app",
                "com.example.updater",
                "1.0.0",
                update_yml=(
                    "provider: generic\n"
                    "url: https://example.invalid/feeds/mac-arm64/\n"
                    "channel: beta\n"
                ),
            )
            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})
            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["blockers"], [])
            updater = payload["updater"]


class FuseApplyBuildTests(unittest.TestCase):
    """Task 3.5 output fuse application and verification."""

    SOURCE_STATES = [
        ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE, DISABLE, ENABLE, ENABLE
    ]
    RUNTIME_STATES = [
        DISABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE, DISABLE, ENABLE, ENABLE
    ]

    def test_real_dsh_output_fuses_are_verified(self) -> None:
        source_wire = electron_repack.read_electron_fuses(ARM64_APP)
        runtime_wire = electron_repack.read_electron_fuses(X64_APP)
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            result = invoke("build", str(ARM64_APP), "--out", str(out))
            payload = json.loads(result.stdout)
            self.assertEqual(result.returncode, 0, payload["blockers"])
            stage = payload["fuse_apply"]
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["blockers"], [])
            self.assertTrue(stage["verified"])
            self.assertEqual(stage["applied"], [])
            self.assertEqual(stage["output_after"]["fuses"], source_wire["fuses"])
            self.assertEqual(
                payload["fuses"]["output"]["fuses"], source_wire["fuses"]
            )
            self.assertEqual(
                electron_repack.read_electron_fuses(out)["fuses"],
                source_wire["fuses"],
            )
        self.assertEqual(
            electron_repack.read_electron_fuses(ARM64_APP)["fuses"],
            source_wire["fuses"],
        )
        self.assertEqual(
            electron_repack.read_electron_fuses(X64_APP)["fuses"],
            runtime_wire["fuses"],
        )

    def test_synthetic_flippable_fuse_is_written_only_to_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            oracle.mkdir()
            source = write_build_app(
                root / "source" / "Source.app",
                "com.example.fuseapply",
                "1.0.0",
                self.SOURCE_STATES,
                MACHO_ARM64,
            )
            runtime = write_build_app(
                oracle / "Runtime.app",
                "com.example.fuseapply",
                "2.0.0",
                self.RUNTIME_STATES,
                MACHO_X86_64,
            )
            out = root / "out" / "Output.app"
            result = invoke(
                "build",
                str(source),
                "--runtime",
                str(runtime),
                "--out",
                str(out),
            )
            payload = json.loads(result.stdout)
            self.assertEqual(result.returncode, 0, payload["blockers"])
            stage = payload["fuse_apply"]
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["blockers"], [])
            self.assertTrue(stage["verified"])
            self.assertEqual(stage["output_before"]["fuses"]["RunAsNode"], "DISABLE")
            self.assertEqual(len(stage["applied"]), 1)
            self.assertEqual(stage["applied"][0]["fuse"], "RunAsNode")
            self.assertEqual(stage["applied"][0]["source_state"], "ENABLE")
            expected = named_fuse_states(self.SOURCE_STATES)
            self.assertEqual(stage["expected_fuses"], expected)
            self.assertEqual(stage["output_after"]["fuses"], expected)
            self.assertEqual(payload["fuses"]["output"]["fuses"], expected)
            self.assertTrue(payload["fuses"]["verified"])
            self.assertEqual(electron_repack.read_electron_fuses(out)["fuses"], expected)
            self.assertEqual(
                electron_repack.read_electron_fuses(source)["fuses"], expected
            )
            self.assertEqual(
                electron_repack.read_electron_fuses(runtime)["fuses"],
                named_fuse_states(self.RUNTIME_STATES),
            )

    def test_non_flippable_fuse_difference_still_blocks_build(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_build_app(
                root / "source" / "Source.app",
                "com.example.fuseblock",
                "1.0.0",
                self.SOURCE_STATES,
                MACHO_ARM64,
            )
            runtime_states = list(self.RUNTIME_STATES)
            runtime_states[0] = REMOVED
            runtime = write_build_app(
                root / "runtime" / "Runtime.app",
                "com.example.fuseblock",
                "1.0.0",
                runtime_states,
                MACHO_X86_64,
            )
            out = root / "out" / "Output.app"
            result = invoke(
                "build",
                str(source),
                "--runtime",
                str(runtime),
                "--out",
                str(out),
            )
            payload = json.loads(result.stdout)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("fuse_mismatch_not_flippable", payload["blockers"])
            self.assertEqual(payload["fuses"]["non_flippable"][0]["reason"], "fuse_removed")
            stage = payload["fuse_apply"]
            self.assertFalse(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertFalse(out.exists())
