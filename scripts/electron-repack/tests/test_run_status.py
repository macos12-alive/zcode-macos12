#!/usr/bin/env python3
"""Task 5.1 run status mapping and run --out smoke tests.

Coverage: the pure status mapping (COMPLETE/0, BLOCKED/2, FAILED/3) and the
`run --out` command over synthetic bundles: a fully built output that prints
the DSH readiness marker is COMPLETE/0, an output that never prints it is
BLOCKED/2, a generic readiness profile is BLOCKED/2, a preflight failure is
FAILED/3 with no output, and an unresolved native addon is BLOCKED/2. No real
native launch of DSH is required.
"""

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
MODULE_PATH = REPO_ROOT / "scripts" / "electron-repack" / "electron_repack.py"
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"


def load_module():
    spec = importlib.util.spec_from_file_location("electron_repack_run_status_tests", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


MOD = load_module()


def invoke(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop(ORACLE_ENV, None)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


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


def write_script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def write_shell_bundle(
    path: Path,
    bundle_id: str,
    version: str,
    main_bytes: bytes = MACHO_X86_64,
    framework_bytes: bytes = MACHO_X86_64,
    helper_bytes: bytes = MACHO_X86_64,
    main_script: str = None,
    extra_unpacked=None,
) -> Path:
    contents = path / "Contents"
    resources = contents / "Resources"
    framework_root = contents / "Frameworks" / FRAMEWORK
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
    main = macos / path.stem
    if main_script is not None:
        write_script(main, main_script)
    else:
        main.write_bytes(main_bytes)
        main.chmod(0o755)
    (framework / FRAMEWORK[: -len(".framework")]).write_bytes(
        framework_bytes + b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    helper_app = framework_root.parent / "Helper.app"
    helper_macos = helper_app / "Contents" / "MacOS"
    helper_macos.mkdir(parents=True)
    (helper_macos / "Helper").write_bytes(helper_bytes)
    (helper_macos / "Helper").chmod(0o755)
    with (helper_app / "Contents" / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {"CFBundleIdentifier": bundle_id + ".helper", "CFBundleExecutable": "Helper"},
            handle,
        )
    if extra_unpacked:
        for relative, payload in extra_unpacked.items():
            target = resources / "app.asar.unpacked" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
    return path


def report_dir_for(out: Path, bundle_id: str) -> Path:
    return out.resolve().parent / (bundle_id + "-x64-repack")


class StatusMappingTests(unittest.TestCase):
    """Pure COMPLETE/BLOCKED/FAILED mapping without launching anything."""

    def _result(self, accepted=True, soft=None, stage_blockers=None):
        stage = {"performed": True, "blockers": list(stage_blockers or [])}
        return {
            "gate": {"accepted": accepted, "soft_blockers": list(soft or [])},
            "build": dict(stage),
            "app_resources": dict(stage),
            "native_dependencies": dict(stage),
            "integrity": dict(stage),
            "identity": dict(stage),
            "entitlements": dict(stage),
            "updater_config": dict(stage),
            "fuse_apply": dict(stage),
            "signing": {"output": dict(stage)},
            "blockers": [],
        }

    def test_repackable_all_stages_ok_and_ready_is_complete(self):
        status, code = MOD.compute_run_outcome(
            self._result(), smoke_stage=None, generic_validation=False, readiness_proven=True
        )
        self.assertEqual((status, code), ("COMPLETE", 0))

    def test_soft_blockers_are_blocked(self):
        status, code = MOD.compute_run_outcome(
            self._result(soft=["native_addon_counterpart_missing"]),
            smoke_stage=None, generic_validation=False, readiness_proven=True
        )
        self.assertEqual((status, code), ("BLOCKED", 2))

    def test_generic_validation_is_blocked(self):
        status, code = MOD.compute_run_outcome(
            self._result(), smoke_stage={}, generic_validation=True, readiness_proven=False
        )
        self.assertEqual((status, code), ("BLOCKED", 2))

    def test_unproven_readiness_is_blocked(self):
        status, code = MOD.compute_run_outcome(
            self._result(), smoke_stage={"ready": False}, generic_validation=False, readiness_proven=False
        )
        self.assertEqual((status, code), ("BLOCKED", 2))

    def test_not_repackable_is_failed(self):
        status, code = MOD.compute_run_outcome(
            self._result(accepted=False), smoke_stage=None, generic_validation=False, readiness_proven=False
        )
        self.assertEqual((status, code), ("FAILED", 3))

    def test_failed_stage_is_failed(self):
        result = self._result()
        result["integrity"] = {"performed": False, "blockers": ["info_plist_write_failed"]}
        status, code = MOD.compute_run_outcome(
            result, smoke_stage=None, generic_validation=False, readiness_proven=True
        )
        self.assertEqual((status, code), ("FAILED", 3))


class RunCommandSmokeTests(unittest.TestCase):
    """End-to-end run --out status mapping over synthetic bundles."""

    def _pair(self, root, runtime_script=None, extra_unpacked=None):
        source = write_shell_bundle(
            root / "source" / "Source.app",
            "com.example.runstatus",
            "1.0.0",
            main_bytes=MACHO_ARM64,
            framework_bytes=MACHO_ARM64,
            helper_bytes=MACHO_ARM64,
            extra_unpacked=extra_unpacked,
        )
        runtime = write_shell_bundle(
            root / "runtime" / "Runtime.app",
            "com.example.runstatus",
            "2.0.0",
            main_script=runtime_script,
        )
        return source, runtime, root / "out" / "Output.app"

    def test_dsh_marker_is_complete_exit_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out = self._pair(
                root, runtime_script="printf 'dsh web: ready\\n'\nsleep 5\n"
            )
            result = invoke(
                "run", str(source), "--runtime", str(runtime), "--out", str(out),
                "--readiness", "dsh", "--probe-timeout", "1",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "COMPLETE")
            self.assertEqual(payload["final_status"], "COMPLETE")
            self.assertEqual(payload["exit_code"], 0)
            smoke = payload["smoke"]
            self.assertIsNotNone(smoke)
            self.assertTrue(smoke["ready"])
            self.assertTrue(smoke["marker_found"])
            self.assertTrue(smoke["app_level_functional_acceptance"])
            final = json.loads((report_dir_for(out, "com.example.runstatus") / "final.json").read_text(encoding="utf-8"))
            self.assertEqual(final["status"], "COMPLETE")

    def test_missing_dsh_marker_is_blocked_exit_two(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out = self._pair(
                root, runtime_script="printf 'booting\\n'\nexit 0\n"
            )
            result = invoke(
                "run", str(source), "--runtime", str(runtime), "--out", str(out),
                "--readiness", "dsh", "--probe-timeout", "1",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "BLOCKED")
            self.assertEqual(payload["final_status"], "BLOCKED")
            self.assertEqual(payload["exit_code"], 2)
            self.assertFalse(payload["smoke"]["ready"])

    def test_generic_readiness_is_blocked_exit_two(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out = self._pair(root)
            result = invoke(
                "run", str(source), "--runtime", str(runtime), "--out", str(out),
                "--readiness", "generic", "--probe-timeout", "1",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "BLOCKED")
            self.assertEqual(payload["smoke"]["validation_scope"], "generic_validation")
            self.assertFalse(payload["smoke"]["app_level_functional_acceptance"])

    def test_preflight_failure_is_failed_exit_three_no_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.runstatus",
                "1.0.0",
                main_bytes=MACHO_ARM64,
                framework_bytes=MACHO_ARM64,
                helper_bytes=MACHO_ARM64,
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app", "com.example.other", "2.0.0"
            )
            out = root / "out" / "Output.app"
            result = invoke(
                "run", str(source), "--runtime", str(runtime), "--out", str(out),
            )
            self.assertEqual(result.returncode, 3, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertEqual(payload["status"], "FAILED")
            self.assertEqual(payload["final_status"], "FAILED")
            self.assertFalse(out.exists())
            self.assertFalse(report_dir_for(out, "com.example.runstatus").exists())

    def test_unresolved_native_addon_is_blocked_exit_two(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out = self._pair(
                root, extra_unpacked={"mods/unresolved.node": MACHO_ARM64}
            )
            result = invoke(
                "run", str(source), "--runtime", str(runtime), "--out", str(out),
                "--readiness", "generic", "--probe-timeout", "1",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
            self.assertEqual(payload["status"], "BLOCKED")
            self.assertEqual(payload["exit_code"], 2)


if __name__ == "__main__":
    unittest.main()
