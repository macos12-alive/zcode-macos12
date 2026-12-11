#!/usr/bin/env python3
"""Task 4.5 generic readiness/stability probe tests.

Coverage: a synthetic executable that sleeps stays alive for the probe window
and is reported stable; synthetic executables that exit or crash before the
window are unstable; an architecture-mismatch message on stderr is detected;
and a built app probed under --readiness generic always ends with status
BLOCKED and a generic-validation label, never app-level functional acceptance.
No real DSH app is required.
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
    spec = importlib.util.spec_from_file_location("electron_repack_probe_under_test", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


MOD = load_module()


def write_script(path: Path, body: str) -> Path:
    """Write an executable POSIX shell script with a shebang."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def write_app_with_main(root: Path, main_bytes: bytes, main_name: str = "Sample") -> Path:
    app = root / "Sample.app"
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    main = macos / main_name
    main.write_bytes(main_bytes)
    main.chmod(0o755)
    with (app / "Contents" / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": "com.example.generic",
                "CFBundleName": "Sample",
                "CFBundleShortVersionString": "1.0.0",
                "CFBundleExecutable": main_name,
            },
            handle,
        )
    return app


class RunStabilityProbeTests(unittest.TestCase):
    """Low-level probe behavior over synthetic shell executables."""

    def test_sleeping_process_is_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = write_script(root / "bin" / "sleeper", "sleep 5\n")
            result = MOD.run_stability_probe(
                executable,
                0.6,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
                poll_interval=0.05,
            )
            self.assertTrue(result["launched"], result)
            self.assertTrue(result["alive_at_end"], result)
            self.assertTrue(result["stable"], result)
            self.assertEqual(result["probe_status"], "STABLE")
            self.assertFalse(result["architecture_mismatch"])
            self.assertGreaterEqual(result["elapsed_seconds"], 0.5)
            self.assertTrue(Path(result["stdout_log"]).is_file())
            self.assertTrue(Path(result["stderr_log"]).is_file())

    def test_exiting_process_is_unstable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = write_script(root / "bin" / "quitter", "exit 3\n")
            result = MOD.run_stability_probe(
                executable,
                1.5,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
                poll_interval=0.05,
            )
            self.assertTrue(result["launched"], result)
            self.assertFalse(result["stable"], result)
            self.assertTrue(result["exited_before_window"], result)
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(result["probe_status"], "UNSTABLE")

    def test_crashing_process_is_unstable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = write_script(root / "bin" / "crasher", "kill -SEGV $$\n")
            result = MOD.run_stability_probe(
                executable,
                1.5,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
                poll_interval=0.05,
            )
            self.assertTrue(result["launched"], result)
            self.assertFalse(result["stable"], result)
            self.assertTrue(result["exited_before_window"], result)
            self.assertIsNotNone(result["exit_code"])
            self.assertNotEqual(result["exit_code"], 0)
            self.assertEqual(result["probe_status"], "UNSTABLE")

    def test_architecture_mismatch_on_stderr_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = write_script(
                root / "bin" / "mismatch",
                "printf 'Bad CPU type in executable\\n' >&2\nsleep 5\n",
            )
            result = MOD.run_stability_probe(
                executable,
                0.6,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
                poll_interval=0.05,
            )
            self.assertFalse(result["stable"], result)
            self.assertTrue(result["architecture_mismatch"], result)
            self.assertEqual(result["architecture_mismatch_marker"], "bad cpu type in executable")
            self.assertEqual(result["probe_status"], "UNSTABLE")


class ProbeBuiltAppTests(unittest.TestCase):
    """Generic app-level probe orchestration and labelling."""

    def test_stable_built_app_is_blocked_generic_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = write_app_with_main(root, b"")  # placeholder, overwritten below
            main = app / "Contents" / "MacOS" / "Sample"
            write_script(main, "sleep 5\n")
            evidence = MOD.probe_built_app(
                app,
                0.6,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
            )
            self.assertTrue(evidence["stable"], evidence)
            self.assertEqual(evidence["probe_status"], "STABLE")
            self.assertEqual(evidence["status"], "BLOCKED")
            self.assertEqual(evidence["readiness_profile"], "generic")
            self.assertEqual(evidence["validation_scope"], "generic_validation")
            self.assertFalse(evidence["app_level_functional_acceptance"])
            self.assertIn("generic validation", evidence["label"])
            self.assertEqual(evidence["main_executable"], str(main))

    def test_non_x86_64_main_is_rejected_before_launch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = write_app_with_main(root, MACHO_ARM64)
            evidence = MOD.probe_built_app(
                app,
                1.5,
                root / "logs" / "smoke.stdout.log",
                root / "logs" / "smoke.stderr.log",
            )
            self.assertFalse(evidence["stable"], evidence)
            self.assertTrue(evidence["architecture_mismatch"])
            self.assertEqual(
                evidence["architecture_mismatch_evidence"], "main_executable_not_x86_64"
            )
            self.assertEqual(evidence["status"], "BLOCKED")
            self.assertEqual(evidence["probe_status"], "UNSTABLE")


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


def write_shell_bundle(
    path: Path,
    bundle_id: str,
    version: str,
    main_arch: bytes = MACHO_X86_64,
    framework_arch: bytes = MACHO_X86_64,
    helper_arch: bytes = MACHO_X86_64,
    helpers: tuple[str, ...] = ("Helper",),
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
    main_executable = macos / path.stem
    main_executable.write_bytes(main_arch)
    main_executable.chmod(0o755)
    (framework / FRAMEWORK[: -len(".framework")]).write_bytes(
        framework_arch + b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    for helper in helpers:
        helper_app = framework_root.parent / f"{helper}.app"
        helper_macos = helper_app / "Contents" / "MacOS"
        helper_contents = helper_app / "Contents"
        helper_contents.mkdir(parents=True, exist_ok=True)
        helper_macos.mkdir()
        (helper_macos / helper).write_bytes(helper_arch)
        with (helper_app / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": f"{bundle_id}.{helper.lower()}",
                    "CFBundleExecutable": helper,
                },
                handle,
            )
        (helper_macos / helper).chmod(0o755)
    return path


class GenericProbeBuildReportTests(unittest.TestCase):
    """--readiness generic build ends BLOCKED and labels generic validation."""

    def test_generic_build_reports_blocked_generic_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.genericprobe",
                "1.0.0",
                main_arch=MACHO_ARM64,
                framework_arch=MACHO_ARM64,
                helper_arch=MACHO_ARM64,
                helpers=("Helper", "Helper (GPU)"),
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app",
                "com.example.genericprobe",
                "2.0.0",
                helpers=("Helper", "Helper (GPU)"),
            )
            out = root / "out" / "Output.app"
            result = invoke(
                "build",
                str(source),
                "--runtime",
                str(runtime),
                "--out",
                str(out),
                "--readiness",
                "generic",
                "--probe-timeout",
                "1",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "BLOCKED")
            self.assertEqual(payload["final_status"], "BLOCKED")
            smoke = payload["smoke"]
            self.assertIsNotNone(smoke)
            self.assertTrue(smoke["performed"])
            self.assertEqual(smoke["readiness_profile"], "generic")
            self.assertEqual(smoke["validation_scope"], "generic_validation")
            self.assertFalse(smoke["app_level_functional_acceptance"])
            self.assertEqual(smoke["status"], "BLOCKED")
            self.assertEqual(smoke["timeout_seconds"], 1.0)
            self.assertIn("generic validation", smoke["label"])

            report_dir = out.resolve().parent / "com.example.genericprobe-x64-repack"
            final = json.loads((report_dir / "final.json").read_text(encoding="utf-8"))
            self.assertEqual(final["status"], "BLOCKED")
            self.assertEqual(final["final_status"], "BLOCKED")
            self.assertEqual(final["smoke"]["validation_scope"], "generic_validation")
            self.assertFalse(final["smoke"]["app_level_functional_acceptance"])
            self.assertTrue((report_dir / "smoke.stdout.log").is_file())
            self.assertTrue((report_dir / "smoke.stderr.log").is_file())
            artifacts = final["artifacts"]
            self.assertTrue(artifacts["smoke_stdout_log"]["produced"])
            self.assertTrue(artifacts["smoke_stderr_log"]["produced"])

            preflight = json.loads(
                (report_dir / "preflight.json").read_text(encoding="utf-8")
            )
            self.assertEqual(preflight["phase"], "preflight")
            self.assertEqual(preflight["status"], "GO")
            self.assertIsNone(preflight.get("smoke"))


if __name__ == "__main__":
    unittest.main()
