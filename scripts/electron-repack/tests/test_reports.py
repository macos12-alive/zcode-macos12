#!/usr/bin/env python3
"""Task 5.2 report-emission tests for the electron-repack CLI.

Coverage: a synthetic build writes schema:1 preflight.json and final.json into
the per-bundle report directory, every artifact path is absolute, every
artifact either exists or carries an explicit reason, and a NO-GO build emits
no report directory. A real DSH build is exercised when the samples exist.
"""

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

REQUIRED_REPORT_FIELDS = (
    "schema",
    "version_skew",
    "fuse_changes",
    "entitlement_changes",
    "artifacts",
)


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


def build(*args: str) -> tuple[int, dict, str]:
    result = invoke("build", *args)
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
    main_arch: bytes = MACHO_X86_64,
    framework_arch: bytes = MACHO_X86_64,
    helper_arch: bytes = MACHO_X86_64,
    helpers: tuple[str, ...] = ("Helper",),
) -> Path:
    """Create a synthetic Electron-shaped bundle with a real shell."""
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
                {"CFBundleIdentifier": f"{bundle_id}.{helper.lower()}",
                 "CFBundleExecutable": helper},
                handle,
            )
        (helper_macos / helper).chmod(0o755)
    return path


def report_dir_for(out: Path, bundle_id: str) -> Path:
    # sanitize_bundle_id keeps dots and dashes; both fixture ids are safe.
    return out.resolve().parent / (bundle_id + "-x64-repack")


def assert_artifacts_are_sound(test: unittest.TestCase, artifacts: dict) -> None:
    """Every artifact path is absolute and exists or carries a reason."""
    for name, entry in artifacts.items():
        path = entry["path"]
        if path is not None:
            test.assertTrue(Path(path).is_absolute(), f"{name} path not absolute")
        if entry["exists"]:
            test.assertTrue(Path(path).exists(), f"{name} exists flag inconsistent")
        else:
            test.assertFalse(Path(path).exists(), f"{name} marked absent but present")
            test.assertTrue(
                entry["reason"], f"{name} absent without a reason"
            )


class SyntheticBuildReportTests(unittest.TestCase):
    """Task 5.2 emission over a synthetic build that fully succeeds."""

    def _fixture(self, root: Path) -> tuple[Path, Path, Path]:
        source = write_shell_bundle(
            root / "source" / "Source.app",
            "com.example.report",
            "1.0.0",
            main_arch=MACHO_ARM64,
            framework_arch=MACHO_ARM64,
            helper_arch=MACHO_ARM64,
            helpers=("Helper", "Helper (GPU)"),
        )
        runtime = write_shell_bundle(
            root / "runtime" / "Runtime.app",
            "com.example.report",
            "2.0.0",
            helpers=("Helper", "Helper (GPU)"),
        )
        return source, runtime, root / "out" / "Output.app"

    def test_build_writes_preflight_and_final_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out = self._fixture(root)
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, stderr)
            report_dir = report_dir_for(out, "com.example.report")
            preflight_path = report_dir / "preflight.json"
            final_path = report_dir / "final.json"
            self.assertTrue(preflight_path.is_file(), preflight_path)
            self.assertTrue(final_path.is_file(), final_path)
            preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
            final = json.loads(final_path.read_text(encoding="utf-8"))
            for report in (preflight, final):
                self.assertEqual(report["schema"], 1)
                for field in REQUIRED_REPORT_FIELDS:
                    self.assertIn(field, report)
            self.assertEqual(preflight["phase"], "preflight")
            self.assertEqual(final["phase"], "final")
            # Final artifacts point at real files or carry a reason.
            artifacts = final["artifacts"]
            self.assertTrue(Path(artifacts["output_app"]["path"]).is_absolute())
            self.assertTrue(artifacts["output_app"]["exists"])
            self.assertTrue(artifacts["preflight_report"]["exists"])
            self.assertTrue(artifacts["final_report"]["exists"])
            assert_artifacts_are_sound(self, artifacts)
            # Smoke logs are not produced by a build: absent with a reason.
            for key in ("smoke_stdout_log", "smoke_stderr_log"):
                entry = artifacts[key]
                self.assertFalse(entry["produced"])
                self.assertEqual(entry["reason"], "smoke_test_not_run")
                self.assertFalse(Path(entry["path"]).exists())
                self.assertTrue(Path(entry["path"]).is_absolute())
            self.assertEqual(
                artifacts["smoke_stdout_log"]["path"],
                str(report_dir / "smoke.stdout.log"),
            )
            self.assertEqual(
                artifacts["smoke_stderr_log"]["path"],
                str(report_dir / "smoke.stderr.log"),
            )
            # Planned preflight artifacts remain absolute paths too.
            for entry in preflight["artifacts"].values():
                if entry["path"] is not None:
                    self.assertTrue(Path(entry["path"]).is_absolute())
            # Top-level smoke log paths mirror the artifact block.
            self.assertEqual(final["smoke_logs"]["stdout"], str(report_dir / "smoke.stdout.log"))
            self.assertEqual(final["smoke_logs"]["stderr"], str(report_dir / "smoke.stderr.log"))

    def test_not_repackable_build_writes_no_report_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.report",
                "1.0.0",
                main_arch=MACHO_ARM64,
                framework_arch=MACHO_ARM64,
                helper_arch=MACHO_ARM64,
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app", "com.example.other", "1.0.0"
            )
            out = root / "out" / "Output.app"
            code, payload, _stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(report_dir_for(out, "com.example.report").exists())
            self.assertFalse(out.exists())


@unittest.skipUnless(ARM64_APP.is_dir() and X64_APP.is_dir(), "real DSH samples absent")
class RealDshBuildReportTests(unittest.TestCase):
    """Task 5.2 emission over the real DSH arm64 -> x64 repack."""

    def test_real_dsh_build_emits_absolute_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload, stderr = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, stderr)
            report_dir = report_dir_for(out, "com.deepseek.dsh")
            preflight_path = report_dir / "preflight.json"
            final_path = report_dir / "final.json"
            self.assertTrue(preflight_path.is_file(), preflight_path)
            self.assertTrue(final_path.is_file(), final_path)
            final = json.loads(final_path.read_text(encoding="utf-8"))
            self.assertEqual(final["schema"], 1)
            self.assertTrue(final["version_skew"]["skewed"])
            artifacts = final["artifacts"]
            self.assertTrue(artifacts["output_app"]["exists"])
            self.assertTrue(artifacts["final_report"]["exists"])
            assert_artifacts_are_sound(self, artifacts)
            for key in ("smoke_stdout_log", "smoke_stderr_log"):
                self.assertFalse(artifacts[key]["produced"])
                self.assertTrue(artifacts[key]["reason"])


if __name__ == "__main__":
    unittest.main()
