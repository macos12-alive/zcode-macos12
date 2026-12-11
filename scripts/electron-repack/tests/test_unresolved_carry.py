#!/usr/bin/env python3
"""Task 2.4 unresolved-dependency carry tests for the electron-repack CLI."""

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
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"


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


def plan(*args: str) -> dict:
    result = invoke("plan", *args)
    if result.returncode != 0:
        raise AssertionError(f"plan failed: {result.stderr}")
    return json.loads(result.stdout)


def build(*args: str) -> tuple[int, dict]:
    result = invoke("build", *args)
    if not result.stdout.strip():
        raise AssertionError(f"build produced no JSON: {result.stderr}")
    return result.returncode, json.loads(result.stdout)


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
    framework_arch: bytes,
    helper_arch: bytes,
) -> Path:
    """Create a synthetic Electron-shaped bundle with a real shell."""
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
    main_executable = macos / path.stem
    main_executable.write_bytes(main_arch)
    main_executable.chmod(0o755)
    (framework / FRAMEWORK[: -len(".framework")]).write_bytes(
        framework_arch + b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    helper = frameworks / "Helper.app"
    helper_contents = helper / "Contents"
    helper_macos = helper_contents / "MacOS"
    helper_macos.mkdir(parents=True)
    (helper_macos / "Helper").write_bytes(helper_arch)
    (helper_macos / "Helper").chmod(0o755)
    with (helper_contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": f"{bundle_id}.helper",
                "CFBundleExecutable": "Helper",
            },
            handle,
        )
    return path


def identity(entry: dict) -> tuple:
    return (entry["kind"], entry["name"], entry["relative_path"], entry["blocker"])


class UnresolvedDependencyCarryTests(unittest.TestCase):
    """Unresolved preflight entries reappear in the final build report."""

    def assert_carried_and_absent(
        self, preflight: dict, final: dict, output_app: Path
    ) -> None:
        self.assertEqual(final["totals"], preflight["totals"])
        self.assertEqual(final["blockers"], preflight["blockers"])
        self.assertEqual(
            [identity(entry) for entry in final["entries"]],
            [identity(entry) for entry in preflight["entries"]],
        )
        self.assertTrue(final["entries"], "an unresolved fixture is required")
        verification = final["output_verification"]
        self.assertTrue(verification["checked"])
        self.assertEqual(verification["output_app"], str(output_app.resolve()))
        self.assertEqual(verification["present"], [])
        self.assertTrue(verification["all_absent"])
        for entry in final["entries"]:
            self.assertEqual(entry["resolution"], "unresolved")
            self.assertEqual(entry["disposition"], "recorded_not_copied")
            self.assertFalse(entry["copied"])
            self.assertTrue(Path(entry["output_path"]).is_absolute())
            self.assertFalse(entry["present_in_output"])
            self.assertFalse(Path(entry["output_path"]).exists())
            self.assertFalse(Path(entry["output_path"]).is_symlink())

    def test_real_dsh_unresolved_sidecar_is_carried_and_absent(self) -> None:
        preflight_payload = plan(str(ARM64_APP))
        preflight = preflight_payload["unresolved_dependencies"]
        self.assertEqual(preflight["totals"]["unresolved"], 1)
        self.assertEqual(
            [identity(entry) for entry in preflight["entries"]],
            [
                (
                    "sidecar",
                    "dsoffice",
                    "Contents/Resources/app.asar.unpacked/dsh/node_modules/"
                    "@deepseek-ai/libreoffice-kit-darwin-arm64/bin/dsoffice",
                    "sidecar_counterpart_missing",
                )
            ],
        )
        self.assertFalse(preflight["output_verification"]["checked"])
        self.assertFalse(preflight["entries"][0]["copied"])

        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, payload["build"]["blockers"])
            self.assert_carried_and_absent(
                preflight, payload["unresolved_dependencies"], out
            )
            stage_unresolved = payload["native_dependencies"]["unresolved"]
            self.assertEqual(
                [entry["name"] for entry in stage_unresolved], ["dsoffice"]
            )
            self.assertFalse(stage_unresolved[0]["copied"])

    def test_synthetic_unresolved_native_addon_is_carried_and_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.unresolved",
                "1.0.0",
                MACHO_ARM64,
                MACHO_ARM64,
                MACHO_ARM64,
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app",
                "com.example.unresolved",
                "1.0.0",
                MACHO_X86_64,
                MACHO_X86_64,
                MACHO_X86_64,
            )
            unpacked = source / "Contents" / "Resources" / "app.asar.unpacked"
            (unpacked / "native").mkdir(parents=True)
            (unpacked / "native" / "orphan.node").write_bytes(MACHO_ARM64)

            preflight_payload = plan(str(source), "--runtime", str(runtime))
            preflight = preflight_payload["unresolved_dependencies"]
            self.assertEqual(preflight["totals"]["unresolved"], 1)
            self.assertEqual(preflight["entries"][0]["name"], "orphan.node")
            self.assertEqual(
                preflight["entries"][0]["blocker"],
                "native_addon_counterpart_missing",
            )

            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["build"]["blockers"])
            self.assert_carried_and_absent(
                preflight, payload["unresolved_dependencies"], out
            )
            orphan = (
                out / "Contents" / "Resources" / "app.asar.unpacked"
                / "native" / "orphan.node"
            )
            self.assertFalse(orphan.exists())


if __name__ == "__main__":
    unittest.main()
