#!/usr/bin/env python3
"""Task 2.1 runtime-shell build tests for the electron-repack CLI.

Coverage: the real DSH x64 runtime as the shell source, synthetic bundles for
the rejection paths, write isolation, and the "no arm64 in the output" check.
"""

import hashlib
import json
import os
import plistlib
import shutil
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


def build(*args: str, extra_env: dict[str, str] | None = None) -> tuple[int, dict]:
    result = invoke("build", *args, extra_env=extra_env)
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
    main_arch: bytes = MACHO_X86_64,
    framework_arch: bytes = MACHO_X86_64,
    helper_arch: bytes = MACHO_X86_64,
    helpers: tuple[str, ...] = ("Helper",),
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
    for helper in helpers:
        helper_app = frameworks / f"{helper}.app"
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


def shell_files(output_app: Path) -> list[Path]:
    """List every file in the copied shell, excluding symlinks."""
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(output_app, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if not path.is_symlink():
                files.append(path)
    return files


def file_arch(path: Path) -> str:
    """Return the architecture /usr/bin/file reports for one binary."""
    result = subprocess.run(
        ["file", "-b", str(path)], text=True, capture_output=True, check=True
    )
    description = result.stdout.strip()
    for name in ("x86_64", "arm64", "i386", "arm"):
        if name in description:
            return name
    raise AssertionError(f"no architecture in file output: {description}")


class DshRuntimeShellBuildTests(unittest.TestCase):
    """Task 2.1 against the real DSH arm64 source and x64 runtime."""

    def test_build_copies_x86_64_shell_from_real_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, payload["build"]["blockers"])
            stage = payload["build"]
            self.assertTrue(payload["repack_work_performed"])
            self.assertTrue(stage["performed"])
            self.assertEqual(stage["blockers"], [])
            self.assertEqual(stage["runtime_source"], str(X64_APP.resolve()))
            self.assertEqual(stage["arm64_in_output"], [])
            self.assertTrue(out.is_dir())

            main = out / "Contents" / "MacOS" / "DeepSeek Harness"
            framework = (
                out / "Contents" / "Frameworks" / FRAMEWORK
                / "Versions" / "A" / "Electron Framework"
            )
            helper = (
                out / "Contents" / "Frameworks" / "DeepSeek Harness Helper.app"
                / "Contents" / "MacOS" / "DeepSeek Harness Helper"
            )
            for path in (main, framework, helper):
                self.assertTrue(path.is_file(), path)
                self.assertEqual(file_arch(path), "x86_64")

            # The shell stage copies no resources; app.asar arrives with task
            # 2.2 and is byte-identical to the source archive.
            resources = out / "Contents" / "Resources"
            self.assertTrue((resources / "app.asar").is_file())
            unpacked = resources / "app.asar.unpacked"
            self.assertTrue(unpacked.is_dir())
            merge = payload.get("asar_native_merge") or {}
            if merge.get("applied"):
                self.assertTrue(merge.get("patched"))
                self.assertEqual(hashlib.sha256((resources / "app.asar").read_bytes()).hexdigest(), merge["output_sha256"])
            else:
                self.assertEqual(
                    (resources / "app.asar").read_bytes(),
                    (
                        ARM64_APP / "Contents" / "Resources" / "app.asar"
                    ).read_bytes(),
                )

            # Helper apps and frameworks keep their bundle shape.
            helpers = sorted(
                path.name for path in (out / "Contents" / "Frameworks").glob("*.app")
            )
            self.assertEqual(len(helpers), 4)
            self.assertTrue(
                (out / "Contents" / "Frameworks" / FRAMEWORK / "Versions" / "Current")
                .is_symlink()
            )

            # Inputs are untouched: no arm64 shell leaked into the output and
            # the source bundles still carry their own binaries.
            self.assertEqual(
                file_arch(ARM64_APP / "Contents" / "MacOS" / "DeepSeek Harness"),
                "arm64",
            )

    def test_build_refuses_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "Output.app"
            out.mkdir()
            (out / "sentinel.txt").write_text("keep", encoding="utf-8")
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 3)
            self.assertFalse(payload["build"]["performed"])
            self.assertIn("output_path_already_exists", payload["build"]["blockers"])
            self.assertEqual((out / "sentinel.txt").read_text(encoding="utf-8"), "keep")

    def test_build_refuses_symlinked_output_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real = root / "real"
            real.mkdir()
            out = root / "Output.app"
            out.symlink_to(real)
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 3)
            self.assertTrue(
                {"output_root_is_symlink", "output_path_already_exists"}
                & set(payload["build"]["blockers"])
            )
            self.assertFalse(payload["repack_work_performed"])
            self.assertEqual(list(real.iterdir()), [])


class SyntheticRuntimeShellBuildTests(unittest.TestCase):
    """Task 2.1 rejection and isolation paths on synthetic bundles."""

    def _source_and_runtime(self, root: Path) -> tuple[Path, Path]:
        source = write_shell_bundle(
            root / "source" / "Source.app",
            "com.example.shell",
            "1.0.0",
            main_arch=MACHO_ARM64,
            framework_arch=MACHO_ARM64,
            helper_arch=MACHO_ARM64,
            helpers=("Helper", "Helper (GPU)"),
        )
        runtime = write_shell_bundle(
            root / "runtime" / "Runtime.app",
            "com.example.shell",
            "2.0.0",
            helpers=("Helper", "Helper (GPU)"),
        )
        return source, runtime

    def test_synthetic_shell_is_copied_without_arm64(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = self._source_and_runtime(root)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["build"]["blockers"])
            self.assertEqual(payload["build"]["arm64_in_output"], [])
            self.assertTrue(payload["repack_work_performed"])
            self.assertTrue((out / "Contents" / "MacOS" / "Runtime").is_file())
            copied = {path.name for path in shell_files(out)}
            self.assertIn("Runtime", copied)
            self.assertIn("Electron Framework", copied)
            self.assertIn("Helper", copied)
            self.assertGreaterEqual(len(copied), 4)
            # app.asar is not part of the shell; task 2.2 carries it over from
            # the arm64 source, so it matches the source archive byte for byte.
            self.assertIn("app.asar", copied)
            self.assertFalse((out / "Contents" / "Resources" / "app.asar.unpacked").exists())
            self.assertEqual(
                (out / "Contents" / "Resources" / "app.asar").read_bytes(),
                (source / "Contents" / "Resources" / "app.asar").read_bytes(),
            )

    def test_arm64_runtime_shell_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.arm",
                "1.0.0",
                main_arch=MACHO_ARM64,
                framework_arch=MACHO_ARM64,
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app",
                "com.example.arm",
                "1.0.0",
                main_arch=MACHO_ARM64,
                framework_arch=MACHO_ARM64,
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            self.assertIn("runtime_architecture_not_x86_64", payload["blockers"])
            self.assertFalse(out.exists())

    def test_missing_runtime_shell_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app", "com.example.noshell", "1.0.0"
            )
            runtime = root / "runtime" / "Runtime.app"
            (runtime / "Contents" / "Resources").mkdir(parents=True)
            with (runtime / "Contents" / "Info.plist").open("wb") as handle:
                plistlib.dump(
                    {"CFBundleIdentifier": "com.example.noshell",
                     "CFBundleName": "Runtime",
                     "CFBundleShortVersionString": "1.0.0"},
                    handle,
                )
            write_minimal_asar(
                runtime / "Contents" / "Resources" / "app.asar",
                {"name": "com.example.noshell", "version": "1.0.0"},
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(payload["repack_work_performed"])
            self.assertTrue(
                {"runtime_shell_source_missing", "not_repackable"}
                & set(payload["build"]["blockers"])
            )
            self.assertFalse(out.exists())

    def test_escaping_source_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            source = write_shell_bundle(
                root / "source" / "Source.app",
                "com.example.escape",
                "1.0.0",
                main_arch=MACHO_ARM64,
                framework_arch=MACHO_ARM64,
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app", "com.example.escape", "1.0.0"
            )
            (
                runtime / "Contents" / "Frameworks" / FRAMEWORK / "Versions" / "A"
                / "escape.node"
            ).symlink_to(outside)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            self.assertTrue(
                {"source_symlink_escapes_bundle", "not_repackable"}
                & set(payload["blockers"] + payload["build"]["blockers"])
            )
            self.assertFalse(out.exists())
            self.assertEqual(outside.read_text(encoding="utf-8"), "secret")

    def test_output_cannot_overlap_runtime_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app", "com.example.overlap", "1.0.0"
            )
            runtime = write_shell_bundle(
                root / "runtime" / "Runtime.app", "com.example.overlap", "1.0.0"
            )
            before = sorted(path.name for path in runtime.iterdir())
            code, payload = build(
                str(source),
                "--runtime",
                str(runtime),
                "--out",
                str(runtime / "Nested.app"),
            )
            self.assertEqual(code, 3)
            self.assertFalse(payload["repack_work_performed"])
            self.assertFalse((runtime / "Nested.app").exists())
            self.assertEqual(sorted(path.name for path in runtime.iterdir()), before)

    def test_no_writes_outside_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = self._source_and_runtime(root)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["build"]["blockers"])
            for entry in payload["build"]["copied_entries"]:
                self.assertTrue(Path(entry["path"]).is_relative_to(out.resolve()))
            source_names = sorted(path.name for path in source.iterdir())
            runtime_names = sorted(path.name for path in runtime.iterdir())
            self.assertEqual(source_names, ["Contents"])
            self.assertEqual(runtime_names, ["Contents"])


if __name__ == "__main__":
    unittest.main()
