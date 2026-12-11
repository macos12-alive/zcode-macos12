#!/usr/bin/env python3
"""Task 2.2 app-resource copy tests for the electron-repack CLI.

Coverage: byte-identical app.asar carry-over with SHA256 verification, the
architecture-neutral subset of app.asar.unpacked (including safe symlinks),
the architecture-specific skip that task 2.3 owns, and the rejection paths.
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
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[3]
CLI = REPO_ROOT / "scripts" / "electron-repack" / "electron-repack"
SCRIPT_DIR = REPO_ROOT / "scripts" / "electron-repack"
ARM64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"
X64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "x64" / "DeepSeek Harness.app"
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
FRAMEWORK = "Electron Framework.framework"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import electron_repack  # noqa: E402  (path set above)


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


def build(*args: str) -> tuple[int, dict]:
    result = invoke("build", *args)
    if not result.stdout.strip():
        raise AssertionError(f"build produced no JSON: {result.stderr}")
    return result.returncode, json.loads(result.stdout)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
    helper_macos = helper / "Contents" / "MacOS"
    (helper / "Contents").mkdir(parents=True)
    helper_macos.mkdir()
    (helper_macos / "Helper").write_bytes(helper_arch)
    (helper_macos / "Helper").chmod(0o755)
    with (helper / "Contents" / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {"CFBundleIdentifier": f"{bundle_id}.helper", "CFBundleExecutable": "Helper"},
            handle,
        )
    return path


def unpacked_root(app: Path) -> Path:
    return app / "Contents" / "Resources" / "app.asar.unpacked"


def files_below(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(
        path for path in root.rglob("*") if path.is_file() and not path.is_symlink()
    )


class RealDshAppResourceTests(unittest.TestCase):
    """Task 2.2 against the real DSH arm64 source and x64 runtime."""

    def test_app_asar_native_metadata_is_merged_and_neutral_unpacked_copied(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, payload["build"]["blockers"])
            stage = payload["app_resources"]
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["blockers"], [])

            source_asar = ARM64_APP / "Contents" / "Resources" / "app.asar"
            runtime_asar = X64_APP / "Contents" / "Resources" / "app.asar"
            output_asar = out / "Contents" / "Resources" / "app.asar"
            self.assertTrue(output_asar.is_file())

            # Task 2.2/4.4: the source and runtime app.asar differ in native
            # package metadata, so the output is a repacked merge, not a copy.
            merge = stage["asar_native_merge"]
            self.assertTrue(merge["patched"], merge)
            self.assertTrue(merge["applied"], merge)
            self.assertIn(
                "dsh/node_modules/node-addon-require-builtin-darwin-x64",
                merge["copied_package_roots"],
            )
            self.assertIsInstance(merge["cache_hit"], bool)
            self.assertEqual(merge["source_sha256"], sha256_file(source_asar))
            self.assertEqual(merge["runtime_sha256"], sha256_file(runtime_asar))
            self.assertEqual(merge["output_sha256"], sha256_file(output_asar))
            self.assertNotEqual(merge["output_sha256"], merge["source_sha256"])
            self.assertNotEqual(merge["output_sha256"], merge["runtime_sha256"])

            evidence = stage["app_asar"]
            self.assertTrue(evidence["verified"])
            self.assertTrue(evidence["native_merge_applied"])
            self.assertEqual(evidence["source_sha256"], sha256_file(source_asar))
            self.assertEqual(evidence["output_sha256"], sha256_file(output_asar))

            # The merged archive carries the x64 native package metadata while
            # keeping the arm64 source package and ordinary app files.
            files, _data_start = electron_repack._asar_read_directory(output_asar)
            paths = {
                "/".join(path)
                for path, _node in electron_repack._asar_iter_leaves(files)
            }
            self.assertIn(
                "dsh/node_modules/node-addon-require-builtin-darwin-x64/package.json",
                paths,
            )
            self.assertIn(
                "dsh/node_modules/node-addon-require-builtin-darwin-arm64/package.json",
                paths,
            )
            self.assertIn("dsh/package.json", paths)

            classification = payload["source_metadata"]["unpacked_classification"]
            neutral_count = classification["neutral"]["count"]
            unpacked = stage["app_asar_unpacked"]
            self.assertTrue(unpacked["present"])
            self.assertEqual(unpacked["copied"], neutral_count)
            self.assertGreaterEqual(len(files_below(unpacked_root(out))), neutral_count)
            self.assertEqual(
                len(unpacked["skipped_architecture_specific"]),
                classification["totals"]["architecture_specific"],
            )
            sidecar = classification["sidecars"][0]["relative_path"]
            self.assertFalse((out / sidecar).exists(), sidecar)

            # Inputs are untouched: the source and runtime archives keep their
            # own bytes and neither is used as the output archive.
            self.assertEqual(sha256_file(source_asar), merge["source_sha256"])
            self.assertEqual(sha256_file(runtime_asar), merge["runtime_sha256"])


class SyntheticAppResourceTests(unittest.TestCase):
    """Task 2.2 selection, symlink, and rejection paths on synthetic bundles."""

    def _source_and_runtime(self, root: Path) -> tuple[Path, Path]:
        source = write_shell_bundle(
            root / "source" / "Source.app",
            "com.example.resources",
            "1.0.0",
            main_arch=MACHO_ARM64,
            framework_arch=MACHO_ARM64,
            helper_arch=MACHO_ARM64,
        )
        runtime = write_shell_bundle(
            root / "runtime" / "Runtime.app", "com.example.resources", "2.0.0"
        )
        return source, runtime

    def _populate_unpacked(self, source: Path, escaping: Path | None = None) -> Path:
        unpacked = unpacked_root(source)
        (unpacked / "lib").mkdir(parents=True)
        (unpacked / "lib" / "data.json").write_text("{\"ok\": true}", encoding="utf-8")
        (unpacked / "lib" / "icon.png").write_bytes(PNG)
        (unpacked / "native").mkdir()
        (unpacked / "native" / "addon.node").write_bytes(MACHO_ARM64)
        (unpacked / "native" / "sidecar").write_bytes(MACHO_ARM64)
        (unpacked / "native" / "sidecar").chmod(0o755)
        (unpacked / "lib" / "data-link.json").symlink_to("data.json")
        (unpacked / "lib" / "absolute-link.json").symlink_to(
            str(unpacked / "lib" / "data.json")
        )
        if escaping is not None:
            (unpacked / "lib" / "escape.json").symlink_to(escaping)
        return unpacked

    def test_neutral_entries_and_symlinks_are_copied_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = self._source_and_runtime(root)
            self._populate_unpacked(source)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["build"]["blockers"])
            stage = payload["app_resources"]
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["blockers"], [])
            unpacked = stage["app_asar_unpacked"]
            self.assertEqual(unpacked["entries"], 6)
            self.assertEqual(unpacked["copied"], 4)
            self.assertEqual(unpacked["files"], 2)
            self.assertEqual(unpacked["symlinks"], 2)

            output_root = unpacked_root(out)
            self.assertEqual(
                (output_root / "lib" / "data.json").read_text(encoding="utf-8"),
                "{\"ok\": true}",
            )
            self.assertEqual(
                (output_root / "lib" / "icon.png").read_bytes(), PNG
            )
            relative_link = output_root / "lib" / "data-link.json"
            self.assertTrue(relative_link.is_symlink())
            self.assertEqual(os.readlink(relative_link), "data.json")
            self.assertEqual(
                relative_link.resolve(), (output_root / "lib" / "data.json").resolve()
            )
            absolute_link = output_root / "lib" / "absolute-link.json"
            self.assertTrue(absolute_link.is_symlink())
            self.assertFalse(os.path.isabs(os.readlink(absolute_link)))
            self.assertTrue(absolute_link.resolve().is_relative_to(out.resolve()))

            for name in ("addon.node", "sidecar"):
                self.assertFalse((output_root / "native" / name).exists(), name)
            self.assertEqual(
                sorted(unpacked["skipped_architecture_specific"]),
                [
                    "Contents/Resources/app.asar.unpacked/native/addon.node",
                    "Contents/Resources/app.asar.unpacked/native/sidecar",
                ],
            )
            self.assertEqual(unpacked["skipped_blocked"], [])

            # app.asar is the source archive, byte for byte.
            source_asar = source / "Contents" / "Resources" / "app.asar"
            output_asar = out / "Contents" / "Resources" / "app.asar"
            self.assertEqual(sha256_file(source_asar), sha256_file(output_asar))

    def test_escaping_unpacked_symlink_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside.json"
            outside.write_text("secret", encoding="utf-8")
            source, runtime = self._source_and_runtime(root)
            self._populate_unpacked(source, escaping=outside)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            stage = payload["app_resources"]
            self.assertFalse(stage["performed"])
            self.assertIn("source_symlink_escapes_bundle", payload["blockers"])
            self.assertIn(
                "source_symlink_escapes_bundle", stage["blockers"]
            )
            self.assertFalse((out / "Contents" / "Resources").exists())
            self.assertEqual(outside.read_text(encoding="utf-8"), "secret")

    def test_missing_source_app_asar_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = self._source_and_runtime(root)
            asar = source / "Contents" / "Resources" / "app.asar"
            asar.unlink()
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            stage = payload["app_resources"]
            self.assertFalse(stage["performed"])
            self.assertIn("source_app_asar_missing", stage["blockers"])
            self.assertFalse(stage["app_asar"]["verified"])
            self.assertFalse((out / "Contents" / "Resources").exists())

    def test_absent_unpacked_tree_is_reported_without_copying(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime = self._source_and_runtime(root)
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["build"]["blockers"])
            stage = payload["app_resources"]
            self.assertTrue(stage["performed"])
            self.assertFalse(stage["app_asar_unpacked"]["present"])
            self.assertIn("app_asar_unpacked_absent", stage["notes"])
            self.assertFalse(unpacked_root(out).exists())


class AppResourceStageUnitTests(unittest.TestCase):
    """In-process checks of the overwrite guard and the hash verification."""

    def _stage(self, source: Path, out: Path) -> dict:
        return electron_repack.build_app_resources(
            mock.Mock(arm64_app=str(source)),
            {"performed": True, "output_app": str(out)},
        )

    def test_existing_output_resource_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app", "com.example.overwrite", "1.0.0"
            )
            out = root / "out" / "Output.app"
            destination = out / "Contents" / "Resources" / "app.asar"
            destination.parent.mkdir(parents=True)
            destination.write_text("keep", encoding="utf-8")
            stage = self._stage(source, out)
            self.assertFalse(stage["performed"])
            self.assertIn("resource_destination_exists", stage["blockers"])
            self.assertEqual(destination.read_text(encoding="utf-8"), "keep")

    def test_hash_mismatch_is_reported_and_the_copy_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_shell_bundle(
                root / "source" / "Source.app", "com.example.mismatch", "1.0.0"
            )
            out = root / "out" / "Output.app"
            original = electron_repack.copy_resource_file

            def corrupting_copy(source_path: Path, destination: Path, output_root: Path):
                entry, blockers = original(source_path, destination, output_root)
                if not blockers:
                    destination.write_bytes(destination.read_bytes() + b"corrupt")
                return entry, blockers

            with mock.patch.object(
                electron_repack, "copy_resource_file", corrupting_copy
            ):
                stage = self._stage(source, out)
            self.assertFalse(stage["performed"])
            self.assertIn("app_asar_sha256_mismatch", stage["blockers"])
            self.assertFalse(stage["app_asar"]["verified"])
            self.assertFalse(
                (out / "Contents" / "Resources" / "app.asar").exists()
            )

            # The source archive is untouched by the failed stage.
            self.assertEqual(
                stage["app_asar"]["source_sha256"],
                sha256_file(source / "Contents" / "Resources" / "app.asar"),
            )


if __name__ == "__main__":
    unittest.main()
