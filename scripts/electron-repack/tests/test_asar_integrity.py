#!/usr/bin/env python3
"""Task 3.1 ElectronAsarIntegrity synchronization tests.

Coverage: Electron's ASAR header hash against the real DSH bundles, a real
build that copies the arm64 archive into the x64 runtime shell, synthetic
Info.plist fixtures for per-key synchronization, stale-hash removal, a
declared-hash mismatch that must not produce a launch-fatal plist, and an
existing output plist that is updated rather than replaced.
"""

import argparse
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
FRAMEWORK = "Electron Framework.framework"
APP_KEY = "Resources/app.asar"
DEFAULT_KEY = "Resources/default_app.asar"
OTHER_KEY = "Resources/other.asar"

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


def header_hash(path: Path) -> str:
    digest, _length, error = electron_repack.asar_header_sha256(path)
    if error is not None:
        raise AssertionError(error)
    return digest


def write_asar(path: Path, header: dict, payload: bytes = b"") -> str:
    """Write an ASAR prefix with the pickled lengths Electron reads."""
    raw_header = json.dumps(header).encode("utf-8")
    padded = raw_header + b"\x00" * ((-len(raw_header)) % 4)
    header_pickle = struct.pack("<II", 4 + len(padded), len(raw_header)) + padded
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(struct.pack("<II", 4, len(header_pickle)) + header_pickle + payload)
    return hashlib.sha256(raw_header).hexdigest()


def write_shell_bundle(path: Path, bundle_id: str, version: str, arch: bytes) -> Path:
    """Create a synthetic Electron-shaped bundle with a real shell and asar."""
    contents = path / "Contents"
    resources = contents / "Resources"
    frameworks = contents / "Frameworks"
    framework_root = frameworks / FRAMEWORK
    framework = framework_root / "Versions" / "A"
    macos = contents / "MacOS"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    macos.mkdir()
    payload = json.dumps({"name": bundle_id, "version": version}).encode("utf-8")
    header = {
        "files": {"package.json": {"size": len(payload), "offset": "0"}},
        "marker": path.stem,
    }
    write_asar(resources / "app.asar", header, payload)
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
    executable = macos / path.stem
    executable.write_bytes(arch)
    executable.chmod(0o755)
    (framework / FRAMEWORK[: -len(".framework")]).write_bytes(
        arch + b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    helper = frameworks / "Helper.app"
    helper_macos = helper / "Contents" / "MacOS"
    (helper / "Contents").mkdir(parents=True)
    helper_macos.mkdir()
    (helper_macos / "Helper").write_bytes(arch)
    (helper_macos / "Helper").chmod(0o755)
    with (helper / "Contents" / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {"CFBundleIdentifier": f"{bundle_id}.helper", "CFBundleExecutable": "Helper"},
            handle,
        )
    return path


def set_integrity(app: Path, entries: dict | None) -> None:
    path = app / "Contents" / "Info.plist"
    data = plistlib.loads(path.read_bytes())
    if entries is None:
        data.pop("ElectronAsarIntegrity", None)
    else:
        data["ElectronAsarIntegrity"] = entries
    with path.open("wb") as handle:
        plistlib.dump(data, handle)


def read_plist(app: Path) -> dict:
    return plistlib.loads((app / "Contents" / "Info.plist").read_bytes())


def entry(digest: str) -> dict:
    return {"algorithm": "SHA256", "hash": digest}


class AsarHeaderHashTests(unittest.TestCase):
    """The hash Electron validates is the ASAR header string, not the file."""

    def test_real_dsh_hashes_match_declared_integrity(self) -> None:
        for app in (ARM64_APP, X64_APP):
            with self.subTest(app=app):
                declared = read_plist(app)["ElectronAsarIntegrity"][APP_KEY]
                asar = app / "Contents" / "Resources" / "app.asar"
                self.assertEqual(header_hash(asar), declared["hash"])
                self.assertEqual(declared["algorithm"], "SHA256")
                default = app / "Contents" / "Resources" / "default_app.asar"
                self.assertEqual(
                    header_hash(default),
                    read_plist(app)["ElectronAsarIntegrity"][DEFAULT_KEY]["hash"],
                )
                # The whole-file hash is a different value: the header hash is
                # the one ElectronAsarIntegrity actually stores.
                self.assertNotEqual(sha256_file(asar), declared["hash"])

    def test_header_hash_is_independent_of_archive_body(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            asar = Path(temporary) / "app.asar"
            expected = write_asar(asar, {"files": {}}, b"body")
            self.assertEqual(header_hash(asar), expected)
            with asar.open("ab") as handle:
                handle.write(b"extra")
            self.assertEqual(header_hash(asar), expected)
            self.assertNotEqual(sha256_file(asar), expected)


class RealDshIntegrityTests(unittest.TestCase):
    """Task 3.1 against the real DSH arm64 source and x64 runtime."""

    def test_real_build_recomputes_app_asar_entry_after_native_merge(self) -> None:
        source_integrity = read_plist(ARM64_APP)["ElectronAsarIntegrity"]
        runtime_integrity = read_plist(X64_APP)["ElectronAsarIntegrity"]
        source_asar = ARM64_APP / "Contents" / "Resources" / "app.asar"
        source_sha256 = sha256_file(source_asar)

        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, payload["blockers"])
            stage = payload["integrity"]
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["blockers"], [])

            output_asar = out / "Contents" / "Resources" / "app.asar"
            output_hash = header_hash(output_asar)
            written = read_plist(out)
            written_integrity = written["ElectronAsarIntegrity"]
            # Task 2.2/4.4 repacked app.asar with the x64 native package
            # metadata, so the app.asar integrity entry is recomputed from the
            # output archive header rather than carried from the arm64 source.
            self.assertEqual(
                written_integrity[APP_KEY], entry(output_hash)
            )
            self.assertNotEqual(
                written_integrity[APP_KEY], source_integrity[APP_KEY]
            )
            self.assertEqual(
                written_integrity[DEFAULT_KEY], runtime_integrity[DEFAULT_KEY]
            )
            self.assertEqual(
                written["CFBundleIdentifier"],
                read_plist(X64_APP)["CFBundleIdentifier"],
            )

            evidence = stage["app_asar"]
            self.assertTrue(evidence["match"])
            self.assertTrue(evidence["recomputed"])
            self.assertTrue(evidence["native_merge_applied"])
            self.assertFalse(evidence["bytes_unchanged"])
            self.assertEqual(evidence["declared_hash"], output_hash)
            self.assertEqual(evidence["output_header_hash"], output_hash)
            self.assertNotEqual(evidence["output_sha256"], source_sha256)
            self.assertEqual(
                sha256_file(output_asar), evidence["output_sha256"]
            )
            self.assertEqual(sha256_file(source_asar), source_sha256)
            self.assertTrue(stage["asar_mutated"])
            self.assertTrue(stage["info_plist"]["written"])
            self.assertTrue(stage["info_plist"]["roundtrip_verified"])
            self.assertTrue(stage["default_app_asar"]["preserved_from_runtime"])
            self.assertIn(
                "app_asar_integrity_recomputed_after_native_merge",
                payload["integrity"]["notes"],
            )


class SyntheticIntegrityTests(unittest.TestCase):
    """Synthetic Info.plist fixtures for selection and rejection paths."""

    def _bundles(self, root: Path) -> tuple[Path, Path, str, str]:
        source = write_shell_bundle(
            root / "source" / "Source.app", "com.example.integrity", "1.0.0", MACHO_ARM64
        )
        runtime = write_shell_bundle(
            root / "runtime" / "Runtime.app", "com.example.integrity", "2.0.0", MACHO_X86_64
        )
        source_hash = header_hash(source / "Contents" / "Resources" / "app.asar")
        runtime_hash = header_hash(runtime / "Contents" / "Resources" / "app.asar")
        return source, runtime, source_hash, runtime_hash

    def test_source_app_entry_and_runtime_default_entry_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, source_hash, runtime_hash = self._bundles(root)
            set_integrity(
                source,
                {APP_KEY: entry(source_hash), DEFAULT_KEY: entry("a" * 64)},
            )
            set_integrity(
                runtime,
                {
                    APP_KEY: entry(runtime_hash),
                    DEFAULT_KEY: entry("d" * 64),
                    OTHER_KEY: entry("e" * 64),
                },
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["blockers"])
            stage = payload["integrity"]
            self.assertTrue(stage["performed"], stage)
            written = read_plist(out)["ElectronAsarIntegrity"]
            self.assertEqual(written, {
                APP_KEY: entry(source_hash),
                DEFAULT_KEY: entry("d" * 64),
                OTHER_KEY: entry("e" * 64),
            })
            self.assertEqual(stage["other_entries"], {OTHER_KEY: entry("e" * 64)})
            self.assertTrue(stage["default_app_asar"]["preserved_from_runtime"])
            self.assertTrue(stage["app_asar"]["match"])
            self.assertEqual(stage["info_plist"]["base"], "x64_runtime_info_plist")

    def test_missing_source_entry_removes_stale_runtime_app_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, source_hash, runtime_hash = self._bundles(root)
            set_integrity(source, {DEFAULT_KEY: entry("a" * 64)})
            set_integrity(
                runtime,
                {APP_KEY: entry(runtime_hash), DEFAULT_KEY: entry("d" * 64)},
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["blockers"])
            stage = payload["integrity"]
            self.assertTrue(stage["performed"], stage)
            written = read_plist(out)["ElectronAsarIntegrity"]
            self.assertNotIn(APP_KEY, written)
            self.assertEqual(written[DEFAULT_KEY], entry("d" * 64))
            self.assertIn(
                "source_integrity_app_asar_entry_absent", stage["notes"]
            )
            self.assertIn(
                "output_app_asar_integrity_entry_removed_without_source_metadata",
                stage["notes"],
            )

    def test_declared_hash_mismatch_blocks_without_writing_plist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, _source_hash, runtime_hash = self._bundles(root)
            set_integrity(source, {APP_KEY: entry("0" * 64)})
            set_integrity(
                runtime,
                {APP_KEY: entry(runtime_hash), DEFAULT_KEY: entry("d" * 64)},
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 3)
            stage = payload["integrity"]
            self.assertFalse(stage["performed"])
            self.assertIn("app_asar_integrity_hash_mismatch", stage["blockers"])
            self.assertIn("app_asar_integrity_hash_mismatch", payload["blockers"])
            self.assertFalse((out / "Contents" / "Info.plist").exists())
            self.assertFalse(stage["app_asar"]["match"])
            self.assertEqual(stage["app_asar"]["declared_hash"], "0" * 64)
            self.assertNotEqual(
                stage["app_asar"]["output_header_hash"], "0" * 64
            )

    def test_existing_output_info_plist_is_updated_not_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, source_hash, runtime_hash = self._bundles(root)
            set_integrity(source, {APP_KEY: entry(source_hash)})
            set_integrity(
                runtime,
                {APP_KEY: entry(runtime_hash), DEFAULT_KEY: entry("d" * 64)},
            )
            out = root / "out" / "Output.app"
            plist_path = out / "Contents" / "Info.plist"
            plist_path.parent.mkdir(parents=True)
            with plist_path.open("wb") as handle:
                plistlib.dump(
                    {
                        "CFBundleIdentifier": "com.example.integrity",
                        "OutputOnlyMarker": "keep-me",
                        "ElectronAsarIntegrity": {APP_KEY: entry(runtime_hash)},
                    },
                    handle,
                )
            archive = out / "Contents" / "Resources" / "app.asar"
            archive.parent.mkdir(parents=True)
            archive.write_bytes(
                (source / "Contents" / "Resources" / "app.asar").read_bytes()
            )
            stage = electron_repack.build_asar_integrity(
                argparse.Namespace(),
                {"performed": True, "output_app": str(out)},
                {
                    "performed": True,
                    "app_asar": {"source_sha256": sha256_file(
                        source / "Contents" / "Resources" / "app.asar"
                    )},
                },
                source,
                runtime,
            )
            self.assertTrue(stage["performed"], stage)
            self.assertEqual(stage["info_plist"]["base"], "existing_output_info_plist")
            written = read_plist(out)
            self.assertEqual(written["OutputOnlyMarker"], "keep-me")
            self.assertEqual(written["ElectronAsarIntegrity"][APP_KEY], entry(source_hash))
            self.assertEqual(written["ElectronAsarIntegrity"][DEFAULT_KEY], entry("d" * 64))


if __name__ == "__main__":
    unittest.main()
