#!/usr/bin/env python3
"""Task 3.4 helper entitlement tests.

Coverage uses the real DSH arm64/x64 bundles plus synthetic helper apps whose
entitlements are supplied by a fake codesign shim. The shim only answers the
read-only entitlement query used by the CLI; it never signs or mutates files.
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
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"
INCOMPATIBLE_BLOCKER = "helper_entitlements_incompatible"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"

FAKE_CODESIGN = r"""#!/usr/bin/env python3
import json
import os
import plistlib
import sys

target = sys.argv[-1]
mapping = json.loads(os.environ.get("FAKE_CODESIGN_ENTITLEMENTS", "{}"))
matches = [(key, value) for key, value in mapping.items() if key in target]
if not matches:
    sys.stderr.write("no fake entitlements for " + target + "\n")
    raise SystemExit(1)
_key, value = max(matches, key=lambda item: len(item[0]))
sys.stdout.buffer.write(plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True))
"""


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
    header = json.dumps({"files": {"package.json": {"size": len(payload), "offset": "0"}}}).encode("utf-8")
    header_size = len(header) + 8
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)


def write_bundle(
    path: Path,
    bundle_id: str,
    version: str,
    arch: bytes,
    helpers: tuple[tuple[str, str, str, int], ...],
) -> Path:
    contents = path / "Contents"
    resources = contents / "Resources"
    framework_root = contents / "Frameworks" / FRAMEWORK
    framework = framework_root / "Versions" / "A"
    macos = contents / "MacOS"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    macos.mkdir(parents=True)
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
    executable = macos / path.stem
    executable.write_bytes(arch)
    executable.chmod(0o755)
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    framework_binary = framework / FRAMEWORK[: -len(".framework")]
    framework_binary.write_bytes(arch + b"Electron/44.7.0 Chrome/152.0.7977.130")
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    for name, helper_executable, helper_id, fmt in helpers:
        helper = framework_root.parent / f"{name}.app"
        helper_macos = helper / "Contents" / "MacOS"
        helper_macos.mkdir(parents=True)
        binary = helper_macos / helper_executable
        binary.write_bytes(arch)
        binary.chmod(0o755)
        with (helper / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": helper_id,
                    "CFBundleName": name,
                    "CFBundleDisplayName": name,
                    "CFBundleExecutable": helper_executable,
                    "CFBundleShortVersionString": version,
                    "CFBundleVersion": version,
                },
                handle,
                fmt=fmt,
            )
    return path


def fixture(
    root: Path,
    source_entitlements: dict,
    runtime_entitlements: dict,
) -> tuple[Path, Path, Path, dict[str, dict]]:
    bundle_id = "com.example.entitlements"
    source_helpers = (
        ("Source Helper", "Source Helper", f"{bundle_id}.helper", plistlib.FMT_XML),
        ("Source Helper (GPU)", "Source Helper GPU", f"{bundle_id}.helper.GPU", plistlib.FMT_BINARY),
    )
    runtime_helpers = (
        ("Runtime Helper", "Runtime Helper", "com.legacy.runtime.helper", plistlib.FMT_XML),
        ("Runtime Helper (GPU)", "Runtime Helper GPU", "com.legacy.runtime.helper.GPU", plistlib.FMT_BINARY),
    )
    source = write_bundle(root / "source" / "Source.app", bundle_id, "1.0.0", MACHO_ARM64, source_helpers)
    runtime = write_bundle(root / "runtime" / "Runtime.app", bundle_id, "2.0.0", MACHO_X86_64, runtime_helpers)
    out = root / "out" / "Output.app"
    mapping: dict[str, dict] = {}
    for name, _executable, _bundle_id, _fmt in source_helpers:
        mapping[str(source / "Contents" / "Frameworks" / f"{name}.app")] = source_entitlements
        mapping[str(out / "Contents" / "Frameworks" / f"{name}.app")] = runtime_entitlements
    for name, _executable, _bundle_id, _fmt in runtime_helpers:
        mapping[str(runtime / "Contents" / "Frameworks" / f"{name}.app")] = runtime_entitlements
    return source, runtime, out, mapping


def fake_codesign_env(root: Path, mapping: dict[str, dict]) -> dict[str, str]:
    fake_dir = root / "fakebin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    script = fake_dir / "codesign"
    script.write_text(FAKE_CODESIGN, encoding="utf-8")
    script.chmod(0o755)
    return {
        "PATH": str(fake_dir) + os.pathsep + os.environ.get("PATH", ""),
        "FAKE_CODESIGN_ENTITLEMENTS": json.dumps(mapping),
    }


def real_entitlements(helper: Path) -> dict:
    result = subprocess.run(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(helper)],
        capture_output=True,
        check=True,
    )
    return plistlib.loads(result.stdout)


class RealDshEntitlementTests(unittest.TestCase):
    def test_real_dsh_source_entitlements_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            code, payload, stderr = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, stderr)
            stage = payload["entitlements"]
            self.assertTrue(stage["performed"], stage)
            self.assertTrue(stage["codesign_available"], stage)
            self.assertEqual(stage["blockers"], [])
            self.assertEqual(stage["incompatible"], [])
            self.assertEqual(len(stage["helpers"]), 4)
            self.assertEqual(len(stage["preserved"]), 4)
            self.assertNotIn(INCOMPATIBLE_BLOCKER, payload["blockers"])
            source_helpers = {
                path.name: path
                for path in sorted((ARM64_APP / "Contents" / "Frameworks").glob("*.app"))
            }
            self.assertEqual({entry["helper"] for entry in stage["preserved"]}, set(source_helpers))
            for entry in stage["preserved"]:
                expected = real_entitlements(source_helpers[entry["helper"]])
                path = Path(entry["path"])
                if not path.is_file():
                    candidates = list((out / "Contents" / "repack-entitlements").glob("*.plist"))
                    path = next(
                        (candidate for candidate in candidates if plistlib.loads(candidate.read_bytes()) == expected),
                        path,
                    )
                self.assertTrue(path.is_file(), path)
                self.assertEqual(plistlib.loads(path.read_bytes()), expected)


class SyntheticEntitlementTests(unittest.TestCase):
    def test_source_only_entitlements_are_preserved_without_a_blocker(self) -> None:
        jit = "com.apple.security.cs.allow-jit"
        source_only = "com.example.source-only"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(
                root, {jit: True, source_only: True}, {jit: True}
            )
            env = fake_codesign_env(root, mapping)
            code, payload, stderr = build(str(source), "--runtime", str(runtime), "--out", str(out), extra_env=env)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(payload["blockers"], [])
            stage = payload["entitlements"]
            self.assertTrue(stage["performed"], stage)
            self.assertTrue(stage["codesign_available"], stage)
            self.assertEqual(len(stage["preserved"]), 2)
            for entry in stage["preserved"]:
                self.assertEqual(plistlib.loads(Path(entry["path"]).read_bytes()), {jit: True, source_only: True})
            for change in payload["entitlement_changes"]:
                self.assertTrue(change["compatible"], change)
                self.assertEqual(change["removed"], [source_only])
                self.assertTrue(change["preservable"])
                self.assertIsNone(change["blocker"])

    def test_runtime_only_entitlement_is_recorded_as_a_blocker(self) -> None:
        jit = "com.apple.security.cs.allow-jit"
        runtime_only = "com.example.runtime-only"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(
                root, {jit: True}, {jit: True, runtime_only: True}
            )
            env = fake_codesign_env(root, mapping)
            code, payload, stderr = build(str(source), "--runtime", str(runtime), "--out", str(out), extra_env=env)
            self.assertEqual(code, 0, stderr)
            self.assertIn(INCOMPATIBLE_BLOCKER, payload["blockers"])
            self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
            self.assertFalse(payload["gate"]["launch_ready"])
            stage = payload["entitlements"]
            self.assertEqual(stage["blockers"], [])
            self.assertEqual({entry["role"] for entry in stage["incompatible"]}, {"gpu", "helper"})
            for entry in stage["incompatible"]:
                self.assertEqual(entry["keys"], [runtime_only])
            self.assertEqual(stage["preserved"], [])
            for change in payload["entitlement_changes"]:
                self.assertEqual(change["added"], [runtime_only])
                self.assertEqual(change["blocker"], INCOMPATIBLE_BLOCKER)

    def test_codesign_unavailable_is_recorded_as_evidence_gap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, _mapping = fixture(root, {"a": True}, {"a": True})
            empty_bin = root / "emptybin"
            empty_bin.mkdir()
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out),
                extra_env={"PATH": str(empty_bin)},
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["entitlements"]
            self.assertTrue(stage["performed"], stage)
            self.assertFalse(stage["codesign_available"], stage)
            self.assertIn("codesign_entitlements_unavailable", stage["notes"])
            self.assertEqual(stage["preserved"], [])
            self.assertEqual(stage["blockers"], [])
            for entry in stage["helpers"]:
                self.assertFalse(entry["comparable"])
                self.assertFalse(entry["compatible"])
                self.assertIsNone(entry["source_entitlements"])
                self.assertIsNone(entry["runtime_entitlements"])
            self.assertNotIn(INCOMPATIBLE_BLOCKER, payload["blockers"])


if __name__ == "__main__":
    unittest.main()
