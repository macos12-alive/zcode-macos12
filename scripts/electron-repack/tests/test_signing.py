#!/usr/bin/env python3
"""Task 3.6 output signing tests.

Synthetic bundles use a fake codesign shim that records subprocess calls, so
signing order and verification commands can be asserted without changing any
real bundle. One real DSH build uses the host codesign against a temporary
output and checks that the arm64/x64 source bundles stay untouched.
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
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"

FAKE_CODESIGN = '''#!/usr/bin/env python3
import json
import os
import plistlib
import sys

argv = sys.argv[1:]
log = os.environ.get("FAKE_CODESIGN_LOG")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(argv) + "\\n")
if "--verify" in argv:
    raise SystemExit(1 if os.environ.get("FAKE_CODESIGN_VERIFY_FAIL") else 0)
if "-d" in argv and "--entitlements" in argv:
    target = argv[-1]
    mapping = json.loads(os.environ.get("FAKE_CODESIGN_ENTITLEMENTS", "{}"))
    matches = [(key, value) for key, value in mapping.items() if key in target]
    if not matches:
        sys.stderr.write("no fake entitlements for " + target + "\\n")
        raise SystemExit(1)
    value = max(matches, key=lambda item: len(item[0]))[1]
    sys.stdout.buffer.write(plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True))
    raise SystemExit(0)
raise SystemExit(0)
'''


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
    helpers: tuple[tuple[str, str, str], ...],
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
    main = macos / path.stem
    main.write_bytes(arch)
    main.chmod(0o755)
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    framework_binary = framework / "Electron Framework"
    framework_binary.write_bytes(arch + b"Electron/44.7.0 Chrome/152.0.7977.130")
    framework_binary.chmod(0o755)
    (framework_root / "Versions" / "Current").symlink_to("A")
    for name, helper_executable, helper_id in helpers:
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
            )
    return path


def fixture(
    root: Path, source_entitlements: dict, runtime_entitlements: dict
) -> tuple[Path, Path, Path, dict[str, dict]]:
    bundle_id = "com.example.signing"
    source_helpers = (
        ("Source Helper", "Source Helper", f"{bundle_id}.helper"),
        ("Source Helper (GPU)", "Source Helper GPU", f"{bundle_id}.helper.GPU"),
    )
    runtime_helpers = (
        ("Runtime Helper", "Runtime Helper", "com.legacy.runtime.helper"),
        ("Runtime Helper (GPU)", "Runtime Helper GPU", "com.legacy.runtime.helper.GPU"),
    )
    source = write_bundle(root / "source" / "Source.app", bundle_id, "1.0.0", MACHO_ARM64, source_helpers)
    runtime = write_bundle(root / "runtime" / "Runtime.app", bundle_id, "2.0.0", MACHO_X86_64, runtime_helpers)
    out = root / "out" / "Output.app"
    mapping: dict[str, dict] = {}
    for helper in (source / "Contents" / "Frameworks").glob("*.app"):
        mapping[str(helper)] = source_entitlements
    for helper in (runtime / "Contents" / "Frameworks").glob("*.app"):
        mapping[str(helper)] = runtime_entitlements
    for name, _executable, _bundle_id in source_helpers:
        mapping[str(out / "Contents" / "Frameworks" / f"{name}.app")] = source_entitlements
    return source, runtime, out, mapping


def fake_codesign_env(
    root: Path,
    mapping: dict[str, dict],
    log: Path,
    verify_fail: bool = False,
) -> dict[str, str]:
    fake_dir = root / "fakebin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    script = fake_dir / "codesign"
    script.write_text(FAKE_CODESIGN, encoding="utf-8")
    script.chmod(0o755)
    env = {
        "PATH": str(fake_dir) + os.pathsep + os.environ.get("PATH", ""),
        "FAKE_CODESIGN_ENTITLEMENTS": json.dumps(mapping),
        "FAKE_CODESIGN_LOG": str(log),
    }
    if verify_fail:
        env["FAKE_CODESIGN_VERIFY_FAIL"] = "1"
    return env


def read_calls(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


class SyntheticSigningTests(unittest.TestCase):
    def test_nested_code_is_signed_before_outer_bundle_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(root, {"com.example.jit": True}, {"com.example.jit": True})
            log = root / "codesign.log"
            env = fake_codesign_env(root, mapping, log)
            code, payload, stderr = build(str(source), "--runtime", str(runtime), "--out", str(out), extra_env=env)
            self.assertEqual(code, 0, stderr)
            stage = payload["signing"]["output"]
            self.assertTrue(stage["performed"], stage)
            self.assertTrue(stage["applied"], stage)
            self.assertTrue(stage["codesign_available"], stage)
            self.assertEqual(stage["blockers"], [])
            verification = stage["verification"]
            self.assertEqual(verification["status"], "passed")
            self.assertTrue(verification["passed"])
            self.assertEqual(verification["command"], ["codesign", "--verify", "--deep", "--strict", str(out.resolve())])
            commands = [entry["command"] for entry in stage["sign_commands"]]
            self.assertTrue(commands)
            self.assertEqual(commands[-1], ["codesign", "--force", "--sign", "-", str(out.resolve())])
            kinds = [entry["kind"] for entry in stage["sign_commands"]]
            self.assertIn("framework_version", kinds)
            self.assertIn("framework", kinds)
            self.assertIn("nested_helper_app", kinds)
            self.assertIn("bundle_executable", kinds)
            self.assertLess(kinds.index("framework"), kinds.index("nested_helper_app"))
            self.assertLess(kinds.index("nested_helper_app"), kinds.index("bundle_executable"))
            self.assertLess(kinds.index("bundle_executable"), len(kinds) - 1)
            helper_commands = [
                entry for entry in stage["sign_commands"] if entry["kind"] == "nested_helper_app"
            ]
            self.assertEqual(len(helper_commands), 2)
            for entry in helper_commands:
                self.assertIn("--entitlements", entry["command"])
                self.assertTrue(Path(entry["command"][entry["command"].index("--entitlements") + 1]).is_file())
            calls = read_calls(log)
            last_sign = max(index for index, call in enumerate(calls) if call and call[0] == "--force")
            verify_calls = [call for call in calls if call and call[0] == "--verify"]
            self.assertEqual(verify_calls, [["--verify", "--deep", "--strict", str(out.resolve())]])
            self.assertLess(last_sign, calls.index(verify_calls[0]))

    def test_codesign_unavailable_is_an_evidence_gap(self) -> None:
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
            stage = payload["signing"]["output"]
            self.assertTrue(stage["performed"], stage)
            self.assertFalse(stage["applied"], stage)
            self.assertFalse(stage["codesign_available"], stage)
            self.assertEqual(stage["sign_commands"], [])
            self.assertEqual(stage["verification"]["status"], "unavailable")
            self.assertFalse(stage["verification"]["passed"])
            self.assertIn("codesign_signing_unavailable", stage["notes"])
            self.assertIn("codesign_verification_unavailable", stage["notes"])
            self.assertNotIn("verification passed", payload["message"])

    def test_verification_failure_blocks_the_build(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(root, {"a": True}, {"a": True})
            log = root / "codesign.log"
            env = fake_codesign_env(root, mapping, log, verify_fail=True)
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out), extra_env=env
            )
            self.assertEqual(code, 3, stderr)
            stage = payload["signing"]["output"]
            self.assertTrue(stage["applied"], stage)
            self.assertEqual(stage["verification"]["status"], "failed")
            self.assertIn("codesign_verification_failed", stage["blockers"])
            self.assertIn("codesign_verification_failed", payload["blockers"])
            self.assertIn("verification did not pass", payload["message"])

    def test_signing_none_skips_signing_and_verification_claims(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(root, {"a": True}, {"a": True})
            log = root / "codesign.log"
            env = fake_codesign_env(root, mapping, log)
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out),
                "--signing", "none", extra_env=env,
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["signing"]["output"]
            self.assertTrue(stage["disabled"])
            self.assertTrue(stage["performed"])
            self.assertFalse(stage["applied"])
            self.assertEqual(stage["sign_commands"], [])
            self.assertEqual(stage["verification"]["status"], "skipped")
            self.assertFalse(stage["verification"]["passed"])

    def test_identity_mode_uses_the_requested_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, runtime, out, mapping = fixture(root, {"a": True}, {"a": True})
            log = root / "codesign.log"
            env = fake_codesign_env(root, mapping, log)
            code, payload, stderr = build(
                str(source), "--runtime", str(runtime), "--out", str(out),
                "--signing", "identity:Repack Test", extra_env=env,
            )
            self.assertEqual(code, 0, stderr)
            stage = payload["signing"]["output"]
            self.assertTrue(stage["applied"], stage)
            self.assertTrue(stage["verification"]["passed"], stage)
            self.assertTrue(stage["sign_commands"])
            for entry in stage["sign_commands"]:
                self.assertEqual(entry["command"][3], "Repack Test")


class RealSigningTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("codesign"), "requires codesign")
    def test_real_dsh_output_is_signed_and_verified_without_touching_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            source_files = [
                ARM64_APP / "Contents" / "Info.plist",
                *sorted((ARM64_APP / "Contents" / "Frameworks").glob("*.app/Contents/Info.plist")),
            ]
            before = {
                str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in source_files
            }
            code, payload, stderr = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, stderr)
            stage = payload["signing"]["output"]
            self.assertTrue(stage["performed"], stage)
            self.assertTrue(stage["applied"], stage)
            self.assertTrue(stage["codesign_available"], stage)
            self.assertEqual(stage["verification"]["command"], ["codesign", "--verify", "--deep", "--strict", str(out.resolve())])
            self.assertEqual(stage["verification"]["status"], "passed", stage["verification"])
            self.assertEqual(stage["verification"]["returncode"], 0, stage["verification"])
            self.assertIn("nested_code_signed_before_outer_bundle", stage["notes"])
            verify = subprocess.run(
                ["codesign", "--verify", "--deep", "--strict", str(out.resolve())],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            after = {
                str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in source_files
            }
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
