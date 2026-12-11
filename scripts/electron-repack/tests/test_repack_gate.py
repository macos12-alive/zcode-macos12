#!/usr/bin/env python3
"""Task 1.8 GO/NO-GO gate tests for the electron-repack CLI."""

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
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

spec = importlib.util.spec_from_file_location(
    "electron_repack",
    REPO_ROOT / "scripts" / "electron-repack" / "electron_repack.py",
)
electron_repack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(electron_repack)

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
MACHO_I386 = MACHO_MAGIC + struct.pack("<I", 7)

ENABLE = electron_repack.FUSE_STATE_ENABLE
DISABLE = electron_repack.FUSE_STATE_DISABLE
REMOVED = electron_repack.FUSE_STATE_REMOVED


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


def fuse_wire_bytes(states, version: int = 1) -> bytes:
    """Build a framework binary carrying an official sentinel fuse wire."""
    wire = bytes(states)
    return (
        MACHO_MAGIC
        + b"\x00" * 28
        + electron_repack.FUSE_SENTINEL
        + bytes([version, len(wire)])
        + wire
        + b"Electron/44.7.0 Chrome/152.0.7977.130"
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


def write_app(
    path: Path,
    bundle_id: str,
    version: str,
    electron_version: str | None = "44.7.0",
    framework_name: str = "Electron Framework",
    main_executable_arch: bytes | None = None,
    fuse_states: list[int] | None = None,
) -> Path:
    """Create a minimal bundle the CLI can inspect."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = (
        contents / "Frameworks" / f"{framework_name}.framework" / "Versions" / "A"
    )
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    plist = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleName": path.stem,
        "CFBundleShortVersionString": version,
    }
    if main_executable_arch is not None:
        plist["CFBundleExecutable"] = path.stem
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(plist, handle)
    write_minimal_asar(
        resources / "app.asar", {"name": bundle_id, "version": version}
    )
    if main_executable_arch is not None:
        macos = contents / "MacOS"
        macos.mkdir()
        (macos / path.stem).write_bytes(main_executable_arch)
    if electron_version is None:
        (framework / framework_name).write_bytes(b"no electron version string")
    elif fuse_states is None:
        (framework / framework_name).write_bytes(
            f"Electron/{electron_version} Chrome/152.0.7977.130".encode("utf-8")
        )
    else:
        (framework / framework_name).write_bytes(
            fuse_wire_bytes(fuse_states)
        )
    return path


class RepackGateDecisionUnitTests(unittest.TestCase):
    """Gate decisions independent of the CLI process."""

    def test_hard_blockers_produce_no_go(self) -> None:
        gate = electron_repack.evaluate_repackability_gate(
            ["runtime_bundle_id_mismatch"], []
        )
        self.assertEqual(gate["verdict"], "NOT_REPACKABLE")
        self.assertEqual(gate["status"], "NO-GO")
        self.assertFalse(gate["accepted"])
        self.assertFalse(gate["output_allowed"])
        self.assertFalse(gate["proceeds_past_preflight"])
        self.assertFalse(gate["launch_ready"])
        self.assertEqual(gate["non_launch_ready_reason"], "not_repackable")

    def test_soft_blockers_are_go_but_not_launch_ready(self) -> None:
        gate = electron_repack.evaluate_repackability_gate(
            [], ["sidecar_counterpart_missing"]
        )
        self.assertEqual(gate["verdict"], "REPACKABLE_WITH_BLOCKERS")
        self.assertEqual(gate["status"], "GO")
        self.assertTrue(gate["accepted"])
        self.assertTrue(gate["output_allowed"])
        self.assertFalse(gate["launch_ready"])
        self.assertEqual(
            gate["non_launch_ready_reason"], "unresolved_soft_blockers"
        )

    def test_clean_gate_is_launch_ready(self) -> None:
        gate = electron_repack.evaluate_repackability_gate([], [])
        self.assertEqual(gate["verdict"], "REPACKABLE")
        self.assertEqual(gate["status"], "GO")
        self.assertTrue(gate["output_allowed"])
        self.assertTrue(gate["launch_ready"])
        self.assertIsNone(gate["non_launch_ready_reason"])

    def test_enforce_gate_raises_for_no_go(self) -> None:
        gate = electron_repack.evaluate_repackability_gate(
            ["source_architecture_not_arm64"], []
        )
        with self.assertRaises(electron_repack.RepackGateBlocked) as context:
            electron_repack.enforce_repackability_gate(gate)
        self.assertEqual(
            context.exception.blockers, ["source_architecture_not_arm64"]
        )

    def test_enforce_gate_allows_soft_blockers(self) -> None:
        gate = electron_repack.evaluate_repackability_gate(
            [], ["native_addon_counterpart_missing"]
        )
        electron_repack.enforce_repackability_gate(gate)

    def test_runtime_comparison_isolates_node_abi_mismatch(self) -> None:
        source = {
            "source_identity": {
                "bundle_id": "com.example.abi",
                "electron_version": "44.7.0",
                "node_abi": 149,
            },
            "runtime_family": "electron",
        }
        candidate = {
            "source_identity": {
                "bundle_id": "com.example.abi",
                "electron_version": "44.7.0",
                "node_abi": 148,
            },
            "runtime_family": "electron",
        }
        mismatches = electron_repack.compare_runtime_metadata(source, candidate)
        self.assertEqual(mismatches, ["runtime_node_abi_mismatch"])


class RepackGateCliTests(unittest.TestCase):
    """The six task 1.8 rejection cases produce NO-GO with no output."""

    def _assert_no_go_without_output(
        self, payload: dict, expected_blockers: tuple[str, ...], out: Path
    ) -> None:
        self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
        self.assertEqual(payload["status"], "NO-GO")
        self.assertFalse(payload["accepted"])
        self.assertFalse(payload["gate"]["accepted"])
        self.assertFalse(payload["gate"]["output_allowed"])
        self.assertFalse(payload["gate"]["proceeds_past_preflight"])
        self.assertFalse(payload["gate"]["launch_ready"])
        self.assertEqual(
            payload["gate"]["non_launch_ready_reason"], "not_repackable"
        )
        self.assertTrue(payload["gate"]["hard_blockers"])
        for blocker in expected_blockers:
            self.assertIn(blocker, payload["blockers"])
            self.assertIn(blocker, payload["gate"]["hard_blockers"])
        for entry in payload["artifacts"].values():
            self.assertIsNone(entry["path"])
            self.assertFalse(entry["produced"])
            self.assertEqual(entry["reason"], "not_repackable_no_output")
        self.assertFalse(out.exists())
        self.assertFalse(out.parent.exists())
        report_dir = out.resolve().parent / (
            payload["source_identity"]["bundle_id"].replace(".", "_")
            + "-x64-repack"
        )
        self.assertFalse(report_dir.exists())
        self.assertFalse(payload["repack_work_performed"])

    def _run_without_output(
        self, source: Path, runtime: Path, expected: tuple[str, ...]
    ) -> dict:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out" / "Output.app"
            result = invoke(
                "build", str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(result.returncode, 3, result.stderr)
            payload = json.loads(result.stdout)
            self._assert_no_go_without_output(payload, expected, out)
            return payload

    def test_wrong_product_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app", "com.example.source", "1.0.0"
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app", "com.example.other", "1.0.0"
            )
            payload = self._run_without_output(
                source, runtime, ("runtime_bundle_id_mismatch",)
            )
            self.assertEqual(
                payload["gate"]["hard_blockers"],
                [b for b in payload["blockers"] if b != "not_repackable"],
            )

    def test_unknown_electron_version_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.unknown",
                "1.0.0",
                electron_version=None,
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app", "com.example.unknown", "1.0.0"
            )
            self._run_without_output(
                source, runtime, ("source_electron_version_unknown",)
            )

    def test_wrong_node_abi_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app", "com.example.abi", "1.0.0"
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.abi",
                "1.0.0",
                electron_version="43.0.0",
            )
            payload = self._run_without_output(
                source, runtime, ("runtime_node_abi_mismatch",)
            )
            self.assertIn("runtime_electron_version_mismatch", payload["blockers"])

    def test_custom_runtime_family_mismatch_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.custom",
                "1.0.0",
                framework_name="Codex Framework",
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app", "com.example.custom", "1.0.0"
            )
            payload = self._run_without_output(
                source, runtime, ("runtime_family_mismatch",)
            )
            self.assertEqual(payload["runtime_family"], "electron-derived")

    def test_fuse_mismatch_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.fuse",
                "1.0.0",
                fuse_states=[ENABLE, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.fuse",
                "1.0.0",
                fuse_states=[REMOVED, DISABLE, ENABLE, ENABLE, DISABLE, DISABLE,
                             DISABLE, ENABLE, ENABLE],
            )
            self._run_without_output(
                source, runtime, ("fuse_mismatch_not_flippable",)
            )

    def test_wrong_source_architecture_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.arch",
                "1.0.0",
                main_executable_arch=MACHO_I386,
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app", "com.example.arch", "1.0.0"
            )
            self._run_without_output(
                source, runtime, ("source_architecture_not_arm64",)
            )

    def test_wrong_runtime_architecture_is_no_go_with_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.arch",
                "1.0.0",
                main_executable_arch=MACHO_ARM64,
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.arch",
                "1.0.0",
                main_executable_arch=MACHO_ARM64,
            )
            self._run_without_output(
                source, runtime, ("runtime_architecture_not_x86_64",)
            )

    def test_plan_on_no_go_also_plans_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app", "com.example.plan", "1.0.0"
            )
            runtime = write_app(
                root / "runtime" / "Runtime.app", "com.example.other", "1.0.0"
            )
            out = root / "out" / "Output.app"
            result = invoke(
                "plan", str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self._assert_no_go_without_output(
                payload, ("runtime_bundle_id_mismatch",), out
            )


if __name__ == "__main__":
    unittest.main()
