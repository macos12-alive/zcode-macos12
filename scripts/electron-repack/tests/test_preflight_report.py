#!/usr/bin/env python3
"""Task 1.7 preflight report tests: stable schema, verdict trichotomy, gate."""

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
ARM64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"
X64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "x64" / "DeepSeek Harness.app"
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

spec = importlib.util.spec_from_file_location(
    "electron_repack",
    REPO_ROOT / "scripts" / "electron-repack" / "electron_repack.py",
)
electron_repack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(electron_repack)

MACHO_ARM64 = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x01000007)

REQUIRED_STABLE_FIELDS = (
    "schema",
    "status",
    "source_app",
    "runtime_source",
    "source_identity",
    "runtime_family",
    "verdict",
    "version_skew",
    "fuse_changes",
    "entitlement_changes",
    "blockers",
    "artifacts",
    "abi_evidence",
    "native_addons",
    "sidecars",
    "updater",
    "signing",
    "gate",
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


def plan(*args: str) -> dict:
    result = invoke("plan", *args)
    if result.returncode != 0:
        raise AssertionError(f"plan failed: {result.stderr}")
    return json.loads(result.stdout)


def write_app(path: Path, bundle_id: str, version: str) -> Path:
    """Create a minimal bundle the CLI can fully resolve."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleName": path.stem,
                "CFBundleShortVersionString": version,
            },
            handle,
        )
    payload = json.dumps({"name": bundle_id, "version": version}).encode("utf-8")
    header = json.dumps(
        {"files": {"package.json": {"size": len(payload), "offset": "0"}}}
    ).encode("utf-8")
    header_size = len(header) + 8
    with (resources / "app.asar").open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)
    (framework / "Electron Framework").write_bytes(
        b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    return path


class DshPreflightReportTests(unittest.TestCase):
    """Stable-schema checks against the real DSH arm64/x64 bundles."""

    def setUp(self) -> None:
        self.payload = plan(str(ARM64_APP))

    def test_preflight_report_carries_required_stable_fields(self) -> None:
        for field in REQUIRED_STABLE_FIELDS:
            self.assertIn(field, self.payload)
        self.assertEqual(self.payload["schema"], 1)
        self.assertEqual(self.payload["status"], "GO")
        self.assertEqual(self.payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        self.assertTrue(self.payload["accepted"])
        identity = self.payload["source_identity"]
        for key in ("bundle_id", "version", "electron_version"):
            self.assertIn(key, identity)
        self.assertEqual(identity["bundle_id"], "com.deepseek.dsh")
        self.assertEqual(self.payload["source_app"], str(ARM64_APP.resolve()))
        self.assertEqual(self.payload["runtime_source"], str(X64_APP.resolve()))
        self.assertTrue(self.payload["version_skew"]["skewed"])
        self.assertEqual(
            self.payload["version_skew"]["product_version"]["source"], "0.2.2-rc.5"
        )

    def test_only_repackable_verdicts_proceed_past_preflight(self) -> None:
        gate = self.payload["gate"]
        self.assertEqual(gate["hard_blockers"], [])
        self.assertEqual(gate["soft_blockers"], ["sidecar_counterpart_missing"])
        self.assertTrue(gate["proceeds_past_preflight"])
        self.assertFalse(gate["launch_ready"])

    def test_dsh_abi_evidence_matches_between_bundles(self) -> None:
        abi = self.payload["abi_evidence"]
        for key in ("bundle_id", "runtime_family", "electron_version", "node_abi"):
            self.assertTrue(abi[key]["match"], key)
        self.assertEqual(abi["node_abi"]["source"], 149)
        self.assertEqual(abi["node_abi"]["runtime"], 149)
        self.assertEqual(abi["electron_version"]["source"], "44.7.0")
        self.assertEqual(
            abi["electron_version_basis"], "electron_framework_version_string"
        )

    def test_dsh_native_addons_resolve_to_verified_x86_64_counterparts(self) -> None:
        addons = self.payload["native_addons"]
        self.assertEqual(len(addons), 10)
        self.assertEqual(
            {record["resolution"] for record in addons},
            {"entry_is_x86_64", "verified_x86_64_counterpart"},
        )
        darwin_arm64_frame = [
            record
            for record in addons
            if "prebuilds/darwin-arm64/" in record["relative_path"]
        ]
        self.assertGreaterEqual(len(darwin_arm64_frame), 1)
        counterpart = darwin_arm64_frame[0]["counterpart"]
        self.assertEqual(counterpart["bundle"], "source")
        self.assertIn("prebuilds/darwin-x64/", counterpart["relative_path"])
        self.assertIn("x86_64", counterpart["architectures"])
        system = [record for record in addons if record["name"] == "system.node"]
        self.assertEqual(system[0]["counterpart"]["bundle"], "runtime")

    def test_dsh_sidecars_record_the_unresolved_dsoffice_blocker(self) -> None:
        sidecars = self.payload["sidecars"]
        self.assertEqual(len(sidecars), 9)
        unresolved = [
            record for record in sidecars if record["resolution"] == "unresolved"
        ]
        self.assertEqual(
            [(record["name"], record["blocker"]) for record in unresolved],
            [("dsoffice", "sidecar_counterpart_missing")],
        )
        self.assertEqual(
            self.payload["unresolved_dependencies"]["totals"]["unresolved"], 1
        )
        self.assertEqual(self.payload["blockers"], ["sidecar_counterpart_missing"])

    def test_dsh_entitlement_changes_are_compared_for_all_helpers(self) -> None:
        changes = self.payload["entitlement_changes"]
        self.assertEqual(len(changes), 4)
        for change in changes:
            self.assertTrue(change["comparable"], change["helper"])
            self.assertEqual(change["added"], [])
            self.assertEqual(change["removed"], [])
            self.assertEqual(change["changed"], [])
            self.assertIn(
                "com.apple.security.cs.allow-jit", change["source_entitlements"]
            )
            self.assertEqual(
                change["source_entitlements"], change["runtime_entitlements"]
            )

    def test_dsh_updater_and_signing_fields_are_stable(self) -> None:
        self.assertEqual(
            self.payload["updater"]["mitigation"], "copy_runtime_resources_config"
        )
        self.assertTrue(self.payload["updater"]["supported"])
        signing = self.payload["signing"]
        self.assertEqual(signing["mode"], "ad-hoc")
        self.assertTrue(signing["ad_hoc"])
        self.assertIsNone(signing["identity"])

    def test_preflight_artifacts_record_planned_absolute_paths_without_output(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "Output.app"
            result = invoke("plan", str(ARM64_APP), "--out", str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            artifacts = payload["artifacts"]
            report_dir = out.resolve().parent / "com.deepseek.dsh-x64-repack"
            self.assertEqual(artifacts["output_app"]["path"], str(out.resolve()))
            self.assertEqual(
                artifacts["preflight_report"]["path"],
                str(report_dir / "preflight.json"),
            )
            self.assertEqual(
                artifacts["final_report"]["path"], str(report_dir / "final.json")
            )
            self.assertEqual(
                artifacts["smoke_log"]["path"], str(report_dir / "smoke.stdout.log")
            )
            for entry in artifacts.values():
                self.assertFalse(entry["produced"])
                self.assertTrue(entry["reason"])
                if entry["path"] is not None:
                    self.assertTrue(Path(entry["path"]).is_absolute())
                    self.assertFalse(Path(entry["path"]).exists())
            self.assertFalse(out.exists())


class SyntheticVerdictGateTests(unittest.TestCase):
    """Verdict gate behavior on synthetic blocked and clean fixtures."""

    def _plan_with_runtime(self, source: Path, runtime: Path) -> dict:
        return plan(str(source), "--runtime", str(runtime))

    def test_unresolved_native_addon_is_repackable_with_blockers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.blocked", "1.0.0")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.blocked", "1.0.0")
            unpacked = source / "Contents" / "Resources" / "app.asar.unpacked"
            unpacked.mkdir(parents=True)
            (unpacked / "orphan.node").write_bytes(MACHO_ARM64)
            payload = self._plan_with_runtime(source, runtime)
            self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
            self.assertEqual(payload["status"], "GO")
            self.assertTrue(payload["accepted"])
            self.assertEqual(
                payload["blockers"], ["native_addon_counterpart_missing"]
            )
            self.assertTrue(payload["gate"]["proceeds_past_preflight"])
            self.assertFalse(payload["gate"]["launch_ready"])
            self.assertEqual(
                [record["blocker"] for record in payload["native_addons"]],
                ["native_addon_counterpart_missing"],
            )
            self.assertFalse(payload["repack_work_performed"])

    def test_runtime_counterpart_resolves_to_fully_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.clean", "1.0.0")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.clean", "2.0.0")
            source_unpacked = source / "Contents" / "Resources" / "app.asar.unpacked"
            (source_unpacked / "native-darwin-arm64").mkdir(parents=True)
            (source_unpacked / "native-darwin-arm64" / "addon.node").write_bytes(MACHO_ARM64)
            runtime_unpacked = runtime / "Contents" / "Resources" / "app.asar.unpacked"
            (runtime_unpacked / "native-darwin-x64").mkdir(parents=True)
            (runtime_unpacked / "native-darwin-x64" / "addon.node").write_bytes(MACHO_X86_64)
            payload = self._plan_with_runtime(source, runtime)
            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["status"], "GO")
            self.assertEqual(payload["blockers"], [])
            self.assertTrue(payload["gate"]["proceeds_past_preflight"])
            self.assertTrue(payload["gate"]["launch_ready"])
            record = payload["native_addons"][0]
            self.assertEqual(record["resolution"], "verified_x86_64_counterpart")
            self.assertEqual(record["counterpart"]["bundle"], "runtime")
            self.assertEqual(record["counterpart"]["architectures"], ["x86_64"])
            self.assertTrue(payload["version_skew"]["skewed"])

    def test_source_prebuild_counterpart_resolves_without_runtime_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.prebuilt", "1.0.0")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.prebuilt", "1.0.0")
            prebuilds = (
                source / "Contents" / "Resources" / "app.asar.unpacked"
                / "kit" / "prebuilds"
            )
            (prebuilds / "darwin-arm64").mkdir(parents=True)
            (prebuilds / "darwin-arm64" / "addon.node").write_bytes(MACHO_ARM64)
            (prebuilds / "darwin-x64").mkdir(parents=True)
            (prebuilds / "darwin-x64" / "addon.node").write_bytes(MACHO_X86_64)
            payload = self._plan_with_runtime(source, runtime)
            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["blockers"], [])
            record = payload["native_addons"][0]
            self.assertEqual(record["resolution"], "verified_x86_64_counterpart")
            self.assertEqual(record["counterpart"]["bundle"], "source")

    def test_hard_blocker_stops_preflight_with_no_go(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.stop", "1.0.0")
            unpacked = source / "Contents" / "Resources" / "app.asar.unpacked"
            unpacked.mkdir(parents=True)
            (unpacked / "orphan.node").write_bytes(MACHO_ARM64)
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.other", "1.0.0")
            payload = self._plan_with_runtime(source, runtime)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertEqual(payload["status"], "NO-GO")
            self.assertFalse(payload["accepted"])
            self.assertFalse(payload["gate"]["proceeds_past_preflight"])
            self.assertFalse(payload["gate"]["launch_ready"])
            self.assertIn("runtime_bundle_id_mismatch", payload["blockers"])
            self.assertNotIn(
                "native_addon_counterpart_missing", payload["gate"]["hard_blockers"]
            )


if __name__ == "__main__":
    unittest.main()
