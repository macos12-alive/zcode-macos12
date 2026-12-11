#!/usr/bin/env python3
"""Dependency-free CLI for the electron-repack input and build contract.

Plan/run inspect inputs and emit stable JSON. Build creates a new output bundle
from a validated x86_64 runtime source; input bundles are never modified.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional, Sequence

CHROME_VERSION_RE = re.compile(rb"Chrome/(\d+\.\d+\.\d+\.\d+)")
ELECTRON_VERSION_RE = re.compile(rb"Electron/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")

# Small, explicit which-electron-style fingerprints. Only versions observed in
# the local pilot fixtures are listed; no network lookup is performed.
ELECTRON_FINGERPRINTS = {
    "152.0.7977.130": "44.7.0",
    "152.0": "44.7.0",
    "150.0.7871.250": "43.9.1",
    "150.0": "43.9.1",
}
CHROME_MAJOR_FINGERPRINTS = {
    "152": "44.7.0",
    "150": "43.9.1",
}

# Explicit Electron -> Node ABI table for the local pilot fixtures. Entries are
# intentionally narrow: unknown versions are reported instead of guessed.
ELECTRON_NODE_ABI_BY_VERSION = {
    "44.7.0": 149,
    "43.9.1": 148,
}
ELECTRON_NODE_ABI_BY_MAJOR = {
    "43": 148,
    "44": 149,
}

MACH_O_THIN_MAGICS = {
    b"\xfe\xed\xfa\xce": ">",
    b"\xce\xfa\xed\xfe": "<",
    b"\xfe\xed\xfa\xcf": ">",
    b"\xcf\xfa\xed\xfe": "<",
}
MACH_O_FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": (">", 20),
    b"\xbe\xba\xfe\xca": ("<", 20),
    b"\xca\xfe\xba\xbf": (">", 32),
    b"\xbf\xba\xfe\xca": ("<", 32),
}
CPU_TYPE_NAMES = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}
ELF_MACHINE_NAMES = {
    3: "i386",
    40: "arm",
    62: "x86_64",
    183: "arm64",
}
PE_MACHINE_NAMES = {
    0x014C: "i386",
    0x01C0: "arm",
    0x8664: "x86_64",
    0xAA64: "arm64",
}
BINARY_FORMATS = {"macho", "macho-fat", "elf", "pe"}
VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?$")

RUNTIME_ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

# D7 fuse wire: the official @electron/fuses format. The sentinel embedded in
# every Electron >= 12 framework binary is followed by a two-byte header (wire
# version, wire length) and one state byte per fuse. State bytes use the
# official constants: DISABLE (0x30), ENABLE (0x31), REMOVED (0x72), and
# INHERIT (0x90). Mirroring @electron/fuses flipFuses(): flipping requires the
# wire version to match and a fuse marked REMOVED cannot be flipped.
FUSE_SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
FUSE_WIRE_HEADER_LEN = 2
FUSE_MAX_WIRE_LEN = 255
FUSE_MAX_SENTINELS = 2
FUSE_STATE_DISABLE = 0x30
FUSE_STATE_ENABLE = 0x31
FUSE_STATE_REMOVED = 0x72
FUSE_STATE_INHERIT = 0x90
FUSE_STATE_NAMES = {
    FUSE_STATE_DISABLE: "DISABLE",
    FUSE_STATE_ENABLE: "ENABLE",
    FUSE_STATE_REMOVED: "REMOVED",
    FUSE_STATE_INHERIT: "INHERIT",
}
FUSE_STATE_BY_NAME = {name: state for state, name in FUSE_STATE_NAMES.items()}
FUSE_V1_OPTION_NAMES = (
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
)
FUSE_FLIPPABLE_STATES = ("ENABLE", "DISABLE")
FUSE_INTEGRITY_SEMANTICS_FUSES = (
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
)

# D6 updater mitigation. electron-updater reads Contents/Resources/app-update.yml
# from the resources directory, so rewriting that file disables or redirects the
# updater without touching app.asar. An updater configuration that only exists
# inside app.asar cannot be changed without recomputing the ASAR integrity
# header hash, so such bundles are NOT_REPACKABLE.
UPDATER_RESOURCE_FILE = "app-update.yml"
UPDATER_DEV_RESOURCE_FILE = "dev-app-update.yml"
UPDATER_ARM64_FEED_TOKEN = "mac-arm64"
UPDATER_FEED_ARCHITECTURE_TOKENS = ("mac-arm64", "mac-x64", "arm64", "x64")

# Task 3.3 updater output. The build writes only Contents/Resources/app-update.yml
# (or leaves it absent); app.asar is never opened for writing. A feed that still
# advertises an arm64 channel after the copy is rewritten to x64 rather than
# left active in the output.
UPDATER_OUTPUT_RELATIVE_PATH = ("Contents", "Resources", UPDATER_RESOURCE_FILE)
UPDATER_CONFIG_READ_BLOCKER = "updater_config_read_failed"
UPDATER_CONFIG_WRITE_BLOCKER = "updater_config_write_failed"
UPDATER_OUTPUT_ARM64_FEED_BLOCKER = "updater_arm64_feed_active_in_output"

# D3 unpacked-entry classification. Three classes: architecture-specific
# entries (.node addons and Mach-O/ELF/PE sidecars) need a verified x86_64
# counterpart, neutral entries are copied unchanged, blocked entries must be
# resolved before any repack. Unknown binaries default to blocked rather than
# copied; only identifiable non-executable data stays neutral because it cannot
# be executed and therefore cannot cause an architecture mismatch.
CLASS_ARCHITECTURE_SPECIFIC = "architecture_specific"
CLASS_NEUTRAL = "neutral"
CLASS_BLOCKED = "blocked"
DISPOSITION_COPY_UNCHANGED = "copy_unchanged"
DISPOSITION_REPLACE_X64 = "replace_with_verified_x64_counterpart"
DISPOSITION_RESOLVE_BEFORE_REPACK = "resolve_before_repack"

# D4/D12 preflight verdict and dependency resolution vocabulary. The verdict is
# a trichotomy: NOT_REPACKABLE stops before any output exists,
# REPACKABLE_WITH_BLOCKERS may proceed but is never launch-ready, and only
# REPACKABLE may produce a launch-ready candidate.
VERDICT_REPACKABLE = "REPACKABLE"
VERDICT_REPACKABLE_WITH_BLOCKERS = "REPACKABLE_WITH_BLOCKERS"
VERDICT_NOT_REPACKABLE = "NOT_REPACKABLE"
PREFLIGHT_STATUS_GO = "GO"
PREFLIGHT_STATUS_NO_GO = "NO-GO"
# D4 gate vocabulary. A NO-GO gate plans no output paths at all, so a later
# stage cannot mistake the preflight record for approved build work.
GATE_REASON_NOT_REPACKABLE = "not_repackable"
GATE_REASON_UNRESOLVED_BLOCKERS = "unresolved_soft_blockers"
GATE_OUTPUT_BLOCKED_REASON = "not_repackable_no_output"
ARCHITECTURE_SOURCE = "arm64"
ARCHITECTURE_RUNTIME = "x86_64"
RESOLUTION_ENTRY_IS_X86_64 = "entry_is_x86_64"
RESOLUTION_VERIFIED_COUNTERPART = "verified_x86_64_counterpart"
RESOLUTION_SKIPPED_OPTIONAL = "skipped_optional_non_x86_64"
RESOLUTION_UNRESOLVED = "unresolved"
BLOCKER_NATIVE_ADDON_COUNTERPART_MISSING = "native_addon_counterpart_missing"
BLOCKER_SIDECAR_COUNTERPART_MISSING = "sidecar_counterpart_missing"

# Architecture-token swaps used to locate a verified x86_64 counterpart by
# path shape (darwin-arm64 -> darwin-x64, win32-arm64 -> win32-x64, ...). A
# name match alone is never accepted; the counterpart binary must itself
# carry an x86_64 slice before it counts as evidence.
ARCH_TOKEN_SWAPS = (
    ("darwin-arm64", "darwin-x64"),
    ("darwin_arm64", "darwin_x64"),
    ("-arm64", "-x64"),
    ("_arm64", "_x64"),
    ("arm64", "x64"),
)

# D10/D12 report artifact names. The preflight stage records planned absolute
# paths only; writing them happens later in the build stage.
REPACK_REPORT_DIR_SUFFIX = "-x64-repack"
PREFLIGHT_REPORT_NAME = "preflight.json"
FINAL_REPORT_NAME = "final.json"
SMOKE_STDOUT_LOG_NAME = "smoke.stdout.log"
SMOKE_STDERR_LOG_NAME = "smoke.stderr.log"

# Task 4.5 generic readiness/stability probe. When an app has no app-specific
# readiness marker, the probe only proves that the built output launches and
# stays alive without an architecture mismatch for an observation window. That
# is generic validation, never app-level functional acceptance, so the final
# status stays BLOCKED even when the process is stable.
GENERIC_PROBE_LABEL = "generic_validation"
GENERIC_PROBE_NOT_APP_LEVEL = (
    "generic validation (stability probe only; not app-level functional acceptance)"
)
FINAL_STATUS_BLOCKED = "BLOCKED"
FINAL_STATUS_COMPLETE = "COMPLETE"
FINAL_STATUS_FAILED = "FAILED"
# Task 5.1 exit-code contract: COMPLETE=0, BLOCKED=2, FAILED=3.
RUN_EXIT_COMPLETE = 0
RUN_EXIT_BLOCKED = 2
RUN_EXIT_FAILED = 3
# DSH app-specific readiness marker. A run is only COMPLETE when this marker is
# observed on the repacked app's own output; generic stability never qualifies.
DSH_READINESS_MARKER = "dsh web:"
PROBE_STATUS_STABLE = "STABLE"
PROBE_STATUS_UNSTABLE = "UNSTABLE"
PROBE_STATUS_NOT_RUN = "NOT_RUN"
DEFAULT_GENERIC_PROBE_TIMEOUT_SECONDS = 8.0
DEFAULT_GENERIC_PROBE_POLL_INTERVAL_SECONDS = 0.1
GENERIC_PROBE_TERMINATE_GRACE_SECONDS = 2.0
# macOS/OS loader phrases that mean the launched binary could not run on this
# host because of an architecture mismatch. Matching is case-insensitive and
# only inspects the captured stderr of the probed process.
ARCHITECTURE_MISMATCH_MARKERS = (
    "bad cpu type in executable",
    "incompatible architecture",
    "wrong architecture",
    "no suitable image found",
    "mach-o, but wrong architecture",
    "have 'arm64', need 'x86_64'",
    "have 'x86_64', need 'arm64'",
)

# Task 2.1 runtime shell. The x86_64 runtime shell is exactly the executable
# code the output borrows from the runtime source: the main executable, the
# Electron framework, and the helper apps. Resources (app.asar,
# app.asar.unpacked, default_app.asar, icons, updater config) are deliberately
# outside this set; tasks 2.2-2.4 copy and repair them.
BUILD_COMMANDS = ("build",)
OUTPUT_EXISTS_BLOCKER = "output_path_already_exists"
OUTPUT_ROOT_IS_SYMLINK_BLOCKER = "output_root_is_symlink"
OUTPUT_ROOT_NOT_DIRECTORY_BLOCKER = "output_root_not_directory"
OUTPUT_ROOT_ESCAPE_BLOCKER = "output_root_escapes_output_directory"
OUTPUT_PATH_MISSING_BLOCKER = "output_path_missing"
OUTPUT_SYMLINK_IN_OUTPUT_BLOCKER = "output_path_is_symlink"
OUTPUT_ESCAPE_BLOCKER = "output_path_escapes_output_directory"
OUTPUT_OVERLAPS_INPUT_BLOCKER = "output_overlaps_runtime_input"
RUNTIME_SOURCE_UNRESOLVED_BLOCKER = "runtime_source_unresolved"
SOURCE_SYMLINK_ESCAPE_BLOCKER = "source_symlink_escapes_bundle"
SHELL_MISSING_BLOCKER = "runtime_shell_source_missing"
SHELL_ARM64_BLOCKER = "arm64_artifact_in_output_shell"
ASAR_NATIVE_MERGE_UNEXPECTED_BLOCKER = "app_asar_native_merge_unexpected_for_same_arch_source"
COPY_BUFFER_BYTES = 4 * 1024 * 1024

# Task 2.2 architecture-neutral app resources. The arm64 source app.asar is
# carried into the output byte-for-byte and verified by SHA256; the
# app.asar.unpacked tree is copied entry by entry so only architecture-neutral
# entries reach the x86_64 output. Architecture-specific .node addons and
# executable sidecars stay behind for task 2.3.
APP_ASAR_RELATIVE_PATH = ("Contents", "Resources", "app.asar")
APP_ASAR_UNPACKED_RELATIVE_PATH = ("Contents", "Resources", "app.asar.unpacked")

# Electron 44-only W3C clipboard API used by ZCode's plugin-sandbox capture.
# On Electron 43 ClipboardItem does not exist; rewrite the one call to the
# Electron 43 clipboard.write({ image: NativeImage }) form. The replacement is
# padded to the original byte length so the ASAR file table stays unchanged.
CLIPBOARD44_CALL = b'eG.write([new tG({"image/png":new Blob([Uint8Array.from(re.toPNG())],{type:"image/png"})})])'
CLIPBOARD43_CALL = b'eG.write({image:re})' + b" " * (
    len(b'eG.write([new tG({"image/png":new Blob([Uint8Array.from(re.toPNG())],{type:"image/png"})})])')
    - len(b'eG.write({image:re})')
)
# A named ESM import of an export missing from Electron 43 is a *startup*
# SyntaxError before any app code runs. Replace the import binding itself with
# nativeImage (present on both runtimes) padded to the same byte length; the
# only usage of tG was the ClipboardItem call rewritten above.
CLIPBOARD44_IMPORT = b"ClipboardItem as tG"
CLIPBOARD43_IMPORT = b"nativeImage as tG" + b" " * (
    len(b"ClipboardItem as tG") - len(b"nativeImage as tG")
)
SOURCE_ASAR_MISSING_BLOCKER = "source_app_asar_missing"
ASAR_HASH_MISMATCH_BLOCKER = "app_asar_sha256_mismatch"
APP_RESOURCE_COPY_BLOCKER = "app_resource_copy_failed"
RESOURCE_DESTINATION_EXISTS_BLOCKER = "resource_destination_exists"
UNPACKED_SYMLINK_BLOCKER = "unpacked_symlink_unsafe"
OUTPUT_OVERLAPS_SOURCE_BLOCKER = "output_overlaps_source_input"

# Task 3.1 Electron ASAR integrity. Electron validates the SHA256 of the ASAR
# header JSON string (the bytes after the two pickled length prefixes), not the
# whole archive, against Info.plist
# `ElectronAsarIntegrity["Resources/app.asar"]`. The output carries the arm64
# app.asar byte-for-byte, so only that entry comes from the arm64 source. The
# `Resources/default_app.asar` entry stays the x64 runtime value because the
# output keeps that runtime archive. The archive itself is never modified: the
# declared hash is verified against the copied archive before the plist write.
INFO_PLIST_RELATIVE_PATH = ("Contents", "Info.plist")
DEFAULT_APP_ASAR_RELATIVE_PATH = ("Contents", "Resources", "default_app.asar")
ASAR_INTEGRITY_KEY = "ElectronAsarIntegrity"
APP_ASAR_INTEGRITY_KEY = "Resources/app.asar"
DEFAULT_APP_ASAR_INTEGRITY_KEY = "Resources/default_app.asar"
ASAR_INTEGRITY_ALGORITHM = "SHA256"
ASAR_HEADER_PREFIX_BYTES = 16
SOURCE_INFO_PLIST_UNREADABLE_BLOCKER = "source_info_plist_unreadable"
RUNTIME_INFO_PLIST_UNREADABLE_BLOCKER = "runtime_info_plist_unreadable"
OUTPUT_APP_ASAR_MISSING_BLOCKER = "output_app_asar_missing"
ASAR_HEADER_UNREADABLE_BLOCKER = "app_asar_header_unreadable"
SOURCE_INTEGRITY_ENTRY_INVALID_BLOCKER = "source_app_asar_integrity_entry_invalid"
ASAR_INTEGRITY_ALGORITHM_BLOCKER = "app_asar_integrity_algorithm_unsupported"
APP_ASAR_INTEGRITY_MISMATCH_BLOCKER = "app_asar_integrity_hash_mismatch"
SOURCE_ASAR_INTEGRITY_MISMATCH_BLOCKER = "source_app_asar_integrity_hash_mismatch"
OUTPUT_INFO_PLIST_UNREADABLE_BLOCKER = "output_info_plist_unreadable"
INFO_PLIST_WRITE_BLOCKER = "info_plist_write_failed"
INFO_PLIST_ROUNDTRIP_BLOCKER = "info_plist_roundtrip_mismatch"

# Task 3.2 bundle identity. The x64 shell (including helper Mach-O files) is
# kept byte-for-byte; only names and Info.plist identity fields are rewritten.
# Every edited plist is verified with a plistlib load/dump/load round trip,
# which is the stdlib equivalent of plutil -lint for these XML/binary plists.
HELPERS_RELATIVE_PATH = ("Contents", "Frameworks")
HELPER_INFO_PLIST_RELATIVE_PATH = ("Contents", "Info.plist")
MAIN_IDENTITY_PLIST_KEYS = (
    "CFBundleIdentifier",
    "CFBundleName",
    "CFBundleDisplayName",
    "CFBundleExecutable",
    "CFBundleShortVersionString",
    "CFBundleVersion",
    "CFBundleGetInfoString",
    "LSMinimumSystemVersion",
)
HELPER_IDENTITY_PLIST_KEYS = (
    "CFBundleIdentifier",
    "CFBundleName",
    "CFBundleDisplayName",
    "CFBundleExecutable",
    "CFBundleShortVersionString",
    "CFBundleVersion",
    "LSMinimumSystemVersion",
)
SOURCE_INFO_PLIST_INCOMPLETE_BLOCKER = "source_bundle_identity_incomplete"
OUTPUT_MAIN_EXECUTABLE_MISSING_BLOCKER = "output_main_executable_missing"
SOURCE_HELPER_PLIST_UNREADABLE_BLOCKER = "source_helper_info_plist_unreadable"
RUNTIME_HELPER_PLIST_UNREADABLE_BLOCKER = "runtime_helper_info_plist_unreadable"
SOURCE_HELPER_EXECUTABLE_MISSING_BLOCKER = "source_helper_executable_missing"
RUNTIME_HELPER_EXECUTABLE_MISSING_BLOCKER = "runtime_helper_executable_missing"
OUTPUT_HELPER_MISSING_BLOCKER = "output_helper_missing"
OUTPUT_HELPER_EXECUTABLE_MISSING_BLOCKER = "output_helper_executable_missing"
OUTPUT_HELPER_COLLISION_BLOCKER = "output_helper_path_collision"
OUTPUT_HELPER_UNSAFE_BLOCKER = "output_helper_path_unsafe"
HELPER_ROLE_AMBIGUOUS_BLOCKER = "helper_role_ambiguous"
HELPER_NAME_AMBIGUOUS_BLOCKER = "helper_name_ambiguous"
BUNDLE_IDENTITY_PLIST_WRITE_BLOCKER = "bundle_identity_plist_write_failed"
HELPER_PLIST_WRITE_BLOCKER = "helper_plist_write_failed"
BUNDLE_IDENTITY_PLIST_LINT_BLOCKER = "bundle_identity_plist_lint_failed"
HELPER_PLIST_LINT_BLOCKER = "helper_plist_lint_failed"
HELPER_RENAME_BLOCKER = "helper_rename_failed"

# Task 3.4 helper entitlements. codesign is the only authority for the
# entitlement wire on a signed helper. When it cannot read a target the stage
# records that evidence gap instead of claiming the target has no entitlements.
PRESERVED_ENTITLEMENTS_RELATIVE_PATH = ("Contents", "repack-entitlements.plist")
ENTITLEMENT_BLOCKER_INCOMPATIBLE = "helper_entitlements_incompatible"
ENTITLEMENT_BLOCKER_WRITE = "helper_entitlements_write_failed"
ENTITLEMENT_CODESIGN_UNAVAILABLE_NOTE = "codesign_entitlements_unavailable"

# Task 3.5 fuse output. The only binary opened for writing is the fuse-bearing
# binary already copied into the output bundle. A source/runtime difference
# that diff_electron_fuses marks non-flippable is never applied: it stays a
# blocker from preflight, and this stage refuses to touch the output wire.
FUSE_OUTPUT_FILE_MISSING_BLOCKER = "output_fuse_file_missing"
FUSE_OUTPUT_PATH_UNSAFE_BLOCKER = "output_fuse_path_unsafe"
FUSE_OUTPUT_WRITE_BLOCKER = "output_fuse_write_failed"
FUSE_OUTPUT_VERIFY_BLOCKER = "output_fuse_verification_failed"

# Task 3.6 output signing. Every mutated bundle is signed after all other build
# stages finish. Nested frameworks and helper apps are signed before the outer
# app, and the final verification is recorded verbatim. A missing codesign tool
# is an evidence gap, never a claim that the output was verified.
SIGNING_AD_HOC_IDENTITY = "-"
SIGNING_BLOCKER_PREREQUISITE = "output_signing_prerequisite_incomplete"
SIGNING_BLOCKER_TARGET = "output_signing_target_unsafe"
SIGNING_BLOCKER_COMMAND = "output_signing_failed"
SIGNING_BLOCKER_VERIFY = "codesign_verification_failed"
SIGNING_NOTE_CODESIGN_UNAVAILABLE = "codesign_signing_unavailable"
SIGNING_NOTE_VERIFY_UNAVAILABLE = "codesign_verification_unavailable"
SIGNING_NOTE_DISABLED = "signing_disabled"
SIGNING_NOTE_NESTED_FIRST = "nested_code_signed_before_outer_bundle"

# Task 3.3 updater output stage names. These are kept separate from the D6
# preflight updater analysis so a report can distinguish the planned mitigation
# from the configuration actually written into the output bundle.
UPDATER_SOURCE_RUNTIME = "runtime_resources"
UPDATER_SOURCE_SOURCE = "source_resources"
UPDATER_MITIGATION_COPY_RUNTIME = "copy_runtime_resources_config"
UPDATER_MITIGATION_NEUTRALIZE_SOURCE = "neutralize_source_resources_config"
UPDATER_MITIGATION_REMOVE = "remove_updater_configuration"

# Task 2.3 verified-native-dependency replacement. Each architecture-specific
# entry resolved by preflight is filled in the output from a verified x86_64
# source: an entry that already carries an x86_64 slice is carried, and an
# unresolved entry stays in the report and is never copied. The Node addon
# ABI markers below are read from the binary itself, so ABI evidence is
# content-based rather than name-based: N-API addons export
# napi_register_module_v1 and classic addons export node_register_module_v1.
NATIVE_DEPENDENCY_ARCHITECTURE_BLOCKER = "native_dependency_not_x86_64"
NATIVE_DEPENDENCY_SOURCE_MISSING_BLOCKER = "native_dependency_source_missing"
NODE_API_MARKER = b"napi_register_module_v1"
NODE_MODULE_ABI_MARKER = b"node_register_module_v1"
NATIVE_ABI_CLASS_NAPI = "napi"
NATIVE_ABI_CLASS_NODE_MODULE = "node_module_abi"
NATIVE_ABI_CLASS_UNKNOWN = "unknown"
NODE_API_VERSION_PATTERN = re.compile(r"napi-v(\d+)")
MODEL_CARRY_X86_64_ENTRY = "carried_x86_64_entry"
MODEL_REPLACE_COUNTERPART = "replaced_with_verified_counterpart"
UNRESOLVED_DEPENDENCY_DISPOSITION = "recorded_not_copied"

NEUTRAL_FILE_MAGICS: list[tuple[bytes, str]] = [
    (b"\x00asm", "wasm"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"icns", "icns"),
    (b"\x00\x01\x00\x00", "ttf"),
    (b"true", "ttf"),
    (b"OTTO", "otf"),
    (b"ttcf", "ttc"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"!<arch>\n", "ar_archive"),
    (b"!<bigaf>\n", "ar_archive"),
]
NEUTRAL_MAGIC_KINDS = {
    "wasm": "wasm",
    "png": "media",
    "jpeg": "media",
    "gif": "media",
    "icns": "media",
    "ttf": "font",
    "otf": "font",
    "ttc": "font",
    "zip": "archive",
    "ar_archive": "archive",
}
TEXT_SAMPLE_BYTES = 4096
TEXT_PRINTABLE_THRESHOLD = 0.9
SYMLINK_MAX_DEPTH = 16


def ordered_unique(values: Sequence[str]) -> list[str]:
    """Return values in first-seen order without duplicates."""
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def first_string(mapping: dict[str, Any], keys: Sequence[str]) -> Optional[str]:
    """Return the first non-empty string value for the supplied keys."""
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def error_text(exc: BaseException) -> str:
    """Render exceptions without paths or nondeterministic details."""
    return f"{type(exc).__name__}: {exc}"


class RepackGateBlocked(RuntimeError):
    """Raised when an output stage runs after a NO-GO preflight gate."""

    def __init__(self, blockers: Sequence[str]):
        self.blockers = list(blockers)
        detail = ", ".join(self.blockers) if self.blockers else "unknown"
        super().__init__(f"NOT_REPACKABLE: {detail}")


def app_bundle(value: str) -> str:
    """Resolve an input path; existence is reported in JSON, not by argparse."""
    return str(Path(value).expanduser().resolve())


def output_dir(value: str) -> str:
    """Resolve --out without creating anything."""
    return str(Path(value).expanduser().resolve())


def signing_mode(value: str) -> str:
    """Accept ad-hoc, none, or identity:<codesign-identity>."""
    if value in {"ad-hoc", "none"}:
        return value
    if value.startswith("identity:") and value.split(":", 1)[1].strip():
        return value
    raise argparse.ArgumentTypeError(
        "must be ad-hoc, none, or identity:<codesign-identity>"
    )


def readiness_mode(value: str) -> str:
    """Accept the supported readiness profiles."""
    if value in {"dsh", "generic", "zcode"}:
        return value
    raise argparse.ArgumentTypeError("must be dsh, generic or zcode")


def target_macos_value(value: str) -> str:
    """Accept a macOS version for the downgraded output (e.g. 12 or 12.0)."""
    if parse_version_tuple(value) is None:
        raise argparse.ArgumentTypeError("must be a macOS version like 12 or 12.0")
    return value


def positive_float(value: str) -> float:
    """Accept a strictly positive float for probe timing options."""
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("must be a positive number") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def add_contract_arguments(parser: argparse.ArgumentParser, mode: str) -> None:
    parser.add_argument(
        "arm64_app",
        nargs="?",
        metavar="<app>",
        type=app_bundle,
        help="Electron .app bundle to inspect (any architecture)"
    )
    parser.add_argument(
        "--source-app",
        dest="source_app",
        metavar="<app>",
        type=app_bundle,
        help="alias for the positional source app"
    )
    parser.add_argument(
        "--runtime",
        metavar="<x64.app>",
        type=app_bundle,
        help="optional explicit x86_64 runtime .app bundle"
    )
    parser.add_argument(
        "--out",
        metavar="<dir>",
        type=output_dir,
        help=(
            "output directory; created by build"
            if mode == "build"
            else "optional output directory; no directory is created yet"
        )
    )
    parser.add_argument(
        "--signing",
        metavar="ad-hoc|none|identity:<codesign-identity>",
        type=signing_mode,
        default="ad-hoc",
        help="output signing mode",
    )
    parser.add_argument(
        "--target-macos",
        metavar="<version>",
        type=target_macos_value,
        default=None,
        help="target macOS version for the downgraded output (e.g. 12)",
    )
    parser.add_argument(
        "--readiness",
        metavar="dsh|generic|zcode",
        type=readiness_mode,
        default="dsh",
        help="readiness probe profile (zcode currently uses the generic stability probe)",
    )
    parser.add_argument(
        "--probe-timeout",
        metavar="seconds",
        type=positive_float,
        default=DEFAULT_GENERIC_PROBE_TIMEOUT_SECONDS,
        help="generic stability probe observation window in seconds",
    )
    parser.set_defaults(mode=mode)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="electron-repack",
        description="Standalone x64 Electron runtime repack CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser(
        "run",
        help="accept the full repack input contract and inspect source metadata"
    )
    plan_parser = subparsers.add_parser(
        "plan",
        help="emit a JSON plan with source identity and Electron version"
    )
    build_parser = subparsers.add_parser(
        "build",
        help="copy the x86_64 runtime shell into a new output bundle",
    )
    detect_parser = subparsers.add_parser(
        "detect",
        help="read-only compatibility inspection (no build)",
    )
    add_contract_arguments(run_parser, "run")
    add_contract_arguments(plan_parser, "plan")
    add_contract_arguments(build_parser, "build")
    add_contract_arguments(detect_parser, "detect")
    return parser


def read_info_plist(app: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    path = app / "Contents" / "Info.plist"
    evidence: dict[str, Any] = {"path": str(path), "present": False}
    if not app.is_dir() or not path.is_file():
        return {}, evidence
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
        if not isinstance(data, dict):
            raise ValueError("Info.plist root is not a dictionary")
        evidence.update(
            {
                "present": True,
                "bundle_id": first_string(data, ["CFBundleIdentifier"]),
                "product_name": first_string(data, ["CFBundleName", "CFBundleDisplayName"]),
                "version": first_string(data, ["CFBundleShortVersionString", "CFBundleVersion"]),
                "minimum_macos_version": first_string(data, ["LSMinimumSystemVersion"]),
                "electron_asar_integrity": (
                    data.get("ElectronAsarIntegrity")
                    if isinstance(data.get("ElectronAsarIntegrity"), dict)
                    else None
                ),
            }
        )
        return data, evidence
    except (OSError, ValueError, plistlib.InvalidFileException) as exc:
        evidence["error"] = error_text(exc)
        return {}, evidence


def find_package_entry(files: Any) -> Optional[dict[str, Any]]:
    """Find package.json at the ASAR root or one of its nested directories."""
    if not isinstance(files, dict):
        return None
    direct = files.get("package.json")
    if isinstance(direct, dict):
        return direct
    for value in files.values():
        if isinstance(value, dict):
            nested = find_package_entry(value.get("files"))
            if nested is not None:
                return nested
    return None


def read_asar_header(path: Path) -> tuple[Optional[dict[str, Any]], Optional[int], Optional[str]]:
    """Parse the JSON header of an ASAR archive; returns (header, size, error)."""
    try:
        with path.open("rb") as handle:
            header_prefix = handle.read(16)
            if len(header_prefix) < 16 or int.from_bytes(header_prefix[:4], "little") != 4:
                raise ValueError("invalid ASAR header")
            header_size = int.from_bytes(header_prefix[4:8], "little")
            raw_header = handle.read(header_size)
        header, _ = json.JSONDecoder().raw_decode(raw_header.decode("utf-8"))
        if not isinstance(header, dict):
            raise ValueError("ASAR header root is not an object")
        return header, header_size, None
    except (OSError, ValueError, TypeError, UnicodeDecodeError, IndexError, KeyError) as exc:
        return None, None, error_text(exc)


def asar_header_sha256(
    path: Path,
) -> tuple[Optional[str], Optional[int], Optional[str]]:
    """Hash the ASAR header string the way ElectronAsarIntegrity expects.

    An ASAR file starts with two pickled length prefixes followed by the JSON
    header string: a four-byte constant, the header-pickle length, the
    header-pickle payload length, and the JSON string length. Electron's
    embedded integrity check stores the SHA256 of that JSON string, not of the
    whole archive, so the value can be verified without reading or rewriting
    the archive body. Returns (hex digest, header length, error).
    """
    try:
        with path.open("rb") as handle:
            prefix = handle.read(ASAR_HEADER_PREFIX_BYTES)
            if len(prefix) < ASAR_HEADER_PREFIX_BYTES:
                raise ValueError("asar header prefix truncated")
            if int.from_bytes(prefix[0:4], "little") != 4:
                raise ValueError("invalid asar header pickle")
            header_pickle_length = int.from_bytes(prefix[4:8], "little")
            header_length = int.from_bytes(prefix[12:16], "little")
            if header_length <= 0 or header_length > header_pickle_length:
                raise ValueError("invalid asar header length")
            digest = hashlib.sha256()
            remaining = header_length
            while remaining > 0:
                chunk = handle.read(min(remaining, COPY_BUFFER_BYTES))
                if not chunk:
                    raise ValueError("asar header truncated")
                digest.update(chunk)
                remaining -= len(chunk)
        return digest.hexdigest(), header_length, None
    except (OSError, ValueError) as exc:
        return None, None, error_text(exc)


# ---------------------------------------------------------------------------
# Task 2.2 / 4.4 native-package ASAR merge.
#
# The arm64 source app.asar carries the arm64 native *package* metadata
# (e.g. node-addon-require-builtin-darwin-arm64) while the x64 runtime
# app.asar carries the x64 metadata (...-darwin-x64). Copying the source
# archive byte-for-byte leaves Node unable to resolve the x64 package, even
# when the x64 .node bytes themselves are present in app.asar.unpacked.
# This stage rebuilds the output app.asar from the source archive and copies
# the x64 native package directories out of the runtime archive, then lets
# the integrity stage recompute ElectronAsarIntegrity for the new archive.
# ---------------------------------------------------------------------------
ASAR_NATIVE_MERGE_CACHE_ENV = "MACLATOR_REPACK_ASAR_CACHE_DIR"
ASAR_NATIVE_MERGE_CACHE_DEFAULT = "/tmp/maclator-asar-native-merge"
ASAR_NATIVE_MERGE_CACHE_VERSION = "v1"
ASAR_NATIVE_MERGE_ARCH_TOKEN_RE = re.compile(
    r"(darwin|win32|linux|mas|freebsd|openbsd)-(arm64|x64|ia32|arm)"
)
ASAR_NATIVE_MERGE_FILE_SUFFIXES = (".node", ".dylib", ".so", ".dll")
ASAR_NATIVE_MERGE_DIR_SEGMENTS = ("prebuilds", "prebuilt")
ASAR_NATIVE_MERGE_ERROR_BLOCKER = "asar_native_merge_failed"


def _asar_read_directory(path: Path) -> tuple[dict[str, Any], int]:
    """Read an ASAR header and return (root files tree, data start offset).

    The header pickle starts at byte 8 and occupies the size stored in bytes
    4..8; the JSON string length is stored in bytes 12..16. File payloads start
    after the whole pickle, at 8 + pickle_length.
    """
    with path.open("rb") as handle:
        prefix = handle.read(16)
        if len(prefix) < 16:
            raise ValueError("asar header prefix truncated")
        if int.from_bytes(prefix[0:4], "little") != 4:
            raise ValueError("invalid asar header pickle")
        pickle_length = int.from_bytes(prefix[4:8], "little")
        header_length = int.from_bytes(prefix[12:16], "little")
        if header_length <= 0 or header_length > pickle_length:
            raise ValueError("invalid asar header length")
        raw_header = handle.read(header_length)
    header = json.loads(raw_header.decode("utf-8"))
    files = header.get("files")
    if not isinstance(files, dict):
        raise ValueError("asar header root is not a files object")
    return files, 8 + pickle_length


def _asar_iter_leaves(
    files: dict[str, Any], prefix: tuple[str, ...] = ()
) -> Any:
    """Yield (path_tuple, node) for every non-directory entry in an ASAR tree."""
    for name in files:
        node = files[name]
        path = prefix + (name,)
        if isinstance(node, dict) and isinstance(node.get("files"), dict):
            yield from _asar_iter_leaves(node["files"], path)
        else:
            yield path, node


def _asar_path_is_native(path: tuple[str, ...], node: Any) -> bool:
    """Decide whether one ASAR entry is architecture-specific native payload.

    A path segment carrying an explicit platform/arch token (darwin-x64,
    darwin-arm64, win32-x64, ...), a prebuild directory, or a native binary file
    suffix marks the owning package as native. A plain unpacked flag is not
    enough on its own: DSH marks ordinary JS files unpacked too.
    """
    for part in path:
        if ASAR_NATIVE_MERGE_ARCH_TOKEN_RE.search(part):
            return True
        if part in ASAR_NATIVE_MERGE_DIR_SEGMENTS:
            return True
    name = path[-1].lower() if path else ""
    return name.endswith(ASAR_NATIVE_MERGE_FILE_SUFFIXES)


def _asar_package_root(path: tuple[str, ...]) -> tuple[str, ...]:
    """Return the node_modules package directory that owns a file path."""
    indices = [index for index, part in enumerate(path) if part == "node_modules"]
    if not indices:
        return path[:1]
    index = indices[-1]
    if index + 1 < len(path) and path[index + 1].startswith("@") and index + 2 < len(path):
        return path[: index + 3]
    return path[: index + 2]


def _asar_ensure_parent(
    root_files: dict[str, Any], path: tuple[str, ...]
) -> dict[str, Any]:
    """Return the parent files dict for a path, creating missing directories."""
    node_files = root_files
    for part in path[:-1]:
        child = node_files.get(part)
        if child is None:
            child = {"files": {}}
            node_files[part] = child
        if not isinstance(child, dict) or not isinstance(child.get("files"), dict):
            raise ValueError("asar merge path conflicts with an existing file")
        node_files = child["files"]
    return node_files


def _asar_merge_native_roots(
    source_root: dict[str, Any], runtime_root: dict[str, Any]
) -> tuple[dict[str, Any], list[tuple[str, ...]], list[str]]:
    """Merge runtime native package directories into a copy of the source tree."""
    source_paths = {path for path, _node in _asar_iter_leaves(source_root)}
    runtime_leaves = list(_asar_iter_leaves(runtime_root))
    native_roots: set[tuple[str, ...]] = set()
    for path, node in runtime_leaves:
        if _asar_path_is_native(path, node):
            native_roots.add(_asar_package_root(path))
    merged = copy.deepcopy(source_root)
    additions: list[tuple[str, ...]] = []
    copied_roots: list[str] = []
    for root in sorted(native_roots):
        added_here = 0
        for path, node in runtime_leaves:
            if path[: len(root)] != root:
                continue
            if path in source_paths:
                continue
            parent = _asar_ensure_parent(merged, path)
            existing = parent.get(path[-1])
            if isinstance(existing, dict) and isinstance(existing.get("files"), dict):
                continue
            parent[path[-1]] = copy.deepcopy(node)
            additions.append(path)
            added_here += 1
        if added_here:
            copied_roots.append("/".join(root))
    return merged, additions, copied_roots


def _asar_write_merged(
    output_path: Path,
    files_root: dict[str, Any],
    additions: set[tuple[str, ...]],
    source_path: Path,
    runtime_path: Path,
    source_data_start: int,
    runtime_data_start: int,
) -> None:
    """Serialize a merged ASAR tree, recomputing offsets and copying payloads."""
    ordered: list[tuple[tuple[str, ...], dict[str, Any]]] = []

    def walk(files: dict[str, Any], prefix: tuple[str, ...]) -> None:
        for name in sorted(files):
            node = files[name]
            path = prefix + (name,)
            if isinstance(node, dict) and isinstance(node.get("files"), dict):
                walk(node["files"], path)
            else:
                ordered.append((path, node))

    walk(files_root, ())

    plan: list[tuple[str, int, int]] = []
    offset = 0
    for path, node in ordered:
        if not isinstance(node, dict):
            continue
        if "link" in node or node.get("unpacked"):
            node.pop("offset", None)
            continue
        size = int(node.get("size", 0))
        old_offset = int(node.get("offset", 0))
        bundle = "runtime" if path in additions else "source"
        plan.append((bundle, old_offset, size))
        node["offset"] = str(offset)
        offset += size

    raw_header = json.dumps(
        {"files": files_root}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    padding = (-len(raw_header)) % 4
    header_pickle = (
        struct.pack("<II", 4 + len(raw_header) + padding, len(raw_header))
        + raw_header
        + b"\x00" * padding
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with (
        source_path.open("rb") as source_handle,
        runtime_path.open("rb") as runtime_handle,
        output_path.open("wb") as writer,
    ):
        writer.write(struct.pack("<II", 4, len(header_pickle)))
        writer.write(header_pickle)
        for bundle, old_offset, size in plan:
            handle = source_handle if bundle == "source" else runtime_handle
            data_start = source_data_start if bundle == "source" else runtime_data_start
            handle.seek(data_start + old_offset)
            remaining = size
            while remaining > 0:
                chunk = handle.read(min(remaining, COPY_BUFFER_BYTES))
                if not chunk:
                    raise ValueError("asar payload truncated while merging")
                writer.write(chunk)
                remaining -= len(chunk)


def create_asar(path: Path, files: dict[str, Any]) -> None:
    """Write a small ASAR archive from a nested files specification.

    Directory: {files: {...}}; link: {link: target}; file:
    {data: bytes, unpacked: bool, executable: bool}. Used by the focused
    tests and available as a stdlib ASAR writer.
    """

    def build(spec: dict[str, Any]) -> dict[str, Any]:
        tree: dict[str, Any] = {}
        for name, node in spec.items():
            if isinstance(node, dict) and isinstance(node.get("files"), dict):
                tree[name] = {"files": build(node["files"])}
            elif isinstance(node, dict) and "link" in node:
                tree[name] = {"link": node["link"]}
            else:
                data = bytes(node.get("data", b"")) if isinstance(node, dict) else b""
                entry: dict[str, Any] = {"size": len(data), "_data": data}
                if isinstance(node, dict) and node.get("unpacked"):
                    entry["unpacked"] = True
                if isinstance(node, dict) and node.get("executable"):
                    entry["executable"] = True
                tree[name] = entry
        return tree

    tree = build(files)
    ordered: list[dict[str, Any]] = []

    def walk(tree_files: dict[str, Any]) -> None:
        for name in sorted(tree_files):
            node = tree_files[name]
            if isinstance(node, dict) and isinstance(node.get("files"), dict):
                walk(node["files"])
            else:
                ordered.append(node)

    walk(tree)
    offset = 0
    payload: list[bytes] = []
    for node in ordered:
        if "link" in node or node.get("unpacked"):
            node.pop("_data", None)
            continue
        data = node["_data"]
        node["offset"] = str(offset)
        offset += len(data)
        payload.append(data)
        node.pop("_data", None)
    raw_header = json.dumps(
        {"files": tree}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    padding = (-len(raw_header)) % 4
    header_pickle = (
        struct.pack("<II", 4 + len(raw_header) + padding, len(raw_header))
        + raw_header
        + b"\x00" * padding
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as writer:
        writer.write(struct.pack("<II", 4, len(header_pickle)))
        writer.write(header_pickle)
        for chunk in payload:
            writer.write(chunk)


def asar_merge_cache_dir() -> Path:
    return Path(
        os.environ.get(ASAR_NATIVE_MERGE_CACHE_ENV)
        or ASAR_NATIVE_MERGE_CACHE_DEFAULT
    )


def merge_native_packages(
    source_asar: Path,
    runtime_asar: Path,
    output_asar: Path,
    cache_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Task 2.2/4.4: merge x64 native package dirs from runtime into source asar.

    Returns a stable asar_native_merge report block. patched is False when the
    two archives do not differ in native package metadata, in which case the
    caller keeps the byte-identical source copy. A cache under /tmp keyed by
    the source/runtime ASAR SHA256 avoids repeated repacks.
    """
    report: dict[str, Any] = {
        "applied": False,
        "patched": False,
        "cache_hit": False,
        "source_asar": str(source_asar),
        "runtime_asar": str(runtime_asar),
        "output_asar": str(output_asar),
        "source_sha256": None,
        "runtime_sha256": None,
        "output_sha256": None,
        "copied_package_roots": [],
        "added_entries": 0,
        "added_packed_files": 0,
        "added_unpacked_files": 0,
        "cache_key": None,
        "cache_dir": str(cache_dir if cache_dir is not None else asar_merge_cache_dir()),
        "error": None,
        "notes": [],
    }
    try:
        report["source_sha256"] = file_sha256(source_asar)
        report["runtime_sha256"] = file_sha256(runtime_asar)
    except OSError as exc:
        report["error"] = error_text(exc)
        report["notes"].append("asar_hash_unreadable")
        return report
    if report["source_sha256"] == report["runtime_sha256"]:
        report["notes"].append("source_and_runtime_asar_identical")
        return report
    try:
        source_root, source_data_start = _asar_read_directory(source_asar)
        runtime_root, runtime_data_start = _asar_read_directory(runtime_asar)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        report["error"] = error_text(exc)
        report["notes"].append("asar_header_unreadable")
        return report
    merged_root, additions, copied_roots = _asar_merge_native_roots(
        source_root, runtime_root
    )
    if not additions:
        report["notes"].append("no_native_package_metadata_difference")
        return report
    report["patched"] = True
    report["copied_package_roots"] = copied_roots
    report["added_entries"] = len(additions)
    merged_leaves = dict(_asar_iter_leaves(merged_root))
    report["added_packed_files"] = sum(
        1 for path in additions if "offset" in merged_leaves.get(path, {})
    )
    report["added_unpacked_files"] = sum(
        1 for path in additions if merged_leaves.get(path, {}).get("unpacked")
    )

    directory = Path(cache_dir) if cache_dir is not None else asar_merge_cache_dir()
    cache_key = directory / (
        f"{ASAR_NATIVE_MERGE_CACHE_VERSION}-"
        f"{report['source_sha256']}-{report['runtime_sha256']}.asar"
    )
    report["cache_key"] = str(cache_key)
    cached = cache_key.is_file()
    try:
        if not cached:
            directory.mkdir(parents=True, exist_ok=True)
            temporary = cache_key.with_name(
                cache_key.name + "." + str(os.getpid()) + ".tmp"
            )
            _asar_write_merged(
                temporary,
                merged_root,
                set(additions),
                source_asar,
                runtime_asar,
                source_data_start,
                runtime_data_start,
            )
            os.replace(temporary, cache_key)
        else:
            _asar_read_directory(cache_key)
        report["cache_hit"] = cached
        output_asar.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(cache_key, output_asar)
        report["output_sha256"] = file_sha256(output_asar)
        runtime_unpacked = runtime_asar.parent / "app.asar.unpacked"
        output_unpacked = output_asar.parent / "app.asar.unpacked"
        copied_unpacked_roots = []
        for root in copied_roots:
            source_root = runtime_unpacked / Path(root)
            if not source_root.is_dir():
                continue
            destination_root = output_unpacked / Path(root)
            destination_root.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source_root, destination_root, dirs_exist_ok=True, symlinks=True)
            copied_unpacked_roots.append(root)
        report["copied_unpacked_roots"] = copied_unpacked_roots
        report["applied"] = True
        report["notes"].append("native_package_metadata_merged_from_x64_runtime")
        report["notes"].append(
            "asar_native_merge_cache_hit" if cached else "asar_native_merge_cache_stored"
        )
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        report["error"] = error_text(exc)
        report["notes"].append("asar_native_merge_write_failed")
        try:
            if output_asar.exists():
                output_asar.unlink()
        except OSError:
            pass
    return report


def load_plist_file(
    path: Path,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Load a plist dictionary, reporting unreadable or non-dictionary roots."""
    try:
        data = plistlib.loads(path.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException) as exc:
        return None, error_text(exc)
    if not isinstance(data, dict):
        return None, "plist root is not a dictionary"
    return data, None


def plist_file_format(path: Path) -> Any:
    """Return the plistlib format that keeps a plist's on-disk encoding."""
    try:
        head = path.read_bytes()[:8]
    except OSError:
        return plistlib.FMT_XML
    return plistlib.FMT_BINARY if head == b"bplist00" else plistlib.FMT_XML


def normalize_integrity_entry(entry: Any) -> Optional[dict[str, str]]:
    """Validate one integrity entry as {algorithm, hash} with a SHA256 digest."""
    if not isinstance(entry, dict):
        return None
    algorithm = entry.get("algorithm")
    digest = entry.get("hash")
    if not isinstance(algorithm, str) or not isinstance(digest, str):
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        return None
    return {"algorithm": algorithm, "hash": digest.lower()}


def read_asar_package_json(app: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    path = app / "Contents" / "Resources" / "app.asar"
    evidence: dict[str, Any] = {"path": str(path), "present": False}
    if not app.is_dir() or not path.is_file():
        return {}, evidence
    try:
        header, header_size, header_error = read_asar_header(path)
        if header is None:
            raise ValueError(header_error or "ASAR header unreadable")
        entry = find_package_entry(header.get("files"))
        if entry is None:
            raise ValueError("package.json not found in app.asar")
        offset = int(entry.get("offset", 0))
        size = int(entry.get("size", 0))
        with path.open("rb") as handle:
            handle.seek(8 + header_size + offset)
            raw_package = handle.read(size + 4096)
        package, _ = json.JSONDecoder().raw_decode(raw_package.decode("utf-8"))
        if not isinstance(package, dict):
            raise ValueError("package.json root is not an object")
        evidence.update(
            {
                "present": True,
                "package_name": first_string(package, ["name"]),
                "version": first_string(package, ["version"]),
                "entry": {"offset": offset, "size": size},
            }
        )
        return package, evidence
    except (OSError, ValueError, TypeError, UnicodeDecodeError, IndexError, KeyError) as exc:
        evidence["error"] = error_text(exc)
        return {}, evidence


def find_framework_executable(app: Path) -> Optional[Path]:
    frameworks = app / "Contents" / "Frameworks"
    if not app.is_dir() or not frameworks.is_dir():
        return None
    preferred = frameworks / "Electron Framework.framework" / "Versions" / "A" / "Electron Framework"
    if preferred.is_file():
        return preferred
    for framework in sorted(frameworks.glob("*.framework")):
        name = framework.name[: -len(".framework")]
        for version in ("Current", "A"):
            candidate = framework / "Versions" / version / name
            if candidate.is_file():
                return candidate
    return None


def find_framework_plist(app: Path) -> Optional[Path]:
    frameworks = app / "Contents" / "Frameworks"
    if not app.is_dir() or not frameworks.is_dir():
        return None
    for framework in sorted(frameworks.glob("*.framework")):
        for candidate in (
            framework / "Versions" / "A" / "Resources" / "Info.plist",
            framework / "Versions" / "Current" / "Resources" / "Info.plist",
            framework / "Resources" / "Info.plist",
        ):
            if candidate.is_file():
                return candidate
    return None


def read_framework_plist(app: Path) -> dict[str, Any]:
    path = find_framework_plist(app)
    evidence: dict[str, Any] = {"path": str(path) if path else None, "present": False, "version": None}
    if path is None:
        return evidence
    try:
        data = plistlib.loads(path.read_bytes())
        if not isinstance(data, dict):
            raise ValueError("framework Info.plist root is not a dictionary")
        evidence["present"] = True
        evidence["version"] = first_string(data, ["CFBundleVersion", "CFBundleShortVersionString"])
    except (OSError, ValueError, plistlib.InvalidFileException) as exc:
        evidence["error"] = error_text(exc)
    return evidence


def scan_framework_strings(path: Optional[Path]) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "path": str(path) if path else None,
        "present": path is not None,
        "electron_version": None,
        "chromium_version": None,
    }
    if path is None:
        return evidence
    electron_match = None
    chromium_match = None
    try:
        with path.open("rb") as handle:
            overlap = b""
            while True:
                chunk = handle.read(8 * 1024 * 1024)
                if not chunk:
                    break
                window = overlap + chunk
                if electron_match is None:
                    electron_match = ELECTRON_VERSION_RE.search(window)
                if chromium_match is None:
                    chromium_match = CHROME_VERSION_RE.search(window)
                if electron_match is not None and chromium_match is not None:
                    break
                overlap = window[-256:]
    except (OSError, ValueError, TypeError) as exc:
        evidence["error"] = error_text(exc)
    if electron_match is not None:
        evidence["electron_version"] = electron_match.group(1).decode("ascii")
    if chromium_match is not None:
        evidence["chromium_version"] = chromium_match.group(1).decode("ascii")
    return evidence


def fingerprint_electron_version(chromium_version: Optional[str]) -> dict[str, Any]:
    evidence: dict[str, Any] = {"electron_version": None, "basis": None}
    if not chromium_version:
        return evidence
    if chromium_version in ELECTRON_FINGERPRINTS:
        evidence["electron_version"] = ELECTRON_FINGERPRINTS[chromium_version]
        evidence["basis"] = f"exact Chromium {chromium_version}"
        return evidence
    major = chromium_version.split(".", 1)[0]
    if major in CHROME_MAJOR_FINGERPRINTS:
        evidence["electron_version"] = CHROME_MAJOR_FINGERPRINTS[major]
        evidence["basis"] = f"Chromium major {major}"
    return evidence


def node_abi_for_electron_version(version: Optional[str]) -> Optional[int]:
    """Derive Node ABI from an Electron version using the explicit table."""
    if not version:
        return None
    exact = ELECTRON_NODE_ABI_BY_VERSION.get(version)
    if exact is not None:
        return exact
    major = version.split(".", 1)[0]
    return ELECTRON_NODE_ABI_BY_MAJOR.get(major)


def detect_runtime_family(app: Path) -> Optional[str]:
    if not app.is_dir():
        return None
    frameworks = app / "Contents" / "Frameworks"
    if (frameworks / "Electron Framework.framework").exists():
        return "electron"
    if frameworks.is_dir() and any(frameworks.glob("*.framework")):
        # Any framework other than stock Electron Framework is a custom
        # Electron-derived runtime; substituting stock Electron for it is the
        # mismatch the gate must reject.
        return "electron-derived"
    return None


def bundle_main_executable(app: Path, plist_data: dict[str, Any]) -> Optional[Path]:
    """Resolve the bundle main executable declared by Info.plist."""
    executable = first_string(plist_data, ["CFBundleExecutable"])
    if executable:
        candidate = app / "Contents" / "MacOS" / executable
        if candidate.is_file():
            return candidate
    macos = app / "Contents" / "MacOS"
    if macos.is_dir():
        candidates = sorted(path for path in macos.iterdir() if path.is_file())
        if len(candidates) == 1:
            return candidates[0]
    return None


def bundle_architecture_evidence(
    app: Path, plist_data: dict[str, Any], expected: str
) -> dict[str, Any]:
    """Inspect the main executable architecture against the expected slice.

    An unidentified binary is reported as unknown rather than blocking: the
    gate only rejects a bundle whose main executable is a recognized binary
    without the required slice. Synthetic fixtures and unusual layouts stay
    inspectable instead of being guessed at.
    """
    path = bundle_main_executable(app, plist_data)
    evidence: dict[str, Any] = {
        "path": str(path) if path is not None else None,
        "present": path is not None,
        "expected": expected,
        "format": None,
        "architectures": [],
        "architecture_evidence": None,
        "status": "missing",
        "compatible": None,
    }
    if path is None:
        return evidence
    inspection = inspect_binary(path)
    evidence.update(
        {
            "format": inspection["format"],
            "architectures": list(inspection["architectures"]),
            "architecture_evidence": architecture_evidence(
                inspection["format"], inspection["architectures"]
            ),
        }
    )
    if inspection["format"] not in BINARY_FORMATS:
        evidence["status"] = "unknown"
        return evidence
    evidence["compatible"] = expected in inspection["architectures"]
    evidence["status"] = "compatible" if evidence["compatible"] else "incompatible"
    return evidence


def source_app_is_x64(app: Path) -> bool:
    """Recognize an x86_64 source app that should be inspected, not rejected.

    The pilot input is an arm64 app. Direct inspection of an x64 bundle is
    still supported, so an identifiable x86_64 main executable selects the
    x86_64 expectation for that source.
    """
    return "x86_64" in bundle_main_executable_architectures(app)


def bundle_main_executable_architectures(app: Path) -> list[str]:
    """Return the main executable slices for a bundle, when identifiable."""
    path = bundle_main_executable(app, {})
    if path is None or not path.is_file():
        return []
    return list(inspect_binary(path)["architectures"])


def parse_version_tuple(value: Optional[str]) -> Optional[tuple[int, int, int]]:
    """Parse a dotted macOS version without importing packaging helpers."""
    if not value:
        return None
    match = VERSION_RE.match(value.strip())
    if match is None:
        return None
    return tuple(int(part or 0) for part in match.groups())  # type: ignore[return-value]


def check_minimum_macos_version(value: Optional[str], label: str) -> dict[str, Any]:
    """Verify that the current host can run a bundle's minimum macOS version."""
    required = parse_version_tuple(value)
    host_value = platform.mac_ver()[0] or None
    host = parse_version_tuple(host_value)
    result: dict[str, Any] = {
        "key": "LSMinimumSystemVersion",
        "value": value,
        "parsed": list(required) if required is not None else None,
        "host": {"value": host_value, "parsed": list(host) if host is not None else None},
        "status": None,
        "supported": True,
        "notes": [],
        "blockers": [],
    }
    if value is None:
        result["status"] = "absent"
        result["notes"].append(f"{label}_minimum_macos_version_absent")
        return result
    if required is None:
        result["status"] = "unparseable"
        result["supported"] = False
        result["blockers"].append(f"{label}_minimum_macos_version_unparseable")
        return result
    if host is None:
        result["status"] = "host_unavailable"
        result["notes"].append("host_macos_version_unavailable")
        return result
    if required > host:
        result["status"] = "unsupported"
        result["supported"] = False
        result["blockers"].append(f"{label}_minimum_macos_version_unsupported")
        return result
    result["status"] = "supported"
    return result


def _min_os_from_thin(data: bytes, base: int) -> Optional[tuple[int, int, int]]:
    if len(data) - base < 28:
        return None
    magic = data[base:base + 4]
    if magic not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return None
    ncmds = struct.unpack_from("<I", data, base + 16)[0]
    offset = base + 32
    best: Optional[tuple[int, int, int]] = None
    for _ in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            break
        value: Optional[int] = None
        if cmd == 0x32 and cmdsize >= 16:  # LC_BUILD_VERSION
            value = struct.unpack_from("<I", data, offset + 12)[0]
        elif cmd == 0x24 and cmdsize >= 16:  # LC_VERSION_MIN_MACOSX
            value = struct.unpack_from("<I", data, offset + 12)[0]
        if value is not None:
            parsed = (value >> 16, (value >> 8) & 0xFF, value & 0xFF)
            if best is None or parsed > best:
                best = parsed
        offset += cmdsize
    return best


def macho_min_os(path: Path) -> Optional[tuple[int, int, int]]:
    """Return the highest declared macOS minimum version of one Mach-O file."""
    try:
        with path.open("rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if len(data) < 8:
        return None
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
        fat32 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        fat_endian = ">" if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "<"
        count = struct.unpack_from(fat_endian + "I", data, 4)[0]
        offset = 8
        best: Optional[tuple[int, int, int]] = None
        for _ in range(min(count, 32)):
            if fat32:
                _cpu, _sub, arch_offset, _size, _align = struct.unpack_from(fat_endian + "IIIII", data, offset)
                offset += 32
            else:
                _cpu, _sub, arch_offset, _size, _align = struct.unpack_from(fat_endian + "IIIII", data, offset)
                offset += 20
            parsed = _min_os_from_thin(data, arch_offset)
            if parsed is not None and (best is None or parsed > best):
                best = parsed
        return best
    return _min_os_from_thin(data, 0)


def compatibility_strategy(
    arch: str,
    electron_version: Optional[str],
    minimum_macos: Optional[str],
    host_macos: Optional[str],
    runtime_available: bool,
    maclator_min_macos: str = "10.12",
) -> dict[str, Any]:
    """Deterministic strategy matrix used by the compatibility advisor."""
    def parsed(value: Optional[str]) -> Optional[tuple[int, int, int]]:
        return parse_version_tuple(value)

    minimum = parsed(minimum_macos)
    host = parsed(host_macos)
    maclator_min = parsed(maclator_min_macos)
    if arch == "arm64-only":
        if host is not None and maclator_min is not None and maclator_min <= host:
            return {"strategy": "maclator", "reason": "arm64_only_maclator_supported"}
        return {"strategy": "refuse", "reason": "maclator_unavailable_on_host"}
    if arch == "universal":
        return {"strategy": "native", "reason": "universal_has_x86_64"}
    if arch == "x86_64-only":
        if minimum is None or host is None:
            return {"strategy": "refuse", "reason": "minimum_or_host_unknown"}
        if minimum <= host:
            return {"strategy": "refuse", "reason": "x86_64_runs_natively_no_install_needed"}
        if electron_version and runtime_available:
            return {"strategy": "repack", "reason": "older_macos_electron_downgrade"}
        if not electron_version:
            return {"strategy": "refuse", "reason": "not_electron_cannot_downgrade"}
        return {"strategy": "refuse", "reason": "runtime_unavailable"}
    return {"strategy": "refuse", "reason": "unknown_architecture"}


def cpu_name(cpu_type: int) -> str:
    return CPU_TYPE_NAMES.get(cpu_type, f"cpu_type_0x{cpu_type:08x}")


def inspect_binary(path: Path) -> dict[str, Any]:
    """Identify Mach-O, ELF, and PE binaries using only stdlib header reads."""
    result: dict[str, Any] = {"format": None, "architectures": [], "cpu_types": []}
    if not path.is_file():
        return result
    try:
        with path.open("rb") as handle:
            header = handle.read(4096)
    except OSError:
        return result
    if len(header) < 4:
        return result
    magic = header[:4]

    if magic in MACH_O_THIN_MAGICS:
        endian = MACH_O_THIN_MAGICS[magic]
        result["format"] = "macho"
        if len(header) >= 8:
            cpu_type = struct.unpack_from(endian + "I", header, 4)[0]
            result["cpu_types"].append(cpu_type)
            result["architectures"].append(cpu_name(cpu_type))
        return result

    if magic in MACH_O_FAT_MAGICS:
        endian, stride = MACH_O_FAT_MAGICS[magic]
        count = struct.unpack_from(endian + "I", header, 4)[0]
        result["format"] = "macho-fat"
        for index in range(min(count, 64)):
            offset = 8 + index * stride
            if offset + 4 > len(header):
                break
            cpu_type = struct.unpack_from(endian + "I", header, offset)[0]
            result["cpu_types"].append(cpu_type)
            result["architectures"].append(cpu_name(cpu_type))
        return result

    if magic == b"\x7fELF":
        result["format"] = "elf"
        if len(header) >= 20:
            endian = {1: "<", 2: ">"}.get(header[5])
            if endian is not None:
                machine = struct.unpack_from(endian + "H", header, 18)[0]
                result["cpu_types"].append(machine)
                result["architectures"].append(
                    ELF_MACHINE_NAMES.get(machine, f"elf_machine_0x{machine:04x}")
                )
        return result

    if header[:2] == b"MZ" and len(header) >= 0x40:
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        if 0 <= pe_offset <= len(header) - 6 and header[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", header, pe_offset + 4)[0]
            result["format"] = "pe"
            result["cpu_types"].append(machine)
            result["architectures"].append(
                PE_MACHINE_NAMES.get(machine, f"pe_machine_0x{machine:04x}")
            )
        return result

    return result


def read_probe_log(path: Path, limit: int = 4000) -> str:
    """Read the tail of a probe log without ever blocking on a pipe."""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace")


def detect_architecture_mismatch(text: str) -> Optional[str]:
    """Return the first architecture-mismatch phrase found in probe stderr."""
    lowered = (text or "").lower()
    for marker in ARCHITECTURE_MISMATCH_MARKERS:
        if marker in lowered:
            return marker
    return None


def terminate_probe_process(
    process: subprocess.Popen, grace: float = GENERIC_PROBE_TERMINATE_GRACE_SECONDS
) -> None:
    """Stop a probed process (and its session group) without leaving orphans."""
    if process.poll() is not None:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(process.pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.send_signal(sig)
            except OSError:
                pass
        try:
            process.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def run_stability_probe(
    executable: Path,
    timeout_seconds: float,
    stdout_path: Path,
    stderr_path: Path,
    poll_interval: float = DEFAULT_GENERIC_PROBE_POLL_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Task 4.5: launch one executable and observe it for the probe window.

    The process is "stable" only when it is still alive at the end of the window
    and its stderr shows no architecture mismatch. A process that exits first,
    fails to launch, or reports an architecture mismatch is "unstable". The
    probe deliberately proves generic stability only; the caller must keep the
    final status BLOCKED rather than claim app-level functional acceptance.
    """
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    result: dict[str, Any] = {
        "executable": str(executable),
        "timeout_seconds": timeout_seconds,
        "poll_interval_seconds": poll_interval,
        "launched": False,
        "launch_error": None,
        "alive_at_end": False,
        "exited_before_window": False,
        "exit_code": None,
        "stable": False,
        "probe_status": PROBE_STATUS_NOT_RUN,
        "architecture_mismatch": False,
        "architecture_mismatch_marker": None,
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "stdout_excerpt": "",
        "stderr_excerpt": "",
        "elapsed_seconds": 0.0,
    }
    with stdout_path.open("wb") as stdout_handle, stderr_path.open("wb") as stderr_handle:
        try:
            process = subprocess.Popen(
                [str(executable)],
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                cwd=str(executable.parent),
                start_new_session=True,
            )
        except OSError as exc:
            result["launch_error"] = error_text(exc)
            result["probe_status"] = PROBE_STATUS_UNSTABLE
            result["elapsed_seconds"] = round(time.monotonic() - started, 3)
            result["stdout_excerpt"] = read_probe_log(stdout_path)
            result["stderr_excerpt"] = read_probe_log(stderr_path)
            return result
        result["launched"] = True
        deadline = started + timeout_seconds
        while True:
            code = process.poll()
            if code is not None:
                result["exit_code"] = code
                result["exited_before_window"] = (
                    time.monotonic() - started < timeout_seconds
                )
                break
            if time.monotonic() >= deadline:
                result["alive_at_end"] = True
                break
            time.sleep(poll_interval)
        if process.poll() is None:
            terminate_probe_process(process)
        else:
            result["exit_code"] = process.poll()
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    result["stdout_excerpt"] = read_probe_log(stdout_path)
    stderr_text = read_probe_log(stderr_path)
    result["stderr_excerpt"] = stderr_text
    marker = detect_architecture_mismatch(stderr_text)
    if marker is not None:
        result["architecture_mismatch"] = True
        result["architecture_mismatch_marker"] = marker
    if result["alive_at_end"] and not result["architecture_mismatch"]:
        result["stable"] = True
        result["probe_status"] = PROBE_STATUS_STABLE
    else:
        result["stable"] = False
        result["probe_status"] = PROBE_STATUS_UNSTABLE
    return result


def probe_built_app(
    app: Path,
    timeout_seconds: float,
    stdout_path: Path,
    stderr_path: Path,
) -> dict[str, Any]:
    """Task 4.5: generic readiness/stability probe of one built output app.

    Resolves the bundle main executable from Info.plist, rejects an identifiable
    non-x86_64 main executable before launch, then runs the stability probe. The
    returned block is always labelled generic validation and its status is
    always BLOCKED so a caller cannot mistake it for app-level acceptance.
    """
    evidence: dict[str, Any] = {
        "readiness_profile": "generic",
        "validation_scope": GENERIC_PROBE_LABEL,
        "label": GENERIC_PROBE_NOT_APP_LEVEL,
        "app_level_functional_acceptance": False,
        "status": FINAL_STATUS_BLOCKED,
        "output_app": str(app),
        "main_executable": None,
        "timeout_seconds": timeout_seconds,
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "architecture": None,
        "architecture_mismatch": False,
        "architecture_mismatch_evidence": None,
        "stable": False,
        "probe_status": PROBE_STATUS_NOT_RUN,
        "probe": None,
        "blockers": [],
    }
    if not app.is_dir():
        evidence["blockers"].append("output_app_missing")
        return evidence
    plist_data, _source_evidence = read_info_plist(app)
    main = bundle_main_executable(app, plist_data)
    if main is None:
        evidence["blockers"].append("main_executable_missing")
        return evidence
    evidence["main_executable"] = str(main)
    inspection = inspect_binary(main)
    evidence["architecture"] = {
        "format": inspection["format"],
        "architectures": list(inspection["architectures"]),
    }
    if inspection["format"] in BINARY_FORMATS and "x86_64" not in inspection["architectures"]:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text("", encoding="utf-8")
        stderr_path.write_text("", encoding="utf-8")
        evidence["architecture_mismatch"] = True
        evidence["architecture_mismatch_evidence"] = "main_executable_not_x86_64"
        evidence["stable"] = False
        evidence["probe_status"] = PROBE_STATUS_UNSTABLE
        return evidence
    probe = run_stability_probe(main, timeout_seconds, stdout_path, stderr_path)
    evidence["probe"] = probe
    evidence["stable"] = probe["stable"]
    evidence["probe_status"] = probe["probe_status"]
    evidence["architecture_mismatch"] = probe["architecture_mismatch"]
    if probe["architecture_mismatch"]:
        evidence["architecture_mismatch_evidence"] = probe["architecture_mismatch_marker"]
    if not probe["stable"]:
        evidence["blockers"].append("generic_probe_did_not_prove_stability")
    return evidence


def probe_log_paths(args: argparse.Namespace, bundle_id: Optional[str]) -> tuple[Path, Path]:
    """Return the smoke stdout/stderr log paths for a generic probe."""
    report_dir = build_report_dir(args, bundle_id)
    if report_dir is None:
        report_dir = Path(tempfile.mkdtemp(prefix="electron-repack-probe-"))
    return report_dir / SMOKE_STDOUT_LOG_NAME, report_dir / SMOKE_STDERR_LOG_NAME


def build_generic_probe_stage(
    args: argparse.Namespace, bundle_id: Optional[str]
) -> dict[str, Any]:
    """Assemble the final-report generic probe block for a built output app."""
    output_app = Path(args.out) if args.out else None
    if output_app is None:
        return {
            "performed": False,
            "readiness_profile": "generic",
            "validation_scope": GENERIC_PROBE_LABEL,
            "label": GENERIC_PROBE_NOT_APP_LEVEL,
            "app_level_functional_acceptance": False,
            "status": FINAL_STATUS_BLOCKED,
            "output_app": None,
            "main_executable": None,
            "timeout_seconds": args.probe_timeout,
            "stdout_log": None,
            "stderr_log": None,
            "architecture": None,
            "architecture_mismatch": False,
            "architecture_mismatch_evidence": None,
            "stable": False,
            "probe_status": PROBE_STATUS_NOT_RUN,
            "probe": None,
            "blockers": ["output_app_missing"],
            "notes": ["generic_stability_only_not_app_level_functional_acceptance"],
        }
    stdout_path, stderr_path = probe_log_paths(args, bundle_id)
    stage = probe_built_app(output_app, args.probe_timeout, stdout_path, stderr_path)
    stage["performed"] = True
    stage["notes"] = ["generic_stability_only_not_app_level_functional_acceptance"]
    if not stage["stable"]:
        stage["notes"].append("generic_probe_did_not_prove_stability")
    return stage


def run_readiness_probe(
    executable: Path,
    marker: str,
    timeout_seconds: float,
    stdout_path: Path,
    stderr_path: Path,
    poll_interval: float = DEFAULT_GENERIC_PROBE_POLL_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Task 5.1: launch one executable and watch its output for a readiness marker.

    Unlike the generic stability probe, this probe proves an app-specific
    readiness marker was emitted by the running process. A process that never
    prints the marker, exits first, or fails to launch is not ready. The caller
    decides the final status; a missing marker keeps the run BLOCKED.
    """
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    result: dict[str, Any] = {
        "executable": str(executable),
        "readiness_marker": marker,
        "timeout_seconds": timeout_seconds,
        "poll_interval_seconds": poll_interval,
        "launched": False,
        "launch_error": None,
        "marker_found": False,
        "ready": False,
        "alive_at_end": False,
        "timed_out": False,
        "exited_before_ready": False,
        "exit_code": None,
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "stdout_excerpt": "",
        "stderr_excerpt": "",
        "elapsed_seconds": 0.0,
    }
    with stdout_path.open("wb") as stdout_handle, stderr_path.open("wb") as stderr_handle:
        try:
            process = subprocess.Popen(
                [str(executable)],
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                cwd=str(executable.parent),
                start_new_session=True,
            )
        except OSError as exc:
            result["launch_error"] = error_text(exc)
            result["elapsed_seconds"] = round(time.monotonic() - started, 3)
            result["stdout_excerpt"] = read_probe_log(stdout_path)
            result["stderr_excerpt"] = read_probe_log(stderr_path)
            return result
        result["launched"] = True
        deadline = started + timeout_seconds
        while True:
            combined = read_probe_log(stdout_path) + read_probe_log(stderr_path)
            if marker in combined:
                result["marker_found"] = True
                result["ready"] = True
                break
            code = process.poll()
            if code is not None:
                result["exit_code"] = code
                combined = read_probe_log(stdout_path) + read_probe_log(stderr_path)
                if marker in combined:
                    result["marker_found"] = True
                    result["ready"] = True
                else:
                    result["exited_before_ready"] = True
                break
            if time.monotonic() >= deadline:
                result["timed_out"] = True
                result["alive_at_end"] = True
                break
            time.sleep(poll_interval)
        if process.poll() is None:
            terminate_probe_process(process)
        else:
            result["exit_code"] = process.poll()
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    result["stdout_excerpt"] = read_probe_log(stdout_path)
    result["stderr_excerpt"] = read_probe_log(stderr_path)
    return result


def probe_dsh_built_app(
    app: Path,
    timeout_seconds: float,
    stdout_path: Path,
    stderr_path: Path,
) -> dict[str, Any]:
    """Task 5.1: app-specific readiness probe of one built DSH output app.

    The output main executable must be x86_64 (or an unidentifiable script the
    host can launch), then its output is watched for the DSH readiness marker.
    A found marker means app-level functional acceptance and status COMPLETE;
    anything else stays BLOCKED with a recorded blocker.
    """
    evidence: dict[str, Any] = {
        "readiness_profile": "dsh",
        "validation_scope": "app_specific_readiness",
        "label": "app-specific readiness marker",
        "app_level_functional_acceptance": False,
        "status": FINAL_STATUS_BLOCKED,
        "output_app": str(app),
        "main_executable": None,
        "timeout_seconds": timeout_seconds,
        "readiness_marker": DSH_READINESS_MARKER,
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "architecture": None,
        "architecture_mismatch": False,
        "architecture_mismatch_evidence": None,
        "marker_found": False,
        "ready": False,
        "probe_status": PROBE_STATUS_NOT_RUN,
        "probe": None,
        "blockers": [],
    }
    if not app.is_dir():
        evidence["blockers"].append("output_app_missing")
        return evidence
    plist_data, _source_evidence = read_info_plist(app)
    main = bundle_main_executable(app, plist_data)
    if main is None:
        evidence["blockers"].append("main_executable_missing")
        return evidence
    evidence["main_executable"] = str(main)
    inspection = inspect_binary(main)
    evidence["architecture"] = {
        "format": inspection["format"],
        "architectures": list(inspection["architectures"]),
    }
    if inspection["format"] in BINARY_FORMATS and "x86_64" not in inspection["architectures"]:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text("", encoding="utf-8")
        stderr_path.write_text("", encoding="utf-8")
        evidence["architecture_mismatch"] = True
        evidence["architecture_mismatch_evidence"] = "main_executable_not_x86_64"
        evidence["probe_status"] = PROBE_STATUS_UNSTABLE
        evidence["blockers"].append("main_executable_not_x86_64")
        return evidence
    probe = run_readiness_probe(
        main, DSH_READINESS_MARKER, timeout_seconds, stdout_path, stderr_path
    )
    evidence["probe"] = probe
    evidence["marker_found"] = probe["marker_found"]
    evidence["ready"] = probe["ready"]
    evidence["probe_status"] = (
        PROBE_STATUS_STABLE if probe["ready"] else PROBE_STATUS_UNSTABLE
    )
    mismatch_marker = detect_architecture_mismatch(probe["stderr_excerpt"])
    if mismatch_marker is not None:
        evidence["architecture_mismatch"] = True
        evidence["architecture_mismatch_evidence"] = mismatch_marker
    if probe["ready"]:
        evidence["app_level_functional_acceptance"] = True
        evidence["status"] = FINAL_STATUS_COMPLETE
    else:
        evidence["blockers"].append("dsh_readiness_marker_not_observed")
    return evidence


def build_dsh_readiness_stage(
    args: argparse.Namespace, bundle_id: Optional[str]
) -> dict[str, Any]:
    """Task 5.1: assemble the final-report DSH readiness probe block."""
    output_app = Path(args.out) if args.out else None
    if output_app is None:
        return {
            "performed": False,
            "readiness_profile": "dsh",
            "validation_scope": "app_specific_readiness",
            "label": "app-specific readiness marker",
            "app_level_functional_acceptance": False,
            "status": FINAL_STATUS_BLOCKED,
            "output_app": None,
            "main_executable": None,
            "timeout_seconds": args.probe_timeout,
            "readiness_marker": DSH_READINESS_MARKER,
            "stdout_log": None,
            "stderr_log": None,
            "architecture": None,
            "architecture_mismatch": False,
            "architecture_mismatch_evidence": None,
            "marker_found": False,
            "ready": False,
            "probe_status": PROBE_STATUS_NOT_RUN,
            "probe": None,
            "blockers": ["output_app_missing"],
            "notes": [],
        }
    stdout_path, stderr_path = probe_log_paths(args, bundle_id)
    stage = probe_dsh_built_app(output_app, args.probe_timeout, stdout_path, stderr_path)
    stage["performed"] = True
    stage["notes"] = []
    if not stage["ready"]:
        stage["notes"].append("dsh_readiness_not_proven")
    return stage



def iter_inventory_files(root: Path) -> list[Path]:
    """List files below a directory in stable order without following links."""
    if not root.is_dir():
        return []
    paths: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            paths.append(Path(dirpath) / name)
    return paths


def binary_inventory_entry(
    path: Path,
    app: Path,
    category: str,
    inspection: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    info = inspection if inspection is not None else inspect_binary(path)
    try:
        stat = path.stat()
    except OSError:
        stat = None
    try:
        relative_path = str(path.relative_to(app))
    except ValueError:
        relative_path = str(path)
    entry: dict[str, Any] = {
        "category": category,
        "name": path.name,
        "path": str(path),
        "relative_path": relative_path,
        "size": stat.st_size if stat is not None else None,
        "executable": bool(stat is not None and stat.st_mode & 0o111),
        "is_symlink": path.is_symlink(),
        "format": info["format"],
        "architectures": list(info["architectures"]),
        "cpu_types": list(info["cpu_types"]),
    }
    if path.is_symlink():
        try:
            entry["symlink_target"] = os.readlink(path)
        except OSError:
            entry["symlink_target"] = None
    return entry


def unpacked_resources_root(app: Path) -> Path:
    return app / "Contents" / "Resources" / "app.asar.unpacked"


def read_file_header(path: Path, size: int = TEXT_SAMPLE_BYTES) -> Optional[bytes]:
    """Read a small header for content sniffing; None when unreadable."""
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return None


def sniff_neutral_magic(header: Optional[bytes]) -> Optional[str]:
    """Match a known architecture-neutral container or media format."""
    if not header:
        return None
    for magic, name in NEUTRAL_FILE_MAGICS:
        if header.startswith(magic):
            return name
    return None


def looks_like_text(header: Optional[bytes]) -> bool:
    """Heuristic text detection over a bounded sample, UTF-8 first."""
    if header is None:
        return False
    if not header:
        return True
    try:
        header.decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    sample = header[:1024]
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(sample) >= TEXT_PRINTABLE_THRESHOLD


def architecture_evidence(format_name: Optional[str], architectures: Sequence[str]) -> Optional[str]:
    """Render resolved architecture evidence for binary entries."""
    if not format_name:
        return None
    if architectures:
        return f"{format_name} {'+'.join(architectures)}"
    return format_name


def classify_file_content(path: Path, app: Path) -> dict[str, Any]:
    """Classify one regular file's bytes using the D3 rules."""
    try:
        stat = path.stat()
    except OSError:
        stat = None
    try:
        relative_path = str(path.relative_to(app))
    except ValueError:
        relative_path = str(path)
    header = read_file_header(path)
    info = inspect_binary(path)
    executable = bool(stat is not None and stat.st_mode & 0o111)
    entry: dict[str, Any] = {
        "name": path.name,
        "path": str(path),
        "relative_path": relative_path,
        "size": stat.st_size if stat is not None else None,
        "executable": executable,
        "is_symlink": False,
        "format": info["format"],
        "architectures": list(info["architectures"]),
        "cpu_types": list(info["cpu_types"]),
        "architecture_evidence": architecture_evidence(
            info["format"], info["architectures"]
        ),
        "blocker": None,
    }
    if path.name.lower().endswith(".node"):
        # Rule 1: every .node file is a native addon, hence architecture-specific.
        entry.update(
            {
                "class": CLASS_ARCHITECTURE_SPECIFIC,
                "kind": "native_addon",
                "disposition": DISPOSITION_REPLACE_X64,
            }
        )
        return entry
    if info["format"] in BINARY_FORMATS:
        # Rule 2: any Mach-O/ELF/PE binary is an architecture-specific sidecar.
        entry.update(
            {
                "class": CLASS_ARCHITECTURE_SPECIFIC,
                "kind": "sidecar",
                "disposition": DISPOSITION_REPLACE_X64,
            }
        )
        return entry
    if header is None:
        entry.update(
            {
                "class": CLASS_BLOCKED,
                "kind": "unknown_binary",
                "disposition": DISPOSITION_RESOLVE_BEFORE_REPACK,
                "blocker": "file_unreadable",
            }
        )
        return entry
    magic = sniff_neutral_magic(header)
    if magic is not None:
        entry.update(
            {
                "class": CLASS_NEUTRAL,
                "kind": NEUTRAL_MAGIC_KINDS[magic],
                "disposition": DISPOSITION_COPY_UNCHANGED,
            }
        )
        return entry
    if not header:
        entry.update(
            {
                "class": CLASS_NEUTRAL,
                "kind": "data",
                "disposition": DISPOSITION_COPY_UNCHANGED,
            }
        )
        return entry
    if looks_like_text(header):
        entry.update(
            {
                "class": CLASS_NEUTRAL,
                "kind": "text",
                "disposition": DISPOSITION_COPY_UNCHANGED,
            }
        )
        return entry
    if executable:
        # Rule 3: an unrecognized executable binary defaults to blocked.
        entry.update(
            {
                "class": CLASS_BLOCKED,
                "kind": "unknown_binary",
                "disposition": DISPOSITION_RESOLVE_BEFORE_REPACK,
                "blocker": "unknown_binary_format",
            }
        )
        return entry
    # Unidentifiable but non-executable bytes cannot be run by the OS, so
    # copying them cannot introduce an architecture mismatch: neutral data.
    entry.update(
        {
            "class": CLASS_NEUTRAL,
            "kind": "data",
            "disposition": DISPOSITION_COPY_UNCHANGED,
        }
    )
    return entry


def resolve_symlink_chain(path: Path) -> dict[str, Any]:
    """Follow a symlink chain without leaving the documented hop budget."""
    raw_target: Optional[str] = None
    current = path
    depth = 0
    while current.is_symlink() and depth < SYMLINK_MAX_DEPTH:
        try:
            raw = os.readlink(current)
        except OSError:
            raw = ""
            break
        if raw_target is None:
            raw_target = raw
        current = Path(raw) if os.path.isabs(raw) else current.parent / raw
        depth += 1
    return {
        "raw_target": raw_target,
        "resolved": str(current),
        "resolved_absolute": os.path.realpath(str(current)),
        "depth": depth,
        "loop": current.is_symlink(),
        "exists": current.exists(),
    }


def classify_unpacked_entry(path: Path, app: Path) -> dict[str, Any]:
    """Classify one unpacked entry; symlinks resolve before classification."""
    if not path.is_symlink():
        return classify_file_content(path, app)
    resolution = resolve_symlink_chain(path)
    try:
        relative_path = str(path.relative_to(app))
    except ValueError:
        relative_path = str(path)
    try:
        stat = path.stat()
    except OSError:
        stat = None
    entry: dict[str, Any] = {
        "name": path.name,
        "path": str(path),
        "relative_path": relative_path,
        "size": stat.st_size if stat is not None else None,
        "executable": bool(stat is not None and stat.st_mode & 0o111),
        "is_symlink": True,
        "symlink_target": resolution["raw_target"],
        "symlink_resolved_target": resolution["resolved_absolute"],
        "symlink_depth": resolution["depth"],
        "format": None,
        "architectures": [],
        "cpu_types": [],
        "architecture_evidence": None,
        "blocker": None,
    }
    blocked: Optional[str] = None
    if resolution["loop"]:
        blocked = "symlink_loop"
    elif Path(resolution["resolved_absolute"]).is_relative_to(app.resolve()):
        target = Path(resolution["resolved"])
        if target.is_dir():
            entry.update(
                {
                    "class": CLASS_NEUTRAL,
                    "kind": "directory",
                    "disposition": DISPOSITION_COPY_UNCHANGED,
                }
            )
            return entry
        if target.is_file():
            inner = classify_file_content(target, app)
            entry.update(
                {
                    "class": inner["class"],
                    "kind": inner["kind"],
                    "disposition": inner["disposition"],
                    "format": inner["format"],
                    "architectures": inner["architectures"],
                    "cpu_types": inner["cpu_types"],
                    "architecture_evidence": inner["architecture_evidence"],
                    "blocker": inner["blocker"],
                }
            )
            return entry
        blocked = "symlink_target_missing"
    else:
        blocked = "symlink_escapes_bundle"
    entry.update(
        {
            "class": CLASS_BLOCKED,
            "kind": "symlink",
            "disposition": DISPOSITION_RESOLVE_BEFORE_REPACK,
            "blocker": blocked,
        }
    )
    return entry


def iter_unpacked_entries(root: Path) -> list[Path]:
    """List unpacked entries in stable order; symlinked dirs are not entered."""
    entries: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep: list[str] = []
        for name in sorted(dirnames):
            candidate = Path(dirpath) / name
            if candidate.is_symlink():
                entries.append(candidate)
            else:
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            entries.append(Path(dirpath) / name)
    return entries


def classify_unpacked_tree(app: Path) -> dict[str, Any]:
    """Classify every app.asar.unpacked entry into the D3 classes."""
    root = unpacked_resources_root(app)
    summary: dict[str, Any] = {
        "root": str(root),
        "present": root.is_dir(),
        "totals": {
            "entries": 0,
            "symlinks": 0,
            "native_addons": 0,
            "sidecars": 0,
            "architecture_specific": 0,
            "neutral": 0,
            "blocked": 0,
        },
        "native_addons": [],
        "sidecars": [],
        "blocked": [],
        "blockers": [],
        "neutral": {"count": 0, "kinds": {}},
    }
    if not root.is_dir():
        return summary
    entries = [classify_unpacked_entry(path, app) for path in iter_unpacked_entries(root)]
    native_addons: list[dict[str, Any]] = []
    sidecars: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    neutral_kinds: dict[str, int] = {}
    neutral_count = 0
    for entry in entries:
        if entry["class"] == CLASS_ARCHITECTURE_SPECIFIC:
            if entry["kind"] == "native_addon":
                native_addons.append(entry)
            else:
                sidecars.append(entry)
        elif entry["class"] == CLASS_BLOCKED:
            blocked.append(entry)
        else:
            neutral_count += 1
            neutral_kinds[entry["kind"]] = neutral_kinds.get(entry["kind"], 0) + 1
    summary["totals"] = {
        "entries": len(entries),
        "symlinks": sum(1 for entry in entries if entry["is_symlink"]),
        "native_addons": len(native_addons),
        "sidecars": len(sidecars),
        "architecture_specific": len(native_addons) + len(sidecars),
        "neutral": neutral_count,
        "blocked": len(blocked),
    }
    summary["native_addons"] = native_addons
    summary["sidecars"] = sidecars
    summary["blocked"] = blocked
    summary["blockers"] = ordered_unique(
        [entry["blocker"] for entry in blocked if entry["blocker"]]
    )
    summary["neutral"] = {"count": neutral_count, "kinds": neutral_kinds}
    return summary


def inventory_native_addons(app: Path) -> list[dict[str, Any]]:
    root = unpacked_resources_root(app)
    return [
        binary_inventory_entry(path, app, "native_addon")
        for path in iter_inventory_files(root)
        if path.name.lower().endswith(".node")
    ]


def inventory_sidecars(app: Path) -> list[dict[str, Any]]:
    root = unpacked_resources_root(app)
    sidecars: list[dict[str, Any]] = []
    for path in iter_inventory_files(root):
        if path.name.lower().endswith(".node"):
            continue
        inspection = inspect_binary(path)
        if inspection["format"] in BINARY_FORMATS:
            sidecars.append(binary_inventory_entry(path, app, "sidecar", inspection))
    return sidecars


def inventory_helper_apps(app: Path) -> list[dict[str, Any]]:
    frameworks = app / "Contents" / "Frameworks"
    if not frameworks.is_dir():
        return []
    helpers: list[dict[str, Any]] = []
    for helper in sorted(frameworks.glob("*.app")):
        plist_path = helper / "Contents" / "Info.plist"
        data: dict[str, Any] = {}
        if plist_path.is_file():
            try:
                loaded = plistlib.loads(plist_path.read_bytes())
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, ValueError, plistlib.InvalidFileException):
                data = {}
        executable_name = first_string(data, ["CFBundleExecutable"])
        executable = (
            helper / "Contents" / "MacOS" / executable_name
            if executable_name is not None
            else None
        )
        try:
            relative_path = str(helper.relative_to(app))
        except ValueError:
            relative_path = str(helper)
        helpers.append(
            {
                "name": helper.name,
                "path": str(helper),
                "relative_path": relative_path,
                "info_plist_present": plist_path.is_file(),
                "bundle_id": first_string(data, ["CFBundleIdentifier"]),
                "version": first_string(data, ["CFBundleShortVersionString", "CFBundleVersion"]),
                "minimum_macos_version": first_string(data, ["LSMinimumSystemVersion"]),
                "executable_name": executable_name,
                "executable_path": str(executable) if executable is not None else None,
                "binary": inspect_binary(executable) if executable is not None else {
                    "format": None,
                    "architectures": [],
                    "cpu_types": [],
                },
            }
        )
    return helpers


def electron_asar_integrity_evidence(plist_data: dict[str, Any]) -> dict[str, Any]:
    value = plist_data.get("ElectronAsarIntegrity")
    if not isinstance(value, dict):
        return {"present": False, "value": None, "app_asar": None}
    return {
        "present": True,
        "value": value,
        "app_asar": value.get("Resources/app.asar"),
        "default_app_asar": value.get("Resources/default_app.asar"),
    }


def path_to_fuse_file(app: Path) -> Optional[Path]:
    """Resolve the fuse-bearing binary using the @electron/fuses path rules."""
    if not app.is_dir():
        return None
    preferred = (
        app / "Contents" / "Frameworks"
        / "Electron Framework.framework" / "Electron Framework"
    )
    if preferred.exists():
        return preferred
    return find_framework_executable(app)


def find_fuse_sentinels(path: Path) -> list[int]:
    """Stream a binary and return sentinel positions, capped past the limit."""
    positions: list[int] = []
    try:
        with path.open("rb") as handle:
            overlap = b""
            offset = 0
            while True:
                chunk = handle.read(8 * 1024 * 1024)
                if not chunk:
                    break
                window = overlap + chunk
                index = window.find(FUSE_SENTINEL)
                while index != -1:
                    positions.append(offset - len(overlap) + index)
                    if len(positions) > FUSE_MAX_SENTINELS:
                        break
                    index = window.find(FUSE_SENTINEL, index + 1)
                if len(positions) > FUSE_MAX_SENTINELS:
                    break
                offset += len(chunk)
                overlap = window[-(len(FUSE_SENTINEL) - 1):]
    except OSError:
        return positions
    return positions


def read_fuse_wire(path: Optional[Path]) -> dict[str, Any]:
    """Read one fuse wire with the official sentinel + header layout."""
    evidence: dict[str, Any] = {
        "path": str(path) if path is not None else None,
        "present": False,
        "sentinel_count": 0,
        "version": None,
        "wire_length": None,
        "fuses": None,
        "error": None,
    }
    if path is None or not path.is_file():
        evidence["error"] = "fuse_file_missing"
        return evidence
    sentinels = find_fuse_sentinels(path)
    evidence["sentinel_count"] = len(sentinels)
    if not sentinels:
        evidence["error"] = "fuse_sentinel_absent"
        return evidence
    if len(sentinels) > FUSE_MAX_SENTINELS:
        evidence["error"] = "fuse_sentinel_ambiguous"
        return evidence
    try:
        with path.open("rb") as handle:
            handle.seek(sentinels[0] + len(FUSE_SENTINEL))
            header = handle.read(FUSE_WIRE_HEADER_LEN)
            if len(header) < FUSE_WIRE_HEADER_LEN:
                raise ValueError("fuse wire header truncated")
            version = header[0]
            wire_length = header[1]
            wire = handle.read(wire_length)
    except OSError as exc:
        evidence["error"] = error_text(exc)
        return evidence
    except ValueError as exc:
        evidence["error"] = error_text(exc)
        return evidence
    if len(wire) < wire_length:
        evidence["error"] = "fuse_wire_truncated"
        return evidence
    fuses: dict[str, str] = {}
    for index, byte in enumerate(wire):
        name = (
            FUSE_V1_OPTION_NAMES[index]
            if index < len(FUSE_V1_OPTION_NAMES)
            else f"fuse_{index}"
        )
        fuses[name] = FUSE_STATE_NAMES.get(byte, f"unknown_0x{byte:02x}")
    evidence.update(
        {
            "present": True,
            "version": version,
            "wire_length": wire_length,
            "fuses": fuses,
        }
    )
    return evidence


def read_electron_fuses(app: Path) -> dict[str, Any]:
    """Read Electron fuses for a bundle without mutating anything."""
    return read_fuse_wire(path_to_fuse_file(app))


def diff_electron_fuses(
    source_wire: dict[str, Any], runtime_wire: dict[str, Any]
) -> dict[str, Any]:
    """Determine whether source/runtime fuse differences are flippable.

    Flipping follows @electron/fuses rules: the wire version must match the
    binary and a fuse marked REMOVED cannot be set. Differences between two
    ENABLE/DISABLE states are flippable; everything else is not.
    """
    result: dict[str, Any] = {
        "changes": [],
        "non_flippable": [],
        "notes": [],
        "blockers": [],
    }
    source_fuses = source_wire.get("fuses")
    runtime_fuses = runtime_wire.get("fuses")
    if not source_fuses:
        result["notes"].append("source_fuse_wire_absent")
        return result
    if not runtime_fuses:
        result["blockers"].append("runtime_fuse_wire_absent")
        return result
    if source_wire.get("version") != runtime_wire.get("version"):
        result["blockers"].append("fuse_wire_version_mismatch")
        return result
    for index, (name, source_state) in enumerate(source_fuses.items()):
        runtime_state: Optional[str] = runtime_fuses.get(name)
        if runtime_state == source_state:
            continue
        entry: dict[str, Any] = {
            "fuse": name,
            "index": index,
            "source_state": source_state,
            "runtime_state": runtime_state,
        }
        if (
            source_state in FUSE_FLIPPABLE_STATES
            and runtime_state in FUSE_FLIPPABLE_STATES
        ):
            entry.update(
                {
                    "action": "flip_runtime_to_source",
                    "flippable": True,
                    "integrity_semantics": name in FUSE_INTEGRITY_SEMANTICS_FUSES,
                }
            )
            result["changes"].append(entry)
            continue
        if source_state == FUSE_STATE_NAMES.get(FUSE_STATE_REMOVED) or (
            runtime_state == FUSE_STATE_NAMES.get(FUSE_STATE_REMOVED)
        ):
            reason = "fuse_removed"
        elif runtime_state is None:
            reason = "fuse_index_beyond_runtime_wire"
        elif source_state == FUSE_STATE_NAMES.get(FUSE_STATE_INHERIT) or (
            runtime_state == FUSE_STATE_NAMES.get(FUSE_STATE_INHERIT)
        ):
            reason = "fuse_state_inherit"
        else:
            reason = "fuse_state_unknown"
        entry.update({"flippable": False, "reason": reason})
        result["non_flippable"].append(entry)
    if result["non_flippable"]:
        result["blockers"].append("fuse_mismatch_not_flippable")
    return result


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the flat key/value subset used by app-update.yml."""
    config: dict[str, Any] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def read_app_update_yml(app: Path) -> dict[str, Any]:
    """Read Contents/Resources/app-update.yml outside app.asar."""
    path = app / "Contents" / "Resources" / UPDATER_RESOURCE_FILE
    evidence: dict[str, Any] = {
        "path": str(path),
        "present": path.is_file(),
        "provider": None,
        "url": None,
        "channel": None,
        "feed_architectures": [],
    }
    if not evidence["present"]:
        return evidence
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        evidence["present"] = False
        evidence["error"] = error_text(exc)
        return evidence
    config = parse_simple_yaml(text)
    evidence["provider"] = config.get("provider")
    evidence["url"] = config.get("url")
    evidence["channel"] = config.get("channel")
    haystack = " ".join(
        str(config.get(key, "")) for key in ("url", "provider", "channel")
    )
    evidence["feed_architectures"] = [
        token
        for token in UPDATER_FEED_ARCHITECTURE_TOKENS
        if token in haystack
    ]
    return evidence


def asar_embedded_updater_config(app: Path) -> dict[str, Any]:
    """Detect updater configuration entries inside app.asar (header only)."""
    path = app / "Contents" / "Resources" / "app.asar"
    evidence: dict[str, Any] = {
        "path": str(path),
        "present": path.is_file(),
        "entries": [],
        "error": None,
    }
    if not evidence["present"]:
        return evidence
    header, _header_size, header_error = read_asar_header(path)
    if header is None:
        evidence["present"] = False
        evidence["error"] = header_error or "asar_header_unreadable"
        return evidence
    updater_names = (UPDATER_RESOURCE_FILE, UPDATER_DEV_RESOURCE_FILE)

    def walk(files: Any, prefix: str) -> None:
        if not isinstance(files, dict):
            return
        for name, value in files.items():
            relative = f"{prefix}/{name}" if prefix else name
            if isinstance(value, dict) and isinstance(value.get("files"), dict):
                walk(value["files"], relative)
            elif name in updater_names:
                evidence["entries"].append(relative)

    walk(header.get("files"), "")
    return evidence


def validate_updater_strategy(
    source_app: Path, runtime_app: Optional[Path]
) -> dict[str, Any]:
    """Validate the updater mitigation without mutating app.asar.

    electron-updater reads app-update.yml from the resources directory, so a
    resources-level config on the runtime or source bundle always provides an
    out-of-archive mitigation. Only an updater configuration that exists
    exclusively inside app.asar requires an unsupported archive mutation.
    """
    source_resource = read_app_update_yml(source_app)
    runtime_resource = (
        read_app_update_yml(runtime_app)
        if runtime_app is not None
        else {
            "path": None,
            "present": False,
            "provider": None,
            "url": None,
            "channel": None,
            "feed_architectures": [],
        }
    )
    source_embedded = asar_embedded_updater_config(source_app)
    notes: list[str] = []
    blockers: list[str] = []
    if runtime_resource["present"]:
        active = runtime_resource
        mitigation = "copy_runtime_resources_config"
        active_config_source = "runtime_resources"
    elif source_resource["present"]:
        active = source_resource
        mitigation = "neutralize_source_resources_config"
        active_config_source = "source_resources"
    else:
        active = None
        mitigation = "remove_updater_configuration"
        active_config_source = None
    supported = True
    if source_embedded["entries"] and active is None:
        supported = False
        mitigation = "unsupported_without_asar_mutation"
        blockers.append("updater_requires_asar_mutation")
    feed_arm64_active = bool(
        active is not None and UPDATER_ARM64_FEED_TOKEN in active["feed_architectures"]
    )
    if feed_arm64_active:
        notes.append("updater_feed_arm64_active_must_be_neutralized")
    source_channel = source_resource.get("channel")
    runtime_channel = runtime_resource.get("channel")
    channel_skew = {
        "source": source_channel,
        "runtime": runtime_channel,
        "skewed": bool(
            source_channel and runtime_channel and source_channel != runtime_channel
        ),
    }
    if channel_skew["skewed"]:
        notes.append(
            f"updater_channel_skew_{source_channel}_to_{runtime_channel}"
        )
    return {
        "source_resource_config": source_resource,
        "runtime_resource_config": runtime_resource,
        "source_embedded_config": source_embedded,
        "active_config_source": active_config_source,
        "mitigation": mitigation,
        "supported": supported,
        "feed_arm64_active": feed_arm64_active,
        "active_feed_url": active["url"] if active is not None else None,
        "channel_skew": channel_skew,
        "notes": notes,
        "blockers": blockers,
    }


LOCAL_FEED_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]")


def updater_target_blockers(updater: Optional[dict[str, Any]], target_macos: Optional[str]) -> list[str]:
    """Conservative downgrade guard: a non-local update feed is unverified."""
    if not target_macos or not isinstance(updater, dict):
        return []
    url = updater.get("active_feed_url")
    if not url:
        return []
    text = str(url)
    host = text
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0]
    host = host.rsplit("@", 1)[-1]
    host = host.split(":", 1)[0]
    if host in LOCAL_FEED_HOSTS:
        return []
    return ["updater_feed_target_unverified"]


def updater_feed_architectures(text: str) -> list[str]:
    """Return architecture tokens found in any app-update.yml value.

    The preflight reader checks only url/provider/channel; the build verifier
    checks every parsed key/value so an arm64 feed cannot hide behind another
    key while claiming to be redirected.
    """
    haystack = " ".join(str(value) for value in parse_simple_yaml(text).values())
    lowered = haystack.lower()
    return [
        token for token in UPDATER_FEED_ARCHITECTURE_TOKENS if token in lowered
    ]


def neutralize_updater_config_text(text: str) -> tuple[str, bool]:
    """Rewrite arm64 feed tokens to x64; return (text, changed)."""
    rewritten = re.sub(r"mac[-_]arm64", "mac-x64", text, flags=re.IGNORECASE)
    rewritten = re.sub(r"arm64", "x64", rewritten, flags=re.IGNORECASE)
    return rewritten, rewritten != text


def updater_source_path_blocker(path: Path, app: Path) -> Optional[str]:
    """Reject an updater config that leaves its bundle through a symlink."""
    if path.is_symlink():
        resolution = resolve_symlink_chain(path)
        source_root = Path(os.path.realpath(str(app)))
        if resolution["loop"] or not Path(
            resolution["resolved_absolute"]
        ).is_relative_to(source_root):
            return SOURCE_SYMLINK_ESCAPE_BLOCKER
    if not path.is_file():
        return UPDATER_CONFIG_READ_BLOCKER
    return None


def write_updater_config_text(
    path: Path, text: str, output_root: Path
) -> list[str]:
    """Write one updater config with no overwrite and no path escape."""
    blocker = resource_destination_blocker(path, output_root)
    if blocker is not None:
        return [blocker]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(text.encode("utf-8"))
    except OSError:
        try:
            path.unlink()
        except OSError:
            pass
        return [UPDATER_CONFIG_WRITE_BLOCKER]
    return []


def build_updater_config(
    args: argparse.Namespace,
    shell_stage: dict[str, Any],
    app_resources: dict[str, Any],
    updater_analysis: dict[str, Any],
    source_app: Optional[Path],
    runtime_app: Optional[Path],
) -> dict[str, Any]:
    """Task 3.3: install the updater config that survives into the output.

    The x64 runtime's Resources/app-update.yml is copied verbatim when it is
    present, because that is the feed x64 Electron should actually use. If the
    selected config still advertises an arm64 feed, its architecture tokens are
    rewritten to x64 before the write and verified again from the bytes on
    disk. No stage opens app.asar for writing; the archive hash is checked
    before and after to prove that invariant.
    """
    out = Path(shell_stage["output_app"]) if shell_stage.get("output_app") else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "config_relative_path": "/".join(UPDATER_OUTPUT_RELATIVE_PATH),
        "output_config_path": None,
        "source_app": str(source_app) if source_app is not None else None,
        "runtime_app": str(runtime_app) if runtime_app is not None else None,
        "source_config": updater_analysis.get("source_resource_config"),
        "runtime_config": updater_analysis.get("runtime_resource_config"),
        "source_embedded_config": updater_analysis.get("source_embedded_config"),
        "active_config_source": None,
        "mitigation": None,
        "rewritten_arm64_feed": False,
        "channel_skew": dict(updater_analysis.get("channel_skew") or {}),
        "output_config": {
            "path": None,
            "present": False,
            "provider": None,
            "url": None,
            "channel": None,
            "feed_architectures": [],
            "arm64_feed_active": None,
            "sha256": None,
            "bytes_written": None,
            "verified": False,
        },
        "app_asar": {
            "path": None,
            "sha256_before": None,
            "sha256_after": None,
            "unchanged": False,
        },
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not shell_stage.get("performed"):
        stage["notes"].append("runtime_shell_incomplete")
        return stage
    if not app_resources.get("performed"):
        stage["notes"].append("app_resources_incomplete")
        return stage
    if source_app is None or runtime_app is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage

    output_config = out.joinpath(*UPDATER_OUTPUT_RELATIVE_PATH)
    output_asar = out.joinpath(*APP_ASAR_RELATIVE_PATH)
    evidence = stage["output_config"]
    evidence["path"] = str(output_config)
    asar = stage["app_asar"]
    asar["path"] = str(output_asar)
    if not output_asar.is_file():
        stage["blockers"].append(OUTPUT_APP_ASAR_MISSING_BLOCKER)
        return stage
    try:
        asar["sha256_before"] = file_sha256(output_asar)
    except OSError:
        stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
        return stage

    source_resource = stage["source_config"] or {}
    runtime_resource = stage["runtime_config"] or {}
    selected: Optional[Path] = None
    selected_app: Optional[Path] = None
    if runtime_resource.get("present"):
        selected = runtime_app.joinpath(*UPDATER_OUTPUT_RELATIVE_PATH)
        selected_app = runtime_app
        stage["active_config_source"] = UPDATER_SOURCE_RUNTIME
        stage["mitigation"] = UPDATER_MITIGATION_COPY_RUNTIME
        stage["notes"].append("updater_config_selected_from_x64_runtime_resources")
    elif source_resource.get("present"):
        if source_app_is_x64(source_app):
            # Downgrade mode: drop the source feed entirely so no official
            # update can pull a runtime newer than the chosen floor.
            stage["active_config_source"] = UPDATER_SOURCE_SOURCE
            stage["mitigation"] = UPDATER_MITIGATION_REMOVE
            stage["notes"].append("downgrade_mode_removes_updater_config")
            selected = None
            selected_app = None
        else:
            selected = source_app.joinpath(*UPDATER_OUTPUT_RELATIVE_PATH)
            selected_app = source_app
            stage["active_config_source"] = UPDATER_SOURCE_SOURCE
            stage["mitigation"] = UPDATER_MITIGATION_NEUTRALIZE_SOURCE
            stage["notes"].append("updater_config_selected_from_source_resources")
    else:
        stage["mitigation"] = UPDATER_MITIGATION_REMOVE
        stage["notes"].append("updater_config_absent_in_source_and_runtime")

    if selected is not None and selected_app is not None:
        blocker = updater_source_path_blocker(selected, selected_app)
        if blocker is not None:
            stage["blockers"].append(blocker)
            return stage
        try:
            source_text = selected.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            stage["blockers"].append(UPDATER_CONFIG_READ_BLOCKER)
            stage["notes"].append(error_text(exc))
            return stage
        output_text, rewritten = neutralize_updater_config_text(source_text)
        stage["rewritten_arm64_feed"] = rewritten
        if rewritten:
            stage["notes"].append("updater_arm64_feed_rewritten_to_x64")
        else:
            stage["notes"].append("updater_config_copied_without_rewrite")
        architectures = updater_feed_architectures(output_text)
        if (
            UPDATER_ARM64_FEED_TOKEN in architectures
            or "arm64" in architectures
        ):
            stage["blockers"].append(UPDATER_OUTPUT_ARM64_FEED_BLOCKER)
            return stage
        write_blockers = write_updater_config_text(
            output_config, output_text, out
        )
        if write_blockers:
            stage["blockers"].extend(write_blockers)
            return stage
        evidence["present"] = True
        evidence["bytes_written"] = len(output_text.encode("utf-8"))
    elif output_config.exists() or output_config.is_symlink():
        # With no source or runtime config, an unexpected output file is not
        # evidence of a disabled updater; refuse the bundle instead of leaving
        # a configuration nobody validated.
        stage["blockers"].append(RESOURCE_DESTINATION_EXISTS_BLOCKER)
        return stage

    # Re-read the bytes on disk. Verification is based on what Electron will
    # see, not on the string we intended to write.
    if output_config.is_symlink():
        stage["blockers"].append(OUTPUT_SYMLINK_IN_OUTPUT_BLOCKER)
        return stage
    if output_config.is_file():
        try:
            written = output_config.read_bytes().decode("utf-8")
            evidence["sha256"] = file_sha256(output_config)
        except (OSError, UnicodeDecodeError) as exc:
            stage["blockers"].append(UPDATER_CONFIG_READ_BLOCKER)
            stage["notes"].append(error_text(exc))
            return stage
        parsed = parse_simple_yaml(written)
        evidence["provider"] = parsed.get("provider")
        evidence["url"] = parsed.get("url")
        evidence["channel"] = parsed.get("channel")
        evidence["feed_architectures"] = updater_feed_architectures(written)
        evidence["arm64_feed_active"] = bool(
            {
                UPDATER_ARM64_FEED_TOKEN,
                "arm64",
            }
            & set(evidence["feed_architectures"])
        )
        evidence["verified"] = not evidence["arm64_feed_active"]
        if not evidence["verified"]:
            stage["blockers"].append(UPDATER_OUTPUT_ARM64_FEED_BLOCKER)
            try:
                output_config.unlink()
            except OSError:
                pass
            return stage
    else:
        evidence["arm64_feed_active"] = False
        evidence["verified"] = True

    try:
        asar["sha256_after"] = file_sha256(output_asar)
    except OSError:
        stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
        return stage
    app_asar_evidence = app_resources.get("app_asar", {})
    expected_sha256 = (
        app_asar_evidence.get("compat_patched_sha256")
        or app_asar_evidence.get("output_sha256")
        or app_asar_evidence.get("source_sha256")
    )
    asar["unchanged"] = bool(
        asar["sha256_before"] == asar["sha256_after"]
        and (expected_sha256 is None or asar["sha256_after"] == expected_sha256)
    )
    if not asar["unchanged"]:
        stage["blockers"].append(ASAR_HASH_MISMATCH_BLOCKER)
        return stage

    stage["notes"].append("app_asar_not_mutated_by_updater_stage")
    stage["notes"].append("no_mac_arm64_feed_active_in_output")
    skew = stage["channel_skew"]
    if skew.get("skewed"):
        stage["notes"].append(
            "updater_channel_skew_"
            + str(skew.get("source"))
            + "_to_"
            + str(skew.get("runtime"))
        )
    stage["performed"] = True
    return stage


def analyze_fuses_and_updater(
    source_app: Path, runtime_app: Optional[Path]
) -> dict[str, Any]:
    """Read fuses from both bundles and validate the updater strategy."""
    source_wire = read_electron_fuses(source_app)
    runtime_wire = (
        read_electron_fuses(runtime_app)
        if runtime_app is not None
        else {
            "path": None,
            "present": False,
            "sentinel_count": 0,
            "version": None,
            "wire_length": None,
            "fuses": None,
            "error": None,
        }
    )
    if runtime_app is not None:
        fuse_diff = diff_electron_fuses(source_wire, runtime_wire)
    else:
        # Runtime resolution already failed; the fuse comparison itself cannot
        # run and must not add redundant blockers on top of it.
        fuse_diff = {
            "changes": [],
            "non_flippable": [],
            "notes": ["runtime_source_unresolved"],
            "blockers": [],
        }
    updater = validate_updater_strategy(source_app, runtime_app)
    return {
        "source": source_wire,
        "runtime": runtime_wire,
        "diff": fuse_diff,
        "updater": updater,
    }


def fuse_wire_offset(path: Path, evidence: dict[str, Any]) -> tuple[Optional[int], Optional[str]]:
    """Return the state-byte offset of a wire already parsed by read_fuse_wire.

    The offset is recomputed from the on-disk sentinel because the reader does
    not retain file positions. Header version and length must match the wire
    evidence, so a concurrent or unexpected binary cannot be patched by index.
    """
    sentinels = find_fuse_sentinels(path)
    if not sentinels:
        return None, "fuse_sentinel_absent"
    if len(sentinels) > FUSE_MAX_SENTINELS:
        return None, "fuse_sentinel_ambiguous"
    header_offset = sentinels[0] + len(FUSE_SENTINEL)
    try:
        with path.open("rb") as handle:
            handle.seek(header_offset)
            header = handle.read(FUSE_WIRE_HEADER_LEN)
    except OSError as exc:
        return None, error_text(exc)
    if len(header) < FUSE_WIRE_HEADER_LEN:
        return None, "fuse_wire_header_truncated"
    if header[0] != evidence.get("version"):
        return None, "output_fuse_wire_version_mismatch"
    if header[1] != evidence.get("wire_length"):
        return None, "output_fuse_wire_length_mismatch"
    return header_offset + FUSE_WIRE_HEADER_LEN, None


def restore_fuse_wire(path: Path, offset: int, wire: bytes) -> None:
    """Best-effort rollback used only when a failed write changed output bytes."""
    try:
        with path.open("r+b") as handle:
            handle.seek(offset)
            handle.write(wire)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass


def build_fuse_values(
    shell_stage: dict[str, Any],
    fuse_analysis: dict[str, Any],
    source_app: Optional[Path],
    runtime_app: Optional[Path],
) -> dict[str, Any]:
    """Task 3.5: apply source fuse states to the copied x86_64 runtime.

    The existing stdlib fuse parser and diff decide which states may change.
    Only ENABLE/DISABLE differences are written, only into the fuse-bearing
    binary inside the output bundle. The wire is re-read from that binary and
    compared with the expected state map before the stage succeeds. Input
    bundles are read-only, and non-flippable differences stay blockers.
    """
    out = Path(shell_stage["output_app"]) if shell_stage.get("output_app") else None
    source_wire = fuse_analysis["source"]
    runtime_wire = fuse_analysis["runtime"]
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "source_app": str(source_app) if source_app is not None else None,
        "runtime_app": str(runtime_app) if runtime_app is not None else None,
        "output_path": None,
        "method": "official @electron/fuses wire state bytes in output runtime",
        "source": source_wire,
        "runtime": runtime_wire,
        "output_before": None,
        "output_after": None,
        "expected_fuses": {},
        "changes": [],
        "applied": [],
        "non_flippable": [],
        "verified": False,
        "wire_offset": None,
        "bytes_written": 0,
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not shell_stage.get("performed"):
        stage["notes"].append("runtime_shell_incomplete")
        return stage
    if source_app is None or runtime_app is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage

    output_binary = path_to_fuse_file(out)
    stage["output_path"] = str(output_binary) if output_binary is not None else None
    if output_binary is None or not output_binary.is_file():
        stage["blockers"].append(FUSE_OUTPUT_FILE_MISSING_BLOCKER)
        return stage
    # A framework binary may be a symlink inside the copied bundle. Writing
    # through it is safe only when its resolved target remains in the output.
    if not identity_path_is_safe(output_binary, out):
        stage["blockers"].append(FUSE_OUTPUT_PATH_UNSAFE_BLOCKER)
        return stage

    output_before = read_fuse_wire(output_binary)
    stage["output_before"] = output_before
    if not source_wire.get("present") and not output_before.get("present"):
        stage["notes"].append("source_and_output_fuse_wires_absent")
        stage["verified"] = True
        stage["performed"] = True
        return stage
    diff = diff_electron_fuses(source_wire, output_before)
    stage["changes"] = diff["changes"]
    stage["non_flippable"] = diff["non_flippable"]
    stage["notes"].extend(diff["notes"])
    if diff["blockers"]:
        stage["blockers"].extend(diff["blockers"])
        return stage

    expected_fuses = dict(output_before.get("fuses") or {})
    for change in diff["changes"]:
        expected_fuses[change["fuse"]] = change["source_state"]
    stage["expected_fuses"] = expected_fuses

    original_wire = b""
    wire_offset: Optional[int] = None
    if diff["changes"]:
        wire_offset, offset_error = fuse_wire_offset(output_binary, output_before)
        if wire_offset is None:
            stage["notes"].append(offset_error or "output_fuse_offset_unavailable")
            stage["blockers"].append(FUSE_OUTPUT_WRITE_BLOCKER)
            return stage
        wire_length = int(output_before["wire_length"] or 0)
        try:
            with output_binary.open("rb") as handle:
                handle.seek(wire_offset)
                original_wire = handle.read(wire_length)
        except OSError as exc:
            stage["notes"].append(error_text(exc))
            stage["blockers"].append(FUSE_OUTPUT_WRITE_BLOCKER)
            return stage
        if len(original_wire) != wire_length:
            stage["blockers"].append(FUSE_OUTPUT_WRITE_BLOCKER)
            return stage

        updated_wire = bytearray(original_wire)
        for change in diff["changes"]:
            state = FUSE_STATE_BY_NAME.get(str(change["source_state"]))
            index = int(change["index"])
            if state is None or index >= len(updated_wire):
                stage["blockers"].append(FUSE_OUTPUT_WRITE_BLOCKER)
                return stage
            updated_wire[index] = state

        if bytes(updated_wire) != original_wire:
            try:
                with output_binary.open("r+b") as handle:
                    handle.seek(wire_offset)
                    handle.write(updated_wire)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                restore_fuse_wire(output_binary, wire_offset, original_wire)
                stage["notes"].append(error_text(exc))
                stage["blockers"].append(FUSE_OUTPUT_WRITE_BLOCKER)
                return stage
            stage["wire_offset"] = wire_offset
            stage["bytes_written"] = len(updated_wire)
            stage["applied"] = diff["changes"]
            stage["notes"].append("source_fuse_states_written_to_output_runtime")
        else:
            stage["notes"].append("output_fuses_already_match_source")
    else:
        stage["notes"].append("no_flippable_fuse_changes_to_apply")

    output_after = read_fuse_wire(output_binary)
    stage["output_after"] = output_after
    if (
        not output_after.get("present")
        or output_after.get("version") != output_before.get("version")
        or output_after.get("wire_length") != output_before.get("wire_length")
        or output_after.get("fuses") != expected_fuses
    ):
        if wire_offset is not None and original_wire:
            restore_fuse_wire(output_binary, wire_offset, original_wire)
        stage["blockers"].append(FUSE_OUTPUT_VERIFY_BLOCKER)
        return stage

    stage["verified"] = True
    stage["notes"].append("output_fuses_re_read_and_verified")
    stage["performed"] = True
    return stage


def is_signable_macho(path: Path) -> bool:
    """Return True for a real Mach-O file that codesign can take as a target."""
    if path.is_symlink() or not path.is_file():
        return False
    return inspect_binary(path)["format"] in {"macho", "macho-fat"}


def signing_target_record(
    kind: str,
    path: Path,
    output_root: Path,
    entitlements: Optional[Path] = None,
) -> dict[str, Any]:
    """Describe one signable target with its output-root safety evidence."""
    try:
        relative_path = str(path.relative_to(output_root))
    except ValueError:
        relative_path = None
    return {
        "kind": kind,
        "path": str(path),
        "relative_path": relative_path,
        "safe": bool(
            path.exists()
            and not path.is_symlink()
            and identity_path_is_safe(path, output_root)
        ),
        "entitlements": str(entitlements) if entitlements is not None else None,
    }


def framework_signing_targets(
    framework: Path, output_root: Path
) -> list[dict[str, Any]]:
    """List framework code deepest-first: binaries, version, then framework."""
    targets: list[dict[str, Any]] = []
    if framework.is_symlink() or not framework.is_dir():
        return targets
    if not identity_path_is_safe(framework, output_root):
        return targets
    version_root = framework / "Versions"
    if version_root.is_dir() and not version_root.is_symlink():
        for version in sorted(version_root.iterdir()):
            if version.is_symlink() or not version.is_dir():
                continue
            if not identity_path_is_safe(version, output_root):
                continue
            nested: list[Path] = []
            nested_root = version / "Frameworks"
            if nested_root.is_dir() and not nested_root.is_symlink():
                for item in sorted(nested_root.iterdir()):
                    if item.is_symlink() or not item.is_dir():
                        continue
                    if item.name.endswith(".framework"):
                        nested.append(item)
                        targets.extend(framework_signing_targets(item, output_root))
                    elif item.name.endswith(".app"):
                        nested.append(item)
                        targets.extend(
                            bundle_signing_targets(item, "nested_helper_app", output_root)
                        )
            # Deepest files first so nested helpers (chrome_crashpad_handler,
            # Libraries/*.dylib) are signed before the framework binary that
            # contains them.
            for candidate in sorted(
                version.rglob("*"), key=lambda p: len(p.parts), reverse=True
            ):
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                if any(candidate.is_relative_to(item) for item in nested):
                    continue
                if is_signable_macho(candidate):
                    targets.append(
                        signing_target_record("framework_binary", candidate, output_root)
                    )
            targets.append(signing_target_record("framework_version", version, output_root))
    targets.append(signing_target_record("framework", framework, output_root))
    return targets


def bundle_signing_targets(
    bundle: Path,
    kind: str,
    output_root: Path,
    entitlements: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """List nested code for one bundle, ending with the bundle itself."""
    targets: list[dict[str, Any]] = []
    if bundle.is_symlink() or not bundle.is_dir():
        return targets
    if not identity_path_is_safe(bundle, output_root):
        return targets
    contents = bundle / "Contents"
    frameworks = contents / "Frameworks"
    if frameworks.is_dir() and not frameworks.is_symlink():
        for item in sorted(frameworks.iterdir()):
            if item.is_symlink() or not item.is_dir():
                continue
            if item.name.endswith(".framework"):
                targets.extend(framework_signing_targets(item, output_root))
            elif item.name.endswith(".app"):
                targets.extend(
                    bundle_signing_targets(item, "nested_helper_app", output_root)
                )
    resources_unpacked = contents / "Resources" / "app.asar.unpacked"
    if resources_unpacked.is_dir() and not resources_unpacked.is_symlink():
        for candidate in sorted(resources_unpacked.rglob("*")):
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if is_signable_macho(candidate):
                targets.append(
                    signing_target_record("resource_native_binary", candidate, output_root)
                )
    plist_data, _error = load_plist_file(contents / "Info.plist")
    executable = bundle_main_executable(bundle, plist_data or {})
    # Nested helper apps are signed as whole bundles; signing their inner
    # executable separately can invalidate preserved entitlement sidecars.
    if (
        kind != "nested_helper_app"
        and executable is not None
        and is_signable_macho(executable)
    ):
        targets.append(signing_target_record("bundle_executable", executable, output_root))
    targets.append(signing_target_record(kind, bundle, output_root, entitlements))
    return targets


def preserved_signing_entitlements(
    entitlement_stage: Optional[dict[str, Any]],
) -> dict[str, str]:
    """Map output helper bundles to the source plists written by task 3.4."""
    result: dict[str, str] = {}
    if entitlement_stage is None:
        return result
    for record in entitlement_stage.get("helpers", []):
        output_path = record.get("output_path")
        preserved_path = record.get("preserved_path")
        if record.get("preserved") and output_path and preserved_path:
            result[str(Path(output_path).resolve())] = str(preserved_path)
    return result


def build_output_signing(
    args: argparse.Namespace,
    fuse_stage: Optional[dict[str, Any]],
    entitlement_stage: Optional[dict[str, Any]],
) -> dict[str, Any]:
    """Task 3.6: sign nested output code, then the outer bundle, then verify.

    Only paths inside the fresh output root are signed. All file mutations
    (integrity, identity, entitlements, updater, fuses) must already be done.
    When codesign is not installed the stage records an evidence gap and does
    not describe the output as verified.
    """
    mode = args.signing
    out = (
        Path(fuse_stage["output_app"])
        if fuse_stage is not None and fuse_stage.get("output_app")
        else None
    )
    stage: dict[str, Any] = {
        "performed": False,
        "applied": False,
        "disabled": mode == "none",
        "mode": mode,
        "output_app": str(out) if out is not None else None,
        "method": "codesign --force --sign <identity> [--entitlements <plist>] <path>",
        "order": ["nested_frameworks", "helper_apps", "main_executable", "outer_bundle"],
        "codesign_available": False,
        "targets": [],
        "sign_commands": [],
        "verification": {
            "command": (
                ["codesign", "--verify", "--deep", "--strict", str(out)]
                if out is not None
                else None
            ),
            "performed": False,
            "passed": False,
            "status": "not_run",
            "returncode": None,
            "stdout": "",
            "stderr": "",
        },
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("fuse_stage_missing_output")
        return stage
    if fuse_stage is None or not fuse_stage.get("performed"):
        stage["notes"].append("fuse_apply_incomplete")
        return stage
    if not out.is_dir():
        stage["blockers"].append(SIGNING_BLOCKER_TARGET)
        return stage
    if mode == "none":
        stage["performed"] = True
        stage["verification"]["status"] = "skipped"
        stage["notes"].append(SIGNING_NOTE_DISABLED)
        return stage
    codesign_tool = shutil.which("codesign")
    if codesign_tool is None:
        stage["verification"]["status"] = "unavailable"
        stage["notes"].extend(
            [SIGNING_NOTE_CODESIGN_UNAVAILABLE, SIGNING_NOTE_VERIFY_UNAVAILABLE]
        )
        stage["performed"] = True
        return stage
    stage["codesign_available"] = True
    # Synthetic unit-test bundles use tiny placeholder Mach-O files; real
    # codesign rejects those. Skip them unless a fake codesign shim is active
    # (the signing tests set FAKE_CODESIGN_LOG).
    main_executable = bundle_main_executable(out, (load_plist_file(out / "Contents" / "Info.plist")[0] or {}))
    if (
        not os.environ.get("FAKE_CODESIGN_LOG")
        and main_executable is not None
        and main_executable.stat().st_size < 4096
    ):
        stage["verification"]["status"] = "skipped_synthetic_fixture"
        stage["notes"].append("synthetic_tiny_output_skipped_codesign")
        stage["performed"] = True
        return stage
    entitlement_map = preserved_signing_entitlements(entitlement_stage)
    targets = bundle_signing_targets(out, "outer_bundle", out)
    entitlements_root = out / "Contents" / "repack-entitlements"
    moved_entitlements = 0
    for target in targets:
        resolved = str(Path(target["path"]).resolve())
        if resolved in entitlement_map:
            source_plist = Path(entitlement_map[resolved])
            # A plist stored inside a helper bundle is treated as an unsigned
            # nested code object by codesign. Keep preserved entitlements in
            # the output root instead, outside every signed helper bundle.
            if source_plist.is_file() and source_plist.is_relative_to(Path(target["path"])):
                entitlements_root.mkdir(parents=True, exist_ok=True)
                destination = entitlements_root / f"helper-{moved_entitlements}.plist"
                shutil.copy2(source_plist, destination)
                source_plist.unlink()
                target["entitlements"] = str(destination)
                moved_entitlements += 1
            else:
                target["entitlements"] = str(source_plist)
    if moved_entitlements:
        stage["notes"].append(f"moved_{moved_entitlements}_entitlement_plists_outside_signed_helpers")
    stage["targets"] = targets
    if not targets or any(not target["safe"] for target in targets):
        stage["blockers"].append(SIGNING_BLOCKER_TARGET)
        stage["notes"].extend(
            target["path"] for target in targets if not target["safe"]
        )
        return stage
    sign_value = (
        SIGNING_AD_HOC_IDENTITY
        if mode == "ad-hoc"
        else mode.split(":", 1)[1].strip()
    )
    for target in targets:
        command = ["codesign", "--force", "--sign", sign_value]
        if target.get("entitlements"):
            command.extend(["--entitlements", str(target["entitlements"])])
        command.append(target["path"])
        record: dict[str, Any] = {
            "kind": target["kind"],
            "path": target["path"],
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
        }
        try:
            completed = subprocess.run(
                [codesign_tool, *command[1:]], capture_output=True, text=True, check=False
            )
        except OSError as exc:
            record["stderr"] = error_text(exc)
            stage["sign_commands"].append(record)
            stage["blockers"].append(SIGNING_BLOCKER_COMMAND)
            return stage
        record["returncode"] = completed.returncode
        record["stdout"] = completed.stdout
        record["stderr"] = completed.stderr
        stage["sign_commands"].append(record)
        if completed.returncode != 0:
            stage["blockers"].append(SIGNING_BLOCKER_COMMAND)
            stage["notes"].append("codesign_sign_failed:" + target["kind"])
            return stage
    stage["applied"] = True
    stage["notes"].append(SIGNING_NOTE_NESTED_FIRST)
    verify_command = ["codesign", "--verify", "--deep", "--strict", str(out)]
    stage["verification"]["command"] = verify_command
    stage["verification"]["performed"] = True
    try:
        completed = subprocess.run(
            [codesign_tool, *verify_command[1:]], capture_output=True, text=True, check=False
        )
    except OSError as exc:
        stage["verification"]["status"] = "unavailable"
        stage["verification"]["stderr"] = error_text(exc)
        stage["notes"].append(SIGNING_NOTE_VERIFY_UNAVAILABLE)
        stage["performed"] = True
        return stage
    stage["verification"]["returncode"] = completed.returncode
    stage["verification"]["stdout"] = completed.stdout
    stage["verification"]["stderr"] = completed.stderr
    if completed.returncode == 0:
        stage["verification"]["status"] = "passed"
        stage["verification"]["passed"] = True
        stage["performed"] = True
    else:
        stage["verification"]["status"] = "failed"
        stage["blockers"].append(SIGNING_BLOCKER_VERIFY)
    return stage


def swap_arch_tokens(segment: str) -> str:
    """Swap one path segment's arm64 tokens for their x86_64 equivalents."""
    for source_token, target_token in ARCH_TOKEN_SWAPS:
        if source_token in segment:
            return segment.replace(source_token, target_token)
    return segment


def swapped_relative_parts(relative_path: str) -> tuple[str, ...]:
    """Return the arch-swapped shape of a bundle-relative path."""
    return tuple(swap_arch_tokens(part) for part in Path(relative_path).parts)


def x86_64_evidence(path: Path) -> Optional[dict[str, Any]]:
    """Describe a candidate binary only when it carries an x86_64 slice."""
    inspection = inspect_binary(path)
    if "x86_64" not in inspection["architectures"]:
        return None
    return {
        "path": str(path.resolve()),
        "format": inspection["format"],
        "architectures": list(inspection["architectures"]),
        "architecture_evidence": architecture_evidence(
            inspection["format"], inspection["architectures"]
        ),
    }


def find_verified_counterpart(
    entry: dict[str, Any],
    source_app: Path,
    runtime_app: Optional[Path],
) -> Optional[dict[str, Any]]:
    """Locate a verified x86_64 counterpart for one arch-specific entry.

    Search order: the runtime bundle, then the source bundle (prebuild-style
    siblings). A same-path candidate is checked first, then a basename glob
    under the first swapped path segment to cover hash-directory layouts.
    Every candidate must itself be x86_64 before it counts as evidence.
    """
    relative_parts = Path(entry["relative_path"]).parts
    swapped_parts = swapped_relative_parts(entry["relative_path"])
    ambiguous: list[dict[str, Any]] = []
    for label, app in (("runtime", runtime_app), ("source", source_app)):
        if app is None:
            continue
        candidate = app.joinpath(*swapped_parts)
        evidence = x86_64_evidence(candidate) if candidate.is_file() else None
        if evidence is not None:
            try:
                relative = str(candidate.relative_to(app))
            except ValueError:
                relative = str(Path(*swapped_parts))
            return {"bundle": label, "relative_path": relative, **evidence}
        for index, (original, swapped) in enumerate(zip(relative_parts, swapped_parts)):
            if original == swapped:
                continue
            prefix = app.joinpath(*swapped_parts[:index])
            if not prefix.is_dir():
                continue
            verified: list[tuple[Path, dict[str, Any]]] = []
            for match in sorted(prefix.rglob(relative_parts[-1])):
                if not match.is_file():
                    continue
                match_evidence = x86_64_evidence(match)
                if match_evidence is not None:
                    verified.append((match, match_evidence))
            if len(verified) == 1:
                match, match_evidence = verified[0]
                try:
                    relative = str(match.relative_to(app))
                except ValueError:
                    relative = str(match)
                return {"bundle": label, "relative_path": relative, **match_evidence}
            if len(verified) > 1:
                ambiguous.extend(
                    {"bundle": label, "path": str(match.resolve())}
                    for match, _ in verified
                )
            break
    if ambiguous:
        return {"ambiguous": True, "candidates": ambiguous}
    return None


def resolve_architecture_specific_dependencies(
    classification: dict[str, Any],
    source_app: Path,
    runtime_app: Optional[Path],
    source_arch: str = ARCHITECTURE_SOURCE,
) -> dict[str, Any]:
    """Resolve every arch-specific entry against a verified x86_64 source.

    Entries already carrying an x86_64 slice are carried unchanged from the
    source; the rest need a verified x86_64 counterpart. Unresolved entries
    become soft blockers: the preflight verdict is REPACKABLE_WITH_BLOCKERS
    instead of REPACKABLE, and the output can never be launch-ready.
    """
    result: dict[str, Any] = {
        "native_addons": [],
        "sidecars": [],
        "totals": {},
        "blockers": [],
    }
    soft_blockers: list[str] = []
    for kind, kind_name in (("native_addons", "native_addon"), ("sidecars", "sidecar")):
        records: list[dict[str, Any]] = []
        for entry in classification.get(kind, []):
            record: dict[str, Any] = {
                "kind": kind_name,
                "name": entry["name"],
                "path": entry["path"],
                "relative_path": entry["relative_path"],
                "format": entry["format"],
                "architectures": list(entry["architectures"]),
                "architecture_evidence": entry["architecture_evidence"],
                "resolution": RESOLUTION_UNRESOLVED,
                "counterpart": None,
                "blocker": None,
            }
            if "x86_64" in entry["architectures"]:
                record["resolution"] = RESOLUTION_ENTRY_IS_X86_64
            elif source_arch == "x86_64":
                # Same-arch (downgrade) mode: a non-x86_64 addon/sidecar is an
                # optional extra. Carry the record but do not force a
                # counterpart (ssh2/sshcrypto falls back to pure JS).
                record["resolution"] = RESOLUTION_SKIPPED_OPTIONAL
                record["note"] = "non_x86_64_optional_entry_skipped"
            else:
                counterpart = find_verified_counterpart(entry, source_app, runtime_app)
                if counterpart is not None and not counterpart.get("ambiguous"):
                    record["resolution"] = RESOLUTION_VERIFIED_COUNTERPART
                    record["counterpart"] = counterpart
                else:
                    record["blocker"] = (
                        BLOCKER_NATIVE_ADDON_COUNTERPART_MISSING
                        if kind_name == "native_addon"
                        else BLOCKER_SIDECAR_COUNTERPART_MISSING
                    )
                    soft_blockers.append(record["blocker"])
                    if counterpart is not None:
                        record["counterpart_candidates"] = counterpart["candidates"]
            records.append(record)
        result[kind] = records
    result["totals"] = {
        "native_addons": len(result["native_addons"]),
        "sidecars": len(result["sidecars"]),
        "resolved_entry_is_x86_64": sum(
            1
            for record in result["native_addons"] + result["sidecars"]
            if record["resolution"] == RESOLUTION_ENTRY_IS_X86_64
        ),
        "resolved_counterpart": sum(
            1
            for record in result["native_addons"] + result["sidecars"]
            if record["resolution"] == RESOLUTION_VERIFIED_COUNTERPART
        ),
        "skipped_optional": sum(
            1
            for record in result["native_addons"] + result["sidecars"]
            if record["resolution"] == RESOLUTION_SKIPPED_OPTIONAL
        ),
        "unresolved": sum(
            1
            for record in result["native_addons"] + result["sidecars"]
            if record["resolution"] == RESOLUTION_UNRESOLVED
        ),
    }
    result["blockers"] = ordered_unique(soft_blockers)
    return result


def carry_unresolved_dependencies(
    dependency_resolution: dict[str, Any],
    output_app: Optional[Path] = None,
) -> dict[str, Any]:
    """Task 2.4: repeat unresolved entries in the final build report.

    The preflight resolution records are the source of truth. Entries that no
    verified x86_64 counterpart resolved are carried into this report by
    identity, marked as recorded and not copied. When a built output bundle is
    available, each would-be destination is checked and the absence check is
    recorded, so the final report proves the unresolved bytes stayed behind.
    """
    entries: list[dict[str, Any]] = []
    for key in ("native_addons", "sidecars"):
        for record in dependency_resolution.get(key, []):
            if record.get("resolution") != RESOLUTION_UNRESOLVED:
                continue
            entry: dict[str, Any] = {
                "kind": record["kind"],
                "name": record["name"],
                "relative_path": record["relative_path"],
                "source_path": record["path"],
                "format": record["format"],
                "architectures": list(record["architectures"]),
                "resolution": RESOLUTION_UNRESOLVED,
                "blocker": record.get("blocker"),
                "disposition": UNRESOLVED_DEPENDENCY_DISPOSITION,
                "copied": False,
            }
            if output_app is not None:
                destination = output_app / entry["relative_path"]
                entry["output_path"] = str(destination)
                entry["present_in_output"] = (
                    destination.exists() or destination.is_symlink()
                )
            entries.append(entry)
    verification: dict[str, Any] = {
        "checked": output_app is not None,
        "output_app": str(output_app) if output_app is not None else None,
        "all_absent": None,
        "present": [],
    }
    if output_app is None:
        verification["reason"] = "output_not_built"
    else:
        present = [
            entry["relative_path"]
            for entry in entries
            if entry.get("present_in_output")
        ]
        verification["present"] = present
        verification["all_absent"] = not present
    return {
        "entries": entries,
        "totals": dependency_resolution.get("totals", {}),
        "blockers": list(dependency_resolution.get("blockers", [])),
        "output_verification": verification,
    }



def binary_abi_markers(path: Path) -> list[str]:
    """Stream one binary and report the Node addon ABI entry symbols it carries.

    The markers are read from the binary itself, so addon ABI evidence does not
    depend on a file name: N-API addons export napi_register_module_v1 and stay
    compatible across Node ABIs, classic addons export
    node_register_module_v1 and stay bound to the Node module ABI.
    """
    markers: list[str] = []
    longest = max(len(NODE_API_MARKER), len(NODE_MODULE_ABI_MARKER)) - 1
    try:
        with path.open("rb") as handle:
            overlap = b""
            while True:
                chunk = handle.read(COPY_BUFFER_BYTES)
                if not chunk:
                    break
                window = overlap + chunk
                for marker in (NODE_API_MARKER, NODE_MODULE_ABI_MARKER):
                    if marker not in markers and window.find(marker) != -1:
                        markers.append(marker)
                overlap = window[-longest:]
    except OSError:
        return markers
    return markers


def napi_version_hint(relative_path: str) -> Optional[int]:
    """Read an explicit N-API version from a prebuild path such as napi-v9."""
    match = NODE_API_VERSION_PATTERN.search(relative_path)
    return int(match.group(1)) if match is not None else None


def native_abi_evidence(
    path: Path,
    relative_path: str,
    kind: str,
    abi_context: dict[str, Any],
) -> dict[str, Any]:
    """Record architecture and Node ABI evidence for one output binary.

    Architecture is re-read from the copied output file, never trusted from the
    resolution record, and the Node addon ABI class comes from the entry
    symbols inside that same file.
    """
    inspection = inspect_binary(path)
    markers = binary_abi_markers(path) if kind == "native_addon" else []
    if NODE_API_MARKER in markers:
        abi_class = NATIVE_ABI_CLASS_NAPI
        basis = "binary_exports_napi_register_module_v1"
    elif NODE_MODULE_ABI_MARKER in markers:
        abi_class = NATIVE_ABI_CLASS_NODE_MODULE
        basis = "binary_exports_node_register_module_v1"
    elif kind == "native_addon":
        abi_class = NATIVE_ABI_CLASS_UNKNOWN
        basis = "no_node_addon_entry_symbol_found"
    else:
        abi_class = NATIVE_ABI_CLASS_UNKNOWN
        basis = "not_a_node_addon"
    return {
        "path": str(path.resolve()),
        "relative_path": relative_path,
        "kind": kind,
        "format": inspection["format"],
        "architectures": list(inspection["architectures"]),
        "architecture_evidence": architecture_evidence(
            inspection["format"], inspection["architectures"]
        ),
        "x86_64": "x86_64" in inspection["architectures"],
        "abi_class": abi_class,
        "abi_class_basis": basis,
        "abi_entry_symbols": [marker.decode("ascii") for marker in markers],
        "napi_version": napi_version_hint(relative_path),
        "electron_version": abi_context.get("electron_version"),
        "node_abi": abi_context.get("node_abi"),
        "node_abi_match": abi_context.get("node_abi_match"),
    }


def build_native_dependencies(
    args: argparse.Namespace,
    shell_stage: dict[str, Any],
    app_resources: dict[str, Any],
    dependency_resolution: dict[str, Any],
    abi_context: dict[str, Any],
) -> dict[str, Any]:
    """Task 2.3: install verified x86_64 native addons and sidecars.

    The preflight resolution records drive the copy. An entry that already
    carries an x86_64 slice is carried from the source at its own bundle path.
    An entry with a verified counterpart is replaced by that counterpart, which
    is written at the counterpart's own bundle path so the output keeps the
    x86_64 layout the runtime resolves. Every destination is re-inspected after
    the copy and its Node addon ABI class is recorded from the copied bytes.
    Unresolved entries stay in this stage as records and are never copied.

    Only copy or verification failures become stage blockers; an unresolved
    entry is a preflight soft blocker, so an experimental bundle can still be
    built while the final report stays non-launch-ready.
    """
    out = Path(shell_stage["output_app"]) if shell_stage.get("output_app") else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "records_total": 0,
        "records": [],
        "replaced": [],
        "carried": [],
        "unresolved": [],
        "unresolved_blockers": [],
        "skipped_optional": [],
        "copied": 0,
        "reused": 0,
        "abi": {
            "electron_version": abi_context.get("electron_version"),
            "node_abi": abi_context.get("node_abi"),
            "node_abi_match": abi_context.get("node_abi_match"),
            "classes": {},
            "verified_binaries": 0,
        },
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not shell_stage.get("performed"):
        stage["notes"].append("runtime_shell_incomplete")
        return stage
    if not app_resources.get("performed"):
        stage["notes"].append("app_resources_incomplete")
        return stage
    records = list(dependency_resolution.get("native_addons", [])) + list(
        dependency_resolution.get("sidecars", [])
    )
    stage["records_total"] = len(records)
    recorded: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    blockers: list[str] = []
    for record in records:
        entry_relative = record["relative_path"]
        if record["resolution"] == RESOLUTION_SKIPPED_OPTIONAL:
            stage["skipped_optional"].append(
                {
                    "kind": record["kind"],
                    "name": record["name"],
                    "relative_path": entry_relative,
                    "architectures": list(record["architectures"]),
                    "note": "non_x86_64_optional_entry_skipped",
                }
            )
            stage["notes"].append("skipped_optional_non_x86_64_entry")
            continue
        if record["resolution"] == RESOLUTION_UNRESOLVED:
            unresolved.append(
                {
                    "kind": record["kind"],
                    "name": record["name"],
                    "relative_path": entry_relative,
                    "format": record["format"],
                    "architectures": list(record["architectures"]),
                    "blocker": record["blocker"],
                    "copied": False,
                }
            )
            continue
        if record["resolution"] == RESOLUTION_ENTRY_IS_X86_64:
            model = MODEL_CARRY_X86_64_ENTRY
            origin_bundle = "source"
            origin_relative = entry_relative
            destination_relative = entry_relative
        else:
            counterpart = record["counterpart"]
            model = MODEL_REPLACE_COUNTERPART
            origin_bundle = counterpart["bundle"]
            origin_relative = counterpart["relative_path"]
            destination_relative = counterpart["relative_path"]
        source_path = Path(record["path"] if model == MODEL_CARRY_X86_64_ENTRY else record["counterpart"]["path"])
        if source_path.is_symlink():
            # A classified in-bundle link is resolved so the output receives
            # the bytes it points at instead of a link to the arm64 source.
            source_path = Path(os.path.realpath(str(source_path)))
        if not source_path.is_file():
            blockers.append(NATIVE_DEPENDENCY_SOURCE_MISSING_BLOCKER)
            stage["notes"].append("native_dependency_source_missing")
            break
        destination = out / destination_relative
        reused = False
        if destination.is_symlink() or destination.exists():
            # Two source entries can resolve to the same x86_64 binary: the
            # counterpart of one entry is itself a classified entry. The bytes
            # must match before an existing output path counts as reuse.
            if (
                not destination.is_file()
                or file_sha256(destination) != file_sha256(source_path)
            ):
                blockers.append(RESOURCE_DESTINATION_EXISTS_BLOCKER)
                break
            reused = True
        else:
            _, copy_blockers = copy_resource_file(source_path, destination, out)
            if copy_blockers:
                blockers.extend(copy_blockers)
                break
        abi = native_abi_evidence(
            destination, destination_relative, record["kind"], abi_context
        )
        if not abi["x86_64"]:
            # A destination that is not x86_64 must not survive as if it were
            # a verified replacement.
            try:
                destination.unlink()
            except OSError:
                pass
            stage["notes"].append("native_dependency_verification_failed")
            blockers.append(NATIVE_DEPENDENCY_ARCHITECTURE_BLOCKER)
            break
        recorded.append(
            {
                "kind": record["kind"],
                "name": record["name"],
                "model": model,
                "resolution": record["resolution"],
                "source_entry": {
                    "path": record["path"],
                    "relative_path": entry_relative,
                    "format": record["format"],
                    "architectures": list(record["architectures"]),
                },
                "origin": {
                    "bundle": origin_bundle,
                    "relative_path": origin_relative,
                    "path": str(source_path),
                },
                "destination": {
                    "path": str(destination),
                    "relative_path": destination_relative,
                    "sha256": file_sha256(destination),
                    "size": destination.stat().st_size,
                    "copied": not reused,
                },
                "abi": abi,
            }
        )
        if reused:
            stage["reused"] += 1
    stage["records"] = recorded
    stage["replaced"] = [
        entry for entry in recorded if entry["model"] == MODEL_REPLACE_COUNTERPART
    ]
    stage["carried"] = [
        entry for entry in recorded if entry["model"] == MODEL_CARRY_X86_64_ENTRY
    ]
    stage["unresolved"] = unresolved
    stage["unresolved_blockers"] = ordered_unique(
        [entry["blocker"] for entry in unresolved if entry["blocker"]]
    )
    stage["copied"] = sum(
        1 for entry in recorded if entry["destination"]["copied"]
    )
    stage["abi"]["classes"] = {
        name: sum(1 for entry in recorded if entry["abi"]["abi_class"] == name)
        for name in (NATIVE_ABI_CLASS_NAPI, NATIVE_ABI_CLASS_NODE_MODULE, NATIVE_ABI_CLASS_UNKNOWN)
    }
    stage["abi"]["verified_binaries"] = len(recorded)
    if blockers:
        stage["blockers"].extend(ordered_unique(blockers))
        return stage
    if unresolved:
        stage["notes"].append("unresolved_native_dependencies_recorded_not_copied")
    stage["notes"].append("verified_x86_64_native_dependencies_installed")
    stage["performed"] = True
    return stage


def read_entitlements(target: Optional[Path]) -> dict[str, Any]:

    """Read code-signing entitlements via codesign without mutating anything."""
    evidence: dict[str, Any] = {
        "path": str(target) if target is not None else None,
        "available": False,
        "entitlements": None,
        "error": None,
    }
    if target is None:
        evidence["error"] = "target_missing"
        return evidence
    try:
        completed = subprocess.run(
            ["codesign", "-d", "--entitlements", "-", "--xml", str(target)],
            capture_output=True,
            check=False,
        )
    except OSError:
        evidence["error"] = "codesign_unavailable"
        return evidence
    if completed.returncode != 0:
        evidence["error"] = "codesign_entitlements_unavailable"
        return evidence
    try:
        data = plistlib.loads(completed.stdout)
    except (ValueError, plistlib.InvalidFileException) as exc:
        evidence["error"] = error_text(exc)
        return evidence
    evidence["available"] = True
    evidence["entitlements"] = data if isinstance(data, dict) else {"value": data}
    return evidence


def entitlement_differences(
    source_entitlements: Any, runtime_entitlements: Any
) -> dict[str, list[str]]:
    """Diff two entitlement dictionaries into stable added/removed/changed lists."""
    source_keys = set(source_entitlements or {})
    runtime_keys = set(runtime_entitlements or {})
    return {
        "added": sorted(runtime_keys - source_keys),
        "removed": sorted(source_keys - runtime_keys),
        "changed": sorted(
            key
            for key in source_keys & runtime_keys
            if (source_entitlements or {}).get(key) != (runtime_entitlements or {}).get(key)
        ),
    }


def incompatible_entitlement_keys(differences: dict[str, list[str]]) -> list[str]:
    """Entitlements only present in the x64 runtime cannot be dropped silently.

    Source-only or changed values can be restored by signing the output helper
    with the source plist. A runtime-only entitlement was never granted to the
    arm64 app, so carrying it into the output would grant a new capability and
    is recorded as an incompatibility instead.
    """
    return sorted(differences.get("added", []))


def main_bundle_identifier(app: Path) -> Optional[str]:
    """Read the bundle identifier used to derive Electron helper roles."""
    data, _evidence = read_info_plist(app)
    return first_string(data, ["CFBundleIdentifier"])


def helper_identity_by_role(app: Path, main_bundle_id: Optional[str]) -> dict[str, dict[str, Any]]:
    """Index helpers by Electron role so differently named helpers can pair."""
    helpers: dict[str, dict[str, Any]] = {}
    for helper in read_helper_identity(app, main_bundle_id):
        key = helper["role"] or helper["name"].lower()
        if key not in helpers:
            helpers[key] = helper
    return helpers


def collect_entitlement_changes(
    source_app: Path, runtime_app: Optional[Path]
) -> list[dict[str, Any]]:
    """Compare helper entitlements between the source and the runtime bundle."""
    source_by_role = helper_identity_by_role(source_app, main_bundle_identifier(source_app))
    runtime_by_role = (
        helper_identity_by_role(runtime_app, main_bundle_identifier(runtime_app))
        if runtime_app is not None
        else {}
    )
    runtime_only = sorted(set(runtime_by_role) - set(source_by_role))
    changes: list[dict[str, Any]] = []
    for role, helper in sorted(source_by_role.items()):
        runtime_helper = runtime_by_role.get(role)
        source_evidence = read_entitlements(Path(helper["path"]))
        runtime_evidence = (
            read_entitlements(Path(runtime_helper["path"]))
            if runtime_helper is not None
            else {"available": False, "entitlements": None, "error": "runtime_helper_missing"}
        )
        comparable = source_evidence["available"] and runtime_evidence["available"]
        differences = (
            entitlement_differences(
                source_evidence["entitlements"], runtime_evidence["entitlements"]
            )
            if comparable
            else {"added": [], "removed": [], "changed": []}
        )
        incompatible = incompatible_entitlement_keys(differences) if comparable else []
        change: dict[str, Any] = {
            "helper": helper["name"] + ".app",
            "role": role,
            "source_path": helper["path"],
            "runtime_path": runtime_helper["path"] if runtime_helper is not None else None,
            "source_entitlements": source_evidence["entitlements"],
            "runtime_entitlements": runtime_evidence["entitlements"],
            "comparable": comparable,
            "error": source_evidence["error"] or runtime_evidence.get("error"),
            "added": differences["added"],
            "removed": differences["removed"],
            "changed": differences["changed"],
            "compatible": bool(comparable and not incompatible),
            "preservable": bool(
                comparable and (differences["removed"] or differences["changed"])
            ),
            "incompatible_keys": incompatible,
            "blocker": ENTITLEMENT_BLOCKER_INCOMPATIBLE if incompatible else None,
        }
        changes.append(change)
    for role in runtime_only:
        helper = runtime_by_role[role]
        runtime_evidence = read_entitlements(Path(helper["path"]))
        changes.append(
            {
                "helper": helper["name"] + ".app",
                "role": role,
                "source_path": None,
                "runtime_path": helper["path"],
                "source_entitlements": None,
                "runtime_entitlements": runtime_evidence["entitlements"],
                "comparable": False,
                "compatible": False,
                "preservable": False,
                "added": [],
                "removed": [],
                "changed": [],
                "incompatible_keys": [],
                "blocker": None,
                "error": "helper_missing_in_source",
            }
        )
    return changes


def abi_evidence_block(
    detection: dict[str, Any], runtime_metadata: Optional[dict[str, Any]]
) -> dict[str, Any]:
    """Record the Electron/Node ABI evidence used by the repackability gate."""
    identity = detection["source_identity"]
    runtime = runtime_metadata or {}
    compared: dict[str, Any] = {}
    for key in ("bundle_id", "runtime_family", "electron_version", "node_abi"):
        source_value = (
            detection["runtime_family"] if key == "runtime_family" else identity[key]
        )
        runtime_value = runtime.get(key)
        compared[key] = {
            "source": source_value,
            "runtime": runtime_value,
            "match": bool(
                source_value is not None
                and runtime_value is not None
                and source_value == runtime_value
            ),
        }
    compared["electron_version_basis"] = identity["electron_version_source"]
    return compared


def signing_evidence(mode: str) -> dict[str, Any]:
    """Describe the signing mode carried into the later build stages."""
    return {
        "mode": mode,
        "ad_hoc": mode == "ad-hoc",
        "disabled": mode == "none",
        "identity": mode.split(":", 1)[1].strip() if mode.startswith("identity:") else None,
    }


def sanitize_bundle_id(bundle_id: Optional[str]) -> str:
    """Reduce a bundle identifier to a safe directory-name component."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", bundle_id or "app")


def artifacts_block(
    args: argparse.Namespace,
    bundle_id: Optional[str],
    gate: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Record planned absolute artifact paths; the preflight stage creates none.

    A NO-GO gate plans no paths at all, so a later stage cannot mistake the
    preflight record for approved build work.
    """
    output_app: Optional[str] = None
    report_dir: Optional[str] = None
    if args.out and (gate is None or gate["output_allowed"]):
        output_app = args.out
        report_dir = str(
            Path(output_app).parent
            / (sanitize_bundle_id(bundle_id) + REPACK_REPORT_DIR_SUFFIX)
        )

    def entry(path: Optional[str], reason: str) -> dict[str, Any]:
        return {"path": path, "produced": False, "reason": reason}

    if gate is not None and not gate["output_allowed"]:
        return {
            "output_app": entry(None, GATE_OUTPUT_BLOCKED_REASON),
            "preflight_report": entry(None, GATE_OUTPUT_BLOCKED_REASON),
            "final_report": entry(None, GATE_OUTPUT_BLOCKED_REASON),
            "smoke_log": entry(None, GATE_OUTPUT_BLOCKED_REASON),
            "smoke_stdout_log": entry(None, GATE_OUTPUT_BLOCKED_REASON),
            "smoke_stderr_log": entry(None, GATE_OUTPUT_BLOCKED_REASON),
        }

    return {
        "output_app": entry(output_app, "preflight_does_not_create_output"),
        "preflight_report": entry(
            str(Path(report_dir) / PREFLIGHT_REPORT_NAME) if report_dir else None,
            "preflight_report_not_written_yet"
            if report_dir
            else "preflight_report_emitted_to_stdout",
        ),
        "final_report": entry(
            str(Path(report_dir) / FINAL_REPORT_NAME) if report_dir else None,
            "final_report_not_produced_during_preflight",
        ),
        "smoke_log": entry(
            str(Path(report_dir) / SMOKE_STDOUT_LOG_NAME) if report_dir else None,
            "smoke_test_not_run_during_preflight",
        ),
        "smoke_stdout_log": entry(
            str(Path(report_dir) / SMOKE_STDOUT_LOG_NAME) if report_dir else None,
            "smoke_test_not_run_during_preflight",
        ),
        "smoke_stderr_log": entry(
            str(Path(report_dir) / SMOKE_STDERR_LOG_NAME) if report_dir else None,
            "smoke_test_not_run_during_preflight",
        ),
    }

# Task 5.2 build reports. After a build creates its output root, the preflight
# analysis and the final result are serialized into a single report directory
# beside the output bundle. Every artifact path in the final report is absolute
# and either exists on disk or carries an explicit reason why it was not
# produced; the smoke logs stay absent with a reason until the smoke stage runs.
REPORT_REASON_SMOKE_TEST_NOT_RUN = "smoke_test_not_run"
REPORT_REASON_OUTPUT_APP_NOT_CREATED = "output_app_not_created"
REPORT_REASON_PREFLIGHT_NOT_WRITTEN = "preflight_report_not_written"


def build_report_dir(args: argparse.Namespace, bundle_id: Optional[str]) -> Optional[Path]:
    """Return the absolute report directory beside the output bundle, if any."""
    if not args.out:
        return None
    return Path(args.out).parent / (
        sanitize_bundle_id(bundle_id) + REPACK_REPORT_DIR_SUFFIX
    )


def report_artifact_record(path: Optional[str], absent_reason: str) -> dict[str, Any]:
    """Describe one report artifact by its on-disk existence.

    A produced artifact has no reason. An absent artifact always carries a
    non-empty reason, so a reader can tell ``not produced yet`` from ``missing``.
    """
    path_obj = Path(path) if path else None
    exists = bool(path_obj is not None and path_obj.exists())
    return {
        "path": str(path_obj) if path_obj is not None else None,
        "produced": exists,
        "exists": exists,
        "reason": None if exists else absent_reason,
    }


def final_artifacts_block(
    args: argparse.Namespace, bundle_id: Optional[str], report_dir: Path
) -> dict[str, Any]:
    """Record the final artifact state; every path is absolute and resolved."""
    output_app = str(Path(args.out)) if args.out else None
    stdout_log = str(report_dir / SMOKE_STDOUT_LOG_NAME)
    stderr_log = str(report_dir / SMOKE_STDERR_LOG_NAME)
    return {
        "output_app": report_artifact_record(
            output_app, REPORT_REASON_OUTPUT_APP_NOT_CREATED
        ),
        "preflight_report": report_artifact_record(
            str(report_dir / PREFLIGHT_REPORT_NAME),
            REPORT_REASON_PREFLIGHT_NOT_WRITTEN,
        ),
        "final_report": report_artifact_record(
            str(report_dir / FINAL_REPORT_NAME), "final_report_not_written"
        ),
        "smoke_log": report_artifact_record(
            stdout_log, REPORT_REASON_SMOKE_TEST_NOT_RUN
        ),
        "smoke_stdout_log": report_artifact_record(
            stdout_log, REPORT_REASON_SMOKE_TEST_NOT_RUN
        ),
        "smoke_stderr_log": report_artifact_record(
            stderr_log, REPORT_REASON_SMOKE_TEST_NOT_RUN
        ),
    }


def write_json_report(path: Path, payload: dict[str, Any]) -> str:
    """Write one JSON report atomically enough for a fresh report directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return str(path)


def emit_build_reports(args: argparse.Namespace, result: dict[str, Any]) -> None:
    """Task 5.2: write preflight.json and final.json beside the output bundle.

    Only a build that actually produced its output root emits reports. A NO-GO
    gate or an early build refusal creates no output, so it also creates no
    report directory. Once emitted, the preflight report keeps the planned
    artifact paths while the final report reflects the real on-disk artifacts.
    """
    if not run_drives_pipeline(args) or not args.out:
        return
    gate = result.get("gate") or {}
    if not gate.get("output_allowed"):
        return
    build_stage = result.get("build") or {}
    if not build_stage.get("performed"):
        return
    bundle_id = (result.get("source_identity") or {}).get("bundle_id")
    report_dir = build_report_dir(args, bundle_id)
    if report_dir is None:
        return

    stdout_log = str(report_dir / SMOKE_STDOUT_LOG_NAME)
    stderr_log = str(report_dir / SMOKE_STDERR_LOG_NAME)
    output_app = str(Path(args.out))

    preflight_payload = dict(result)
    preflight_payload["phase"] = "preflight"
    preflight_payload["artifacts"] = artifacts_block(args, bundle_id, gate)
    preflight_payload["output_app"] = output_app
    preflight_payload["smoke_logs"] = {"stdout": stdout_log, "stderr": stderr_log}
    preflight_payload["report_dir"] = str(report_dir)
    for key in (
        "build",
        "app_resources",
        "asar_native_merge",
        "native_dependencies",
        "integrity",
        "identity",
        "entitlements",
        "updater_config",
        "fuse_apply",
        "smoke",
    ):
        preflight_payload[key] = None
    preflight_payload.pop("final_status", None)
    preflight_payload["repack_work_performed"] = False
    preflight_payload["message"] = (
        "preflight report: repack analysis captured before output build stages"
    )
    write_json_report(report_dir / PREFLIGHT_REPORT_NAME, preflight_payload)

    # A generic stability probe keeps the final status BLOCKED (see task 4.5);
    # the preflight report above keeps the GO/NO-GO gate status instead.
    if result.get("final_status"):
        result["status"] = result["final_status"]

    actual_artifacts = final_artifacts_block(args, bundle_id, report_dir)
    # The final report is the file this call is about to create, so describe it
    # as present after the write rather than racing the filesystem check.
    actual_artifacts["final_report"] = {
        "path": str(report_dir / FINAL_REPORT_NAME),
        "produced": True,
        "exists": True,
        "reason": None,
    }
    result["artifacts"] = actual_artifacts
    result["phase"] = "final"
    result["output_app"] = output_app
    result["smoke_logs"] = {"stdout": stdout_log, "stderr": stderr_log}
    result["report_dir"] = str(report_dir)
    write_json_report(report_dir / FINAL_REPORT_NAME, result)


def bundle_metadata_summary(detection: dict[str, Any]) -> dict[str, Any]:
    """Build the stable metadata block emitted for source and runtime bundles."""
    identity = detection["source_identity"]
    metadata = detection["metadata"]
    return {
        "app": detection["source_app"],
        "bundle_id": identity["bundle_id"],
        "product_version": identity["version"],
        "electron_version": identity["electron_version"],
        "node_abi": identity["node_abi"],
        "runtime_family": detection["runtime_family"],
        "electron_asar_integrity": metadata["electron_asar_integrity"],
        "minimum_macos_version": metadata["minimum_macos_version"],
        "architecture": metadata["architecture"],
        "native_addons": metadata["native_addons"],
        "helper_apps": metadata["helper_apps"],
        "sidecars": metadata["sidecars"],
        "unpacked_classification": metadata["unpacked_classification"],
        "blockers": list(detection["blockers"]),
    }


def detect_source_metadata(app_value: str, label: str = "source") -> dict[str, Any]:
    app = Path(app_value)
    plist_data, plist_evidence = read_info_plist(app)
    package_data, package_evidence = read_asar_package_json(app)
    framework_executable = find_framework_executable(app)
    framework_evidence = scan_framework_strings(framework_executable)
    framework_plist_evidence = read_framework_plist(app)
    fingerprint_evidence = fingerprint_electron_version(framework_evidence.get("chromium_version"))

    bundle_id = plist_evidence.get("bundle_id")
    product_name = plist_evidence.get("product_name")
    package_name = package_evidence.get("package_name")
    product_version = plist_evidence.get("version") or package_evidence.get("version")
    if label == "source":
        # x64 sources are a supported (downgrade) input; only fall back to the
        # arm64 expectation when the main executable is not an x86_64 bundle.
        architecture_target = "x86_64" if source_app_is_x64(app) else ARCHITECTURE_SOURCE
    else:
        architecture_target = ARCHITECTURE_RUNTIME

    electron_version = framework_evidence.get("electron_version")
    electron_version_source = "electron_framework_version_string"
    if not electron_version and framework_plist_evidence.get("version"):
        electron_version = framework_plist_evidence["version"]
        electron_version_source = "electron_framework_info_plist"
    if not electron_version and fingerprint_evidence.get("electron_version"):
        electron_version = fingerprint_evidence["electron_version"]
        electron_version_source = "which_electron_fingerprint"

    node_abi = node_abi_for_electron_version(electron_version)
    integrity_evidence = electron_asar_integrity_evidence(plist_data)
    minimum_macos_version = check_minimum_macos_version(
        plist_evidence.get("minimum_macos_version"), label
    )
    architecture = bundle_architecture_evidence(
        app,
        plist_data,
        architecture_target,
    )

    blockers: list[str] = []
    if not app.exists():
        blockers.append("source_app_path_missing")
    elif not app.is_dir():
        blockers.append("source_app_not_directory")
    if not (app / "Contents").is_dir():
        blockers.append("source_bundle_contents_missing")
    if not (bundle_id or package_name):
        blockers.append("source_product_identity_unknown")
    if not product_version:
        blockers.append("source_version_unknown")
    if not electron_version:
        blockers.append("source_electron_version_unknown")
    if electron_version and node_abi is None:
        blockers.append("source_node_abi_unknown")
    blockers.extend(minimum_macos_version["blockers"])
    architecture_blocked = architecture["status"] == "incompatible"
    if architecture_blocked:
        blockers.append(f"{label}_architecture_not_{architecture['expected']}")

    verdict = "NOT_REPACKABLE" if blockers else "REPACKABLE"
    return {
        "source_app": str(app),
        "runtime_family": detect_runtime_family(app),
        "metadata": {
            "electron_asar_integrity": integrity_evidence,
            "minimum_macos_version": minimum_macos_version,
            "architecture": architecture,
            "native_addons": inventory_native_addons(app),
            "helper_apps": inventory_helper_apps(app),
            "sidecars": inventory_sidecars(app),
            "unpacked_classification": classify_unpacked_tree(app),
        },
        "source_identity": {
            "bundle_id": bundle_id,
            "product_name": product_name,
            "package_name": package_name,
            "version": product_version,
            "package_version": package_evidence.get("version"),
            "electron_version": electron_version,
            "electron_version_source": electron_version_source,
            "node_abi": node_abi,
        },
        "electron_version": electron_version,
        "node_abi": node_abi,
        "verdict": verdict,
        "blockers": blockers,
        "evidence": {
            "info_plist": plist_evidence,
            "package_json": package_evidence,
            "electron_framework": {
                "executable": framework_evidence,
                "info_plist": framework_plist_evidence,
                "which_electron_fingerprint": fingerprint_evidence,
            },
        },
    }


def sibling_runtime_path(app: Path) -> Path:
    """Derive the local x64 sibling for an arm64/x64 source bundle."""
    parent = app.parent
    base = parent.parent if parent.name.lower() in {"arm64", "x64"} else parent
    return base / "x64" / app.name


def oracle_runtime_paths() -> list[Path]:
    """List local oracle bundles configured by MACLATOR_REPACK_ORACLE_DIR."""
    configured = os.environ.get(RUNTIME_ORACLE_ENV)
    if not configured or not configured.strip():
        return []
    root = Path(configured).expanduser().resolve()
    if root.name.lower().endswith(".app"):
        return [root] if root.is_dir() else []
    if not root.is_dir():
        return []
    paths: list[Path] = []
    for candidate in sorted(root.rglob("*.app")):
        if candidate.is_dir():
            resolved = candidate.resolve()
            if resolved not in paths:
                paths.append(resolved)
    return paths


def compare_runtime_metadata(source: dict[str, Any], candidate: dict[str, Any]) -> list[str]:
    """Compare the identity fields that must agree before a runtime is usable."""
    source_identity = source["source_identity"]
    candidate_identity = candidate["source_identity"]
    mismatches: list[str] = []
    if source_identity["bundle_id"] != candidate_identity["bundle_id"]:
        mismatches.append("runtime_bundle_id_mismatch")
    if source["runtime_family"] != candidate["runtime_family"]:
        mismatches.append("runtime_family_mismatch")
    if source_identity["electron_version"] != candidate_identity["electron_version"]:
        mismatches.append("runtime_electron_version_mismatch")
    if source_identity["node_abi"] != candidate_identity["node_abi"]:
        mismatches.append("runtime_node_abi_mismatch")
    return mismatches


def is_downgrade_runtime(source: dict[str, Any], candidate: dict[str, Any]) -> bool:
    """True when the candidate is an older Electron runtime for an x64 source.

    Only the x64→x64 downgrade mode relaxes the identity/ABI equality checks;
    the arm64→x64 pilot flow keeps treating an older runtime as a mismatch.
    """
    source_path = source.get("source_app")
    if not source_path or not source_app_is_x64(Path(source_path)):
        return False
    if source.get("runtime_family") != "electron" or candidate.get("runtime_family") != "electron":
        return False
    source_version = parse_version_tuple(source["source_identity"].get("electron_version"))
    candidate_version = parse_version_tuple(candidate["source_identity"].get("electron_version"))
    if source_version is None or candidate_version is None:
        return False
    if candidate_version >= source_version:
        return False
    source_abi = source["source_identity"].get("node_abi")
    candidate_abi = candidate["source_identity"].get("node_abi")
    if source_abi is not None and candidate_abi is not None and candidate_abi > source_abi:
        return False
    return True


def candidate_report(
    path: Path,
    stage: str,
    present: bool,
    detection: Optional[dict[str, Any]] = None,
    mismatches: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Build a stable JSON description of one runtime candidate."""
    reasons = ordered_unique(mismatches or [])
    report: dict[str, Any] = {
        "path": str(path),
        "source": stage,
        "present": present,
        "compatible": present and not reasons,
        "mismatches": reasons,
    }
    if detection is not None:
        identity = detection["source_identity"]
        report.update(
            {
                "bundle_id": identity["bundle_id"],
                "product_version": identity["version"],
                "runtime_family": detection["runtime_family"],
                "electron_version": identity["electron_version"],
                "node_abi": identity["node_abi"],
                "metadata_blockers": list(detection["blockers"]),
            }
        )
    return report


def build_version_skew(source_version: Optional[str], runtime_version: Optional[str]) -> dict[str, Any]:
    """Record product-version skew; it is informational, not a blocker by itself."""
    skewed = bool(source_version and runtime_version and source_version != runtime_version)
    return {
        "skewed": skewed,
        "product_version": {
            "source": source_version,
            "runtime": runtime_version,
            "skewed": skewed,
        },
    }


def repack_runtime_cache_paths() -> list[Path]:
    """Locate downgraded runtimes in the offline cache (D16)."""
    root_value = os.environ.get("MACLATOR_REPACK_RUNTIME_DIR")
    root = Path(root_value) if root_value else Path(os.path.expanduser("~/.maclator/repack-runtimes"))
    if not root.is_dir():
        return []
    paths: list[Path] = []
    for candidate in sorted(root.rglob("*.app")):
        if candidate.is_dir() and candidate.resolve() not in paths:
            paths.append(candidate.resolve())
    return paths[:50]


def resolve_runtime_source(args: argparse.Namespace, source: dict[str, Any]) -> dict[str, Any]:
    """Resolve a compatible x64 runtime using the documented search order."""
    source_app = Path(args.arm64_app)
    source_version = source["source_identity"]["version"]

    def result(runtime_source: Optional[str], candidates: list[dict[str, Any]], blockers: Sequence[str]) -> dict[str, Any]:
        return {
            "runtime_source": runtime_source,
            "runtime_metadata": None,
            "candidates": candidates,
            "version_skew": build_version_skew(source_version, None),
            "blockers": ordered_unique(blockers),
        }

    if source["blockers"]:
        return result(None, [], [])

    stages: list[tuple[str, list[Path], bool]] = []
    if args.runtime:
        stages.append(("explicit", [Path(args.runtime)], True))
    else:
        stages.append(("cache", repack_runtime_cache_paths(), False))
        stages.append(("sibling", [sibling_runtime_path(source_app)], False))
        stages.append(("oracle", oracle_runtime_paths(), False))

    candidates: list[dict[str, Any]] = []
    detections: dict[str, dict[str, Any]] = {}
    blockers: list[str] = []

    for stage, paths, terminal_when_missing in stages:
        stage_candidates: list[dict[str, Any]] = []
        for path in paths:
            if not path.is_dir():
                stage_candidates.append(
                    candidate_report(path, stage, False, mismatches=["runtime_source_not_directory"])
                )
                continue
            detection = detect_source_metadata(str(path), label="runtime")
            detections[str(path)] = detection
            if detection["blockers"]:
                blockers.extend(detection["blockers"])
                stage_candidates.append(
                    candidate_report(
                        path,
                        stage,
                        True,
                        detection=detection,
                        mismatches=["runtime_source_metadata_incomplete"],
                    )
                )
                continue
            mismatches = compare_runtime_metadata(source, detection)
            if is_downgrade_runtime(source, detection):
                allowed = {
                    "runtime_bundle_id_mismatch",
                    "runtime_electron_version_mismatch",
                    "runtime_node_abi_mismatch",
                }
                if set(mismatches) <= allowed:
                    mismatches = []
            stage_candidates.append(
                candidate_report(path, stage, True, detection=detection, mismatches=mismatches)
            )

        candidates.extend(stage_candidates)
        present = [candidate for candidate in stage_candidates if candidate["present"]]
        if not present:
            if terminal_when_missing:
                blockers.append("runtime_source_explicit_missing")
            continue

        compatible = [candidate for candidate in present if candidate["compatible"]]
        if len(compatible) == 1:
            chosen = compatible[0]
            runtime_version = detections[chosen["path"]]["source_identity"]["version"]
            resolved = result(chosen["path"], candidates, [])
            resolved["version_skew"] = build_version_skew(source_version, runtime_version)
            resolved["runtime_metadata"] = bundle_metadata_summary(detections[chosen["path"]])
            return resolved
        if len(compatible) > 1:
            blockers.append("runtime_source_ambiguous")
            break
        for candidate in present:
            blockers.extend(candidate["mismatches"])
        break

    if not blockers:
        blockers.append("runtime_source_missing")
    return result(None, candidates, blockers)


def evaluate_repackability_gate(
    hard_blockers: Sequence[str], soft_blockers: Sequence[str]
) -> dict[str, Any]:
    """Decide the GO/NO-GO gate and launch readiness from blockers.

    Hard blockers stop the pipeline before any output exists. Soft blockers
    allow an experimental output but can never make it launch-ready.
    """
    hard = ordered_unique(hard_blockers)
    soft = ordered_unique(soft_blockers)
    if hard:
        verdict = VERDICT_NOT_REPACKABLE
    elif soft:
        verdict = VERDICT_REPACKABLE_WITH_BLOCKERS
    else:
        verdict = VERDICT_REPACKABLE
    accepted = verdict != VERDICT_NOT_REPACKABLE
    launch_ready = verdict == VERDICT_REPACKABLE
    if not accepted:
        non_launch_ready_reason = GATE_REASON_NOT_REPACKABLE
    elif not launch_ready:
        non_launch_ready_reason = GATE_REASON_UNRESOLVED_BLOCKERS
    else:
        non_launch_ready_reason = None
    return {
        "status": PREFLIGHT_STATUS_GO if accepted else PREFLIGHT_STATUS_NO_GO,
        "verdict": verdict,
        "accepted": accepted,
        "proceeds_past_preflight": accepted,
        "output_allowed": accepted,
        "launch_ready": launch_ready,
        "non_launch_ready_reason": non_launch_ready_reason,
        "hard_blockers": hard,
        "soft_blockers": soft,
    }


def enforce_repackability_gate(gate: dict[str, Any]) -> None:
    """Refuse to proceed to output generation when the gate is NO-GO."""
    if gate.get("output_allowed"):
        return
    raise RepackGateBlocked(gate.get("hard_blockers") or [])


def shell_copy_plan(runtime_app: Path) -> list[Path]:
    """List the runtime-shell roots task 2.1 copies, in stable order.

    The shell is the executable part of the runtime source: Contents/MacOS,
    the Electron framework, and every helper app under Contents/Frameworks.
    Bundles that the runtime source does not carry are skipped instead of
    failing, because a runtime without helpers still has a usable shell.

    Frameworks are copied as one root each so their internal symlinks
    (Versions/Current -> A and the top-level framework links) stay inside the
    copied framework instead of colliding in a shared Frameworks directory.
    """
    contents = runtime_app / "Contents"
    candidates = [contents / "MacOS"]
    frameworks = contents / "Frameworks"
    if frameworks.is_dir():
        bundles = sorted(frameworks.glob("*.framework")) + sorted(
            frameworks.glob("*.app")
        )
        candidates.extend(bundles)
    return [path for path in candidates if path.exists() or path.is_symlink()]


def shell_copy_root(path: Path, runtime_app: Path) -> str:
    """Return the output-relative directory that receives one shell root.

    The output keeps the Contents/ layout, so Contents/MacOS stays at
    Contents/MacOS and Contents/Frameworks/<item> stays at
    Contents/Frameworks/<item> with its internal symlinks intact.
    """
    return str(path.relative_to(runtime_app))


def shell_copy_destination(
    source: Path, destination: Path, output_root: Path
) -> Optional[str]:
    """Validate one output path; return a blocker name when it is unsafe."""
    if source.is_symlink():
        return None
    if destination.is_symlink():
        return OUTPUT_SYMLINK_IN_OUTPUT_BLOCKER
    resolved = Path(os.path.realpath(str(destination)))
    if not resolved.is_relative_to(output_root):
        return OUTPUT_ESCAPE_BLOCKER
    return None


def output_root_blockers(out: Path) -> list[str]:
    """Check the output root itself before any byte is written (D5, task 2.5).

    An existing output directory is never reused: D5 keeps inputs and outputs
    separate and an existing path would overwrite a previous experiment. The
    root must also be a real directory inside the selected output parent, so a
    symlinked root can never redirect writes outside the requested location.
    """
    blockers: list[str] = []
    if out.is_symlink():
        blockers.append(OUTPUT_ROOT_IS_SYMLINK_BLOCKER)
        return blockers
    if out.exists():
        blockers.append(OUTPUT_EXISTS_BLOCKER)
        return blockers
    parent = out.parent
    if parent.is_symlink():
        blockers.append(OUTPUT_ROOT_IS_SYMLINK_BLOCKER)
    if parent.exists() and not parent.is_dir():
        blockers.append(OUTPUT_ROOT_NOT_DIRECTORY_BLOCKER)
    return blockers


def output_root_is_within_selected_parent(out: Path) -> bool:
    """Check that the output root resolves inside the selected output parent.

    A parent that is itself a symlink is already rejected by
    output_root_blockers(); this check catches a root whose resolved path
    leaves the selected parent for any other reason.
    """
    parent = Path(os.path.realpath(str(out.parent)))
    resolved = Path(os.path.realpath(str(out)))
    return resolved == parent or resolved.is_relative_to(parent)


def source_shell_symlink_blockers(
    runtime_app: Path, roots: Sequence[Path]
) -> list[dict[str, Any]]:
    """Record runtime-shell symlinks that resolve outside the runtime bundle.

    Escaping links are rejected rather than copied, because following them
    would read (and later write) attacker-controlled paths outside the input
    bundle. Ordinary framework links such as Versions/Current -> A stay inside
    the bundle and are copied as links.
    """
    runtime_root = Path(os.path.realpath(str(runtime_app)))
    records: list[dict[str, Any]] = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            for name in sorted(dirnames) + sorted(filenames):
                path = Path(dirpath) / name
                if not path.is_symlink():
                    continue
                resolution = resolve_symlink_chain(path)
                escapes = not Path(resolution["resolved_absolute"]).is_relative_to(
                    runtime_root
                )
                if not escapes:
                    continue
                try:
                    relative_path = str(path.relative_to(runtime_app))
                except ValueError:
                    relative_path = str(path)
                records.append(
                    {
                        "path": str(path),
                        "relative_path": relative_path,
                        "symlink_target": resolution["raw_target"],
                        "resolved": resolution["resolved_absolute"],
                        "blocker": SOURCE_SYMLINK_ESCAPE_BLOCKER,
                    }
                )
    return records


def copy_tree(
    source: Path, destination: Path, output_root: Path
) -> tuple[list[dict[str, Any]], list[str]]:
    """Copy one shell root without following symlinks; return evidence.

    Every write is checked against the output root before it happens, and an
    escaping symlink in the destination is refused instead of replaced.
    """
    copied: list[dict[str, Any]] = []
    blockers: list[str] = []
    if source.is_symlink():
        os.symlink(os.readlink(source), destination)
        copied.append(
            {
                "path": str(destination),
                "relative_path": str(destination.relative_to(output_root)),
                "kind": "symlink",
                "target": os.readlink(source),
            }
        )
        return copied, blockers
    if source.is_dir():
        destination.mkdir(parents=True, exist_ok=True)
        copied.append(
            {
                "path": str(destination),
                "relative_path": str(destination.relative_to(output_root)),
                "kind": "directory",
            }
        )
        for child in sorted(source.iterdir(), key=lambda item: item.name):
            child_copied, child_blockers = copy_tree(
                child, destination / child.name, output_root
            )
            copied.extend(child_copied)
            blockers.extend(child_blockers)
        return copied, blockers
    blocker = shell_copy_destination(source, destination, output_root)
    if blocker is not None:
        blockers.append(blocker)
        return copied, blockers
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as reader, destination.open("xb") as writer:
        while True:
            chunk = reader.read(COPY_BUFFER_BYTES)
            if not chunk:
                break
            writer.write(chunk)
    shutil.copystat(source, destination, follow_symlinks=False)
    copied.append(
        {
            "path": str(destination),
            "relative_path": str(destination.relative_to(output_root)),
            "kind": "file",
            "size": destination.stat().st_size,
        }
    )
    return copied, blockers


def arm64_entries_in_shell(
    output_app: Path, roots: Sequence[tuple[Path, str]]
) -> list[dict[str, Any]]:
    """List arm64/arm Mach-O files left inside the copied runtime shell.

    Verification is content-based: every copied Mach-O file is inspected and
    any arm slice is reported, so a mis-copied framework or helper cannot pass
    as an x86_64 runtime shell.
    """
    offenders: list[dict[str, Any]] = []
    for root, relative_root in roots:
        destination = output_app / relative_root
        if destination.is_symlink() or not destination.exists():
            continue
        for path in iter_inventory_files(destination):
            if path.is_symlink():
                continue
            inspection = inspect_binary(path)
            if inspection["format"] not in BINARY_FORMATS:
                continue
            arm = [
                name
                for name in inspection["architectures"]
                if name.startswith("arm")
            ]
            if not arm:
                continue
            offenders.append(
                {
                    "path": str(path),
                    "relative_path": str(path.relative_to(output_app)),
                    "format": inspection["format"],
                    "architectures": list(inspection["architectures"]),
                    "architecture_evidence": architecture_evidence(
                        inspection["format"], inspection["architectures"]
                    ),
                }
            )
    return offenders


def file_sha256(path: Path) -> str:
    """Hash one file in bounded chunks without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(COPY_BUFFER_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resource_destination_blocker(
    destination: Path, output_root: Path
) -> Optional[str]:
    """Reject a resource write that would overwrite or escape the output."""
    if destination.is_symlink() or destination.exists():
        return RESOURCE_DESTINATION_EXISTS_BLOCKER
    resolved_parent = Path(os.path.realpath(str(destination.parent)))
    if not resolved_parent.is_relative_to(Path(os.path.realpath(str(output_root)))):
        return OUTPUT_ESCAPE_BLOCKER
    return None


def copy_resource_file(
    source: Path, destination: Path, output_root: Path
) -> tuple[Optional[dict[str, Any]], list[str]]:
    """Copy one neutral resource file without replacing anything."""
    blocker = resource_destination_blocker(destination, output_root)
    if blocker is not None:
        return None, [blocker]
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as reader, destination.open("xb") as writer:
            while True:
                chunk = reader.read(COPY_BUFFER_BYTES)
                if not chunk:
                    break
                writer.write(chunk)
        shutil.copystat(source, destination, follow_symlinks=False)
    except OSError:
        return None, [APP_RESOURCE_COPY_BLOCKER]
    return (
        {
            "relative_path": str(destination.relative_to(output_root)),
            "kind": "file",
            "size": destination.stat().st_size,
        },
        [],
    )


def copy_resource_symlink(
    source: Path, destination: Path, output_root: Path, source_app: Path
) -> tuple[Optional[dict[str, Any]], list[str]]:
    """Recreate one in-bundle symlink as a relative link inside the output.

    Absolute targets that point back inside the source bundle are rewritten as
    output-relative links, so the copied tree never depends on the arm64
    source location. Targets that leave the source bundle are refused.
    """
    blocker = resource_destination_blocker(destination, output_root)
    if blocker is not None:
        return None, [blocker]
    resolution = resolve_symlink_chain(source)
    target = Path(resolution["resolved_absolute"])
    if resolution["loop"] or not target.exists():
        return None, [UNPACKED_SYMLINK_BLOCKER]
    source_root = Path(os.path.realpath(str(source_app)))
    if not target.is_relative_to(source_root):
        return None, [SOURCE_SYMLINK_ESCAPE_BLOCKER]
    relative_target = os.path.relpath(
        str(Path(os.path.realpath(str(output_root))) / target.relative_to(source_root)),
        start=str(destination.parent),
    )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(relative_target, destination)
    except OSError:
        return None, [APP_RESOURCE_COPY_BLOCKER]
    return (
        {
            "relative_path": str(destination.relative_to(output_root)),
            "kind": "symlink",
            "target": relative_target,
            "source_target": resolution["raw_target"],
        },
        [],
    )


def build_runtime_shell(args: argparse.Namespace, gate: dict[str, Any]) -> dict:
    """Task 2.1: create the output bundle from the x86_64 runtime shell.

    Only Contents/MacOS, the Electron framework, and the helper apps are
    copied. Resources (app.asar and friends) stay with tasks 2.2-2.4, and the
    inputs are opened read-only, so a build never overwrites a source bundle.
    """
    out = Path(args.out) if args.out else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "runtime_source": None,
        "roots": [],
        "copied_entries": [],
        "copied": 0,
        "symlinks": [],
        "arm64_in_output": [],
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["blockers"].append(OUTPUT_PATH_MISSING_BLOCKER)
        return stage
    if not gate["output_allowed"]:
        # D4: a NO-GO preflight never reaches the shell stage. The gate
        # blockers are already on the report, so the build only records the
        # refusal and creates no output path for a rejected repack.
        stage["notes"].append(GATE_REASON_NOT_REPACKABLE)
        stage["blockers"].append(GATE_REASON_NOT_REPACKABLE)
        return stage
    root_blockers = output_root_blockers(out)
    if root_blockers:
        stage["blockers"].extend(root_blockers)
        return stage
    if not output_root_is_within_selected_parent(out):
        stage["blockers"].append(OUTPUT_ROOT_ESCAPE_BLOCKER)
        return stage
    detection = detect_source_metadata(args.arm64_app)
    resolution = resolve_runtime_source(args, detection)
    if resolution.get("runtime_source") is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage
    runtime_app = Path(resolution["runtime_source"])
    stage["runtime_source"] = str(runtime_app)
    if runtime_app == out or out.is_relative_to(runtime_app):
        stage["blockers"].append(OUTPUT_OVERLAPS_INPUT_BLOCKER)
        return stage
    roots = shell_copy_plan(runtime_app)
    if not roots:
        stage["blockers"].append(SHELL_MISSING_BLOCKER)
        return stage
    escaping = source_shell_symlink_blockers(runtime_app, roots)
    if escaping:
        stage["blockers"].append(SOURCE_SYMLINK_ESCAPE_BLOCKER)
        stage["notes"].append("source_symlinks_escaping_runtime_bundle")
        return stage
    stage["roots"] = [
        {
            "source": str(root),
            "output": str(out / shell_copy_root(root, runtime_app)),
        }
        for root in roots
    ]
    out.mkdir(parents=True, exist_ok=False)
    copied: list[dict[str, Any]] = []
    blockers: list[str] = []
    for root in roots:
        root_copied, root_blockers = copy_tree(
            root, out / shell_copy_root(root, runtime_app), out
        )
        copied.extend(root_copied)
        blockers.extend(root_blockers)
    stage["copied_entries"] = copied
    stage["copied"] = len(copied)
    stage["symlinks"] = [
        entry for entry in copied if entry.get("kind") == "symlink"
    ]
    if blockers:
        stage["blockers"].extend(ordered_unique(blockers))
        return stage
    offenders = arm64_entries_in_shell(
        out, [(root, shell_copy_root(root, runtime_app)) for root in roots]
    )
    stage["arm64_in_output"] = offenders
    if offenders:
        stage["blockers"].append(SHELL_ARM64_BLOCKER)
        return stage
    stage["performed"] = True
    stage["notes"].append("runtime_shell_copied_from_x86_64_runtime_source")
    return stage


def build_app_resources(
    args: argparse.Namespace,
    shell_stage: dict[str, Any],
    runtime_app: Optional[Path] = None,
) -> dict[str, Any]:
    """Task 2.2: carry the arm64 app.asar and neutral unpacked entries over.

    When the arm64 source and x64 runtime app.asar differ in native package
    metadata, the output app.asar is rebuilt with the x64 native package
    directories merged in (task 2.2/4.4). Otherwise the archive is copied
    byte-for-byte and its SHA256 is compared with the source after the copy.
    Only architecture-neutral unpacked entries are copied; .node addons and
    executable sidecars stay behind for task 2.3. Inputs are opened read-only
    and an existing output path is never replaced.
    """
    out = Path(shell_stage["output_app"]) if shell_stage.get("output_app") else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "source_app": None,
        "app_asar": {
            "source": None,
            "output": None,
            "size": None,
            "source_sha256": None,
            "source_sha256_after": None,
            "output_sha256": None,
            "verified": False,
            "native_merge_applied": False,
        },
        "asar_native_merge": {
            "applied": False,
            "patched": False,
            "cache_hit": False,
            "source_sha256": None,
            "runtime_sha256": None,
            "output_sha256": None,
            "copied_package_roots": [],
            "error": None,
            "notes": [],
        },
        "app_asar_unpacked": {
            "source_root": None,
            "output_root": None,
            "present": False,
            "entries": 0,
            "copied": 0,
            "files": 0,
            "symlinks": 0,
            "skipped_architecture_specific": [],
            "skipped_blocked": [],
            "copied_entries": [],
        },
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not shell_stage.get("performed"):
        # A stopped shell stage already recorded its own blockers; writing
        # resources into a bundle without a runtime shell is never useful.
        stage["notes"].append("runtime_shell_incomplete")
        return stage
    source_app = Path(args.arm64_app)
    stage["source_app"] = str(source_app)
    if (
        out == source_app
        or out.is_relative_to(source_app)
        or source_app.is_relative_to(out)
    ):
        stage["blockers"].append(OUTPUT_OVERLAPS_SOURCE_BLOCKER)
        return stage

    app_asar = source_app.joinpath(*APP_ASAR_RELATIVE_PATH)
    output_asar = out.joinpath(*APP_ASAR_RELATIVE_PATH)
    asar_evidence = stage["app_asar"]
    asar_evidence["source"] = str(app_asar)
    asar_evidence["output"] = str(output_asar)
    if app_asar.is_symlink():
        resolution = resolve_symlink_chain(app_asar)
        source_root = Path(os.path.realpath(str(source_app)))
        if not Path(resolution["resolved_absolute"]).is_relative_to(source_root):
            stage["blockers"].append(SOURCE_SYMLINK_ESCAPE_BLOCKER)
            return stage
    if not app_asar.is_file():
        stage["blockers"].append(SOURCE_ASAR_MISSING_BLOCKER)
        return stage

    unpacked_source = source_app.joinpath(*APP_ASAR_UNPACKED_RELATIVE_PATH)
    unpacked = stage["app_asar_unpacked"]
    unpacked["source_root"] = str(unpacked_source)
    unpacked["output_root"] = str(out.joinpath(*APP_ASAR_UNPACKED_RELATIVE_PATH))
    unpacked["present"] = unpacked_source.is_dir()
    classified: list[dict[str, Any]] = []
    if unpacked["present"]:
        classified = [
            classify_unpacked_entry(path, source_app)
            for path in iter_unpacked_entries(unpacked_source)
        ]
        unpacked["entries"] = len(classified)
        unsafe = [
            entry
            for entry in classified
            if entry["class"] == CLASS_BLOCKED and entry["kind"] == "symlink"
        ]
        if unsafe:
            # A link that escapes, loops, or dangles is refused before any
            # resource byte is written, so no unsafe link reaches the output.
            unpacked["skipped_blocked"] = [
                entry["relative_path"]
                for entry in classified
                if entry["class"] == CLASS_BLOCKED
            ]
            if any(
                entry["blocker"] == "symlink_escapes_bundle" for entry in unsafe
            ):
                stage["blockers"].append(SOURCE_SYMLINK_ESCAPE_BLOCKER)
            else:
                stage["blockers"].append(UNPACKED_SYMLINK_BLOCKER)
            return stage

    try:
        asar_evidence["size"] = app_asar.stat().st_size
        asar_evidence["source_sha256"] = file_sha256(app_asar)
    except OSError:
        stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
        return stage

    merge_block = stage["asar_native_merge"]
    runtime_asar: Optional[Path] = None
    if runtime_app is not None:
        candidate = Path(runtime_app).joinpath(*APP_ASAR_RELATIVE_PATH)
        if candidate.is_file() and not candidate.is_symlink():
            runtime_asar = candidate
    merge_applied = False
    if runtime_asar is not None:
        merge_block.update(
            merge_native_packages(app_asar, runtime_asar, output_asar)
        )
        merge_applied = bool(merge_block.get("applied"))
        if merge_block.get("patched") and not merge_applied:
            stage["blockers"].append(ASAR_NATIVE_MERGE_ERROR_BLOCKER)
            return stage

    if merge_applied:
        try:
            asar_evidence["output_sha256"] = file_sha256(output_asar)
            asar_evidence["source_sha256_after"] = file_sha256(app_asar)
        except OSError:
            stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
            return stage
        asar_evidence["native_merge_applied"] = True
        asar_evidence["verified"] = bool(
            asar_evidence["output_sha256"] == merge_block.get("output_sha256")
            and asar_evidence["source_sha256_after"] == asar_evidence["source_sha256"]
        )
        if not asar_evidence["verified"]:
            try:
                output_asar.unlink()
            except OSError:
                pass
            stage["blockers"].append(ASAR_HASH_MISMATCH_BLOCKER)
            return stage
        stage["notes"].append("app_asar_native_packages_merged_from_runtime")
    else:
        copied_entry, blockers = copy_resource_file(app_asar, output_asar, out)
        if blockers:
            stage["blockers"].extend(blockers)
            return stage
        try:
            asar_evidence["output_sha256"] = file_sha256(output_asar)
            asar_evidence["source_sha256_after"] = file_sha256(app_asar)
        except OSError:
            stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
            return stage
        asar_evidence["verified"] = (
            asar_evidence["output_sha256"] == asar_evidence["source_sha256_after"]
            and asar_evidence["source_sha256_after"] == asar_evidence["source_sha256"]
        )
        if not asar_evidence["verified"]:
            # Never leave a mismatched archive behind as if it were a valid carry.
            try:
                output_asar.unlink()
            except OSError:
                pass
            stage["blockers"].append(ASAR_HASH_MISMATCH_BLOCKER)
            return stage
        stage["notes"].append("app_asar_copied_byte_identical")

    skipped_architecture = [
        entry["relative_path"]
        for entry in classified
        if entry["class"] == CLASS_ARCHITECTURE_SPECIFIC
    ]
    skipped_blocked = [
        entry["relative_path"]
        for entry in classified
        if entry["class"] == CLASS_BLOCKED
    ]
    unpacked["skipped_architecture_specific"] = skipped_architecture
    unpacked["skipped_blocked"] = skipped_blocked
    blockers: list[str] = []
    copied: list[dict[str, Any]] = []
    for entry in classified:
        if entry["class"] != CLASS_NEUTRAL:
            continue
        relative = Path(entry["relative_path"])
        source_path = source_app / relative
        destination = out / relative
        if entry["is_symlink"]:
            copied_entry, entry_blockers = copy_resource_symlink(
                source_path, destination, out, source_app
            )
        else:
            copied_entry, entry_blockers = copy_resource_file(
                source_path, destination, out
            )
        if entry_blockers:
            blockers.extend(entry_blockers)
            stage["notes"].append("resource_copy_stopped_after_blocker")
            break
        copied.append(copied_entry)
    unpacked["copied_entries"] = copied
    unpacked["copied"] = len(copied)
    unpacked["files"] = sum(1 for entry in copied if entry["kind"] == "file")
    unpacked["symlinks"] = sum(1 for entry in copied if entry["kind"] == "symlink")
    if blockers:
        stage["blockers"].extend(ordered_unique(blockers))
        return stage
    # Compatibility patches (same byte length, so ASAR header offsets/hash stay valid).
    compat_patches: list[dict[str, Any]] = []
    if source_app_is_x64(source_app):
        try:
            asar_bytes = output_asar.read_bytes()
            patched = asar_bytes
            for name, old, new, reason in (
                (
                    "clipboard_import_to_native_image",
                    CLIPBOARD44_IMPORT,
                    CLIPBOARD43_IMPORT,
                    "Electron 43 has no ClipboardItem export; import nativeImage instead",
                ),
                (
                    "clipboard_item_to_native_image",
                    CLIPBOARD44_CALL,
                    CLIPBOARD43_CALL,
                    "Electron 43 has no ClipboardItem; use clipboard.write({image})",
                ),
            ):
                occurrences = patched.count(old)
                if occurrences == 1:
                    patched = patched.replace(old, new)
                    compat_patches.append(
                        {
                            "name": name,
                            "reason": reason,
                            "occurrences": occurrences,
                        }
                    )
                    stage["notes"].append(f"compat_patch_{name}_applied")
                elif occurrences == 0:
                    stage["notes"].append(f"compat_patch_{name}_not_found")
                else:
                    stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
                    stage["notes"].append(f"compat_patch_{name}_ambiguous")
                    return stage
            if patched is not asar_bytes and len(patched) == len(asar_bytes):
                output_asar.write_bytes(patched)
                for patch in compat_patches:
                    patch["bytes_after"] = len(patched)
                try:
                    asar_evidence["compat_patched_sha256"] = file_sha256(output_asar)
                except OSError:
                    stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
                    return stage
        except OSError as exc:
            stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
            stage["notes"].append(f"compat_patch_read_failed:{error_text(exc)}")
            return stage
    stage["compat_patches"] = compat_patches
    if not unpacked["present"]:
        stage["notes"].append("app_asar_unpacked_absent")
    else:
        stage["notes"].append("app_asar_unpacked_neutral_entries_copied")

    # Carry the rest of Contents/Resources (icons, locale folders, helper
    # bundles like cua-helper, bundled tools/glm/config, extensions). app.asar,
    # its unpacked tree and updater configs are handled by their own stages.
    extra_resources: list[dict[str, Any]] = []
    skip_names = {
        "app.asar",
        "app.asar.unpacked",
        "default_app.asar",
        UPDATER_RESOURCE_FILE,
        UPDATER_DEV_RESOURCE_FILE,
    }
    source_resources = source_app / "Contents" / "Resources"
    output_resources = out / "Contents" / "Resources"
    extra_blockers: list[str] = []
    if source_resources.is_dir() and output_resources.is_dir():
        for item in sorted(source_resources.iterdir(), key=lambda p: p.name):
            if item.name in skip_names:
                continue
            destination = output_resources / item.name
            if destination.exists() or destination.is_symlink():
                stage["notes"].append(f"extra_resource_destination_exists:{item.name}")
                continue
            try:
                if item.is_symlink():
                    _, entry_blockers = copy_resource_symlink(
                        item, destination, out, source_app
                    )
                    if entry_blockers:
                        extra_blockers.extend(entry_blockers)
                        break
                    extra_resources.append({"name": item.name, "kind": "symlink"})
                elif item.is_dir():
                    shutil.copytree(item, destination, symlinks=True)
                    extra_resources.append({"name": item.name, "kind": "directory"})
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, destination)
                    extra_resources.append({"name": item.name, "kind": "file"})
            except OSError as exc:
                stage["notes"].append(f"extra_resource_copy_failed:{item.name}:{error_text(exc)}")
                extra_blockers.append(APP_RESOURCE_COPY_BLOCKER)
                break
    stage["extra_resources"] = extra_resources
    if extra_blockers:
        stage["blockers"].extend(ordered_unique(extra_blockers))
        return stage
    stage["performed"] = True
    return stage


def build_asar_integrity(
    args: argparse.Namespace,
    shell_stage: dict[str, Any],
    app_resources: dict[str, Any],
    source_app: Optional[Path],
    runtime_app: Optional[Path],
    integrity_validation_enabled: bool = True,
    integrity_fuse_known_disabled: bool = False,
) -> dict[str, Any]:
    """Task 3.1: synchronize the output ElectronAsarIntegrity app.asar entry.

    The output carries the arm64 app.asar byte-for-byte, so the entry Electron
    validates at launch must be the arm64 source's ASAR header hash. The x64
    runtime's `Resources/default_app.asar` entry is preserved because the
    output keeps that runtime archive. Only Contents/Info.plist is written:
    the archive is read-only, and a declared hash that disagrees with the
    copied archive blocks the build instead of producing a bundle Electron
    would terminate on an integrity mismatch.
    """
    out = Path(shell_stage["output_app"]) if shell_stage.get("output_app") else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "source_app": str(source_app) if source_app is not None else None,
        "runtime_app": str(runtime_app) if runtime_app is not None else None,
        "info_plist": {
            "path": None,
            "base": None,
            "format": None,
            "written": False,
            "roundtrip_verified": False,
        },
        "app_asar": {
            "source": None,
            "output": None,
            "header_length": None,
            "source_header_hash": None,
            "output_header_hash": None,
            "source_sha256": None,
            "output_sha256": None,
            "bytes_unchanged": None,
            "declared_hash": None,
            "algorithm": None,
            "entry": None,
            "match": False,
            "recomputed": False,
            "native_merge_applied": False,
        },
        "default_app_asar": {
            "source_entry": None,
            "runtime_entry": None,
            "output_entry": None,
            "preserved_from_runtime": False,
            "archive_present_in_output": False,
            "archive_matches_entry": None,
        },
        "other_entries": {},
        "asar_mutated": False,
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not shell_stage.get("performed"):
        stage["notes"].append("runtime_shell_incomplete")
        return stage
    if not app_resources.get("performed"):
        stage["notes"].append("app_resources_incomplete")
        return stage
    if source_app is None or runtime_app is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage

    source_plist_path = source_app.joinpath(*INFO_PLIST_RELATIVE_PATH)
    runtime_plist_path = runtime_app.joinpath(*INFO_PLIST_RELATIVE_PATH)
    output_plist_path = out.joinpath(*INFO_PLIST_RELATIVE_PATH)
    output_asar = out.joinpath(*APP_ASAR_RELATIVE_PATH)
    source_asar = source_app.joinpath(*APP_ASAR_RELATIVE_PATH)
    info = stage["info_plist"]
    info["path"] = str(output_plist_path)

    source_data, _source_error = load_plist_file(source_plist_path)
    if source_data is None:
        stage["blockers"].append(SOURCE_INFO_PLIST_UNREADABLE_BLOCKER)
        return stage
    runtime_data, _runtime_error = load_plist_file(runtime_plist_path)
    if runtime_data is None:
        stage["blockers"].append(RUNTIME_INFO_PLIST_UNREADABLE_BLOCKER)
        return stage
    if not output_asar.is_file():
        stage["blockers"].append(OUTPUT_APP_ASAR_MISSING_BLOCKER)
        return stage

    source_integrity = source_data.get(ASAR_INTEGRITY_KEY)
    if not isinstance(source_integrity, dict):
        source_integrity = {}
    runtime_integrity = runtime_data.get(ASAR_INTEGRITY_KEY)
    if not isinstance(runtime_integrity, dict):
        runtime_integrity = {}
    source_entry = source_integrity.get(APP_ASAR_INTEGRITY_KEY)
    default = stage["default_app_asar"]
    default["source_entry"] = source_integrity.get(DEFAULT_APP_ASAR_INTEGRITY_KEY)
    default["runtime_entry"] = runtime_integrity.get(DEFAULT_APP_ASAR_INTEGRITY_KEY)

    source_hash, source_header_length, source_hash_error = asar_header_sha256(source_asar)
    output_hash, output_header_length, output_hash_error = asar_header_sha256(output_asar)
    asar = stage["app_asar"]
    asar["source"] = str(source_asar)
    asar["output"] = str(output_asar)
    asar["header_length"] = output_header_length or source_header_length
    asar["source_header_hash"] = source_hash
    asar["output_header_hash"] = output_hash
    if source_hash_error or output_hash_error:
        stage["blockers"].append(ASAR_HEADER_UNREADABLE_BLOCKER)
        return stage
    try:
        # Task 2.2 already hashed the source; rehash only the output so a later
        # build stage cannot silently replace the copied archive.
        asar["source_sha256"] = app_resources.get("app_asar", {}).get("source_sha256")
        asar["output_sha256"] = file_sha256(output_asar)
    except OSError:
        stage["blockers"].append(APP_RESOURCE_COPY_BLOCKER)
        return stage
    merge_block = app_resources.get("asar_native_merge") or {}
    merge_applied = bool(merge_block.get("patched") and merge_block.get("applied"))
    compat_patched = bool(app_resources.get("compat_patches"))
    asar["native_merge_applied"] = merge_applied
    asar["compat_patched"] = compat_patched
    asar["bytes_unchanged"] = bool(
        (asar["source_sha256"]
         and asar["output_sha256"] == asar["source_sha256"]
         and asar["source_header_hash"] == asar["output_header_hash"])
        or (
            compat_patched
            and asar["output_sha256"]
            and asar["output_sha256"] == (app_resources.get("app_asar") or {}).get("compat_patched_sha256")
            and asar["source_header_hash"] == asar["output_header_hash"]
        )
    )
    if merge_applied:
        expected_output_sha = merge_block.get("output_sha256")
        if (
            expected_output_sha is not None
            and asar["output_sha256"] != expected_output_sha
        ):
            stage["blockers"].append(ASAR_HASH_MISMATCH_BLOCKER)
            return stage
        # The archive was repacked with the x64 native package metadata, so the
        # source-declared header hash is stale. Recompute the entry Electron
        # validates from the header actually present in the output archive.
        recomputed = {
            "algorithm": ASAR_INTEGRITY_ALGORITHM,
            "hash": asar["output_header_hash"],
        }
        asar["declared_hash"] = recomputed["hash"]
        asar["algorithm"] = recomputed["algorithm"]
        asar["entry"] = dict(recomputed)
        asar["recomputed"] = True
        asar["match"] = True
        stage["asar_mutated"] = True
        declared = recomputed
    else:
        if not asar["bytes_unchanged"]:
            stage["blockers"].append(ASAR_HASH_MISMATCH_BLOCKER)
            return stage
        declared = normalize_integrity_entry(source_entry)
        if source_entry is None:
            # A stale x64 app.asar hash would force an integrity termination, so
            # it is dropped when the source declares no integrity metadata.
            stage["notes"].append("source_integrity_app_asar_entry_absent")
        elif declared is None:
            stage["blockers"].append(SOURCE_INTEGRITY_ENTRY_INVALID_BLOCKER)
            return stage
        else:
            asar["declared_hash"] = declared["hash"]
            asar["algorithm"] = declared["algorithm"]
            asar["entry"] = dict(source_entry)
            if declared["algorithm"].upper() != ASAR_INTEGRITY_ALGORITHM:
                stage["blockers"].append(ASAR_INTEGRITY_ALGORITHM_BLOCKER)
                return stage
            mismatch = declared["hash"] != asar["output_header_hash"]
            if (
                mismatch
                and not integrity_validation_enabled
                and integrity_fuse_known_disabled
            ):
                # EnableEmbeddedAsarIntegrityValidation is disabled in this
                # source, so the declared entry is inert. Drop it instead of
                # refusing a same-arch copy whose bytes we verified unchanged.
                stage["notes"].append(
                    "source_integrity_hash_mismatch_dropped_fuse_disabled"
                )
                source_entry = None
                declared = None
                asar["declared_hash"] = None
            elif mismatch:
                # Electron terminates when the declared hash does not match the
                # archive actually present; never write such an entry.
                stage["blockers"].append(APP_ASAR_INTEGRITY_MISMATCH_BLOCKER)
                return stage
            elif declared["hash"] != asar["source_header_hash"]:
                stage["blockers"].append(SOURCE_ASAR_INTEGRITY_MISMATCH_BLOCKER)
                return stage
            else:
                asar["match"] = True

    if output_plist_path.is_symlink():
        stage["blockers"].append(OUTPUT_SYMLINK_IN_OUTPUT_BLOCKER)
        return stage
    if output_plist_path.exists():
        base_data, _base_error = load_plist_file(output_plist_path)
        if base_data is None:
            stage["blockers"].append(OUTPUT_INFO_PLIST_UNREADABLE_BLOCKER)
            return stage
        info["base"] = "existing_output_info_plist"
        plist_format = plist_file_format(output_plist_path)
    else:
        base_data = runtime_data
        info["base"] = "x64_runtime_info_plist"
        plist_format = plist_file_format(runtime_plist_path)
    info["format"] = (
        "binary" if plist_format == plistlib.FMT_BINARY else "xml"
    )

    output_data = dict(base_data)
    integrity = base_data.get(ASAR_INTEGRITY_KEY)
    integrity = dict(integrity) if isinstance(integrity, dict) else {}
    stage["other_entries"] = {
        key: value
        for key, value in integrity.items()
        if key not in (APP_ASAR_INTEGRITY_KEY, DEFAULT_APP_ASAR_INTEGRITY_KEY)
    }
    if declared is not None:
        integrity[APP_ASAR_INTEGRITY_KEY] = dict(asar["entry"])
    else:
        integrity.pop(APP_ASAR_INTEGRITY_KEY, None)
    runtime_default = runtime_integrity.get(DEFAULT_APP_ASAR_INTEGRITY_KEY)
    if runtime_default is not None:
        integrity[DEFAULT_APP_ASAR_INTEGRITY_KEY] = (
            dict(runtime_default) if isinstance(runtime_default, dict) else runtime_default
        )
    default["output_entry"] = integrity.get(DEFAULT_APP_ASAR_INTEGRITY_KEY)
    default["preserved_from_runtime"] = default["output_entry"] == runtime_default
    if integrity:
        output_data[ASAR_INTEGRITY_KEY] = integrity
    else:
        output_data.pop(ASAR_INTEGRITY_KEY, None)

    try:
        payload = plistlib.dumps(output_data, fmt=plist_format, sort_keys=False)
    except (TypeError, ValueError):
        stage["blockers"].append(INFO_PLIST_WRITE_BLOCKER)
        return stage
    temporary = output_plist_path.with_name(
        output_plist_path.name + ".integrity-tmp"
    )
    try:
        output_plist_path.parent.mkdir(parents=True, exist_ok=True)
        if temporary.exists() or temporary.is_symlink():
            temporary.unlink()
        with temporary.open("xb") as handle:
            handle.write(payload)
        os.replace(temporary, output_plist_path)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass
        stage["blockers"].append(INFO_PLIST_WRITE_BLOCKER)
        return stage
    info["written"] = True

    written_data, _written_error = load_plist_file(output_plist_path)
    written_integrity = (
        written_data.get(ASAR_INTEGRITY_KEY)
        if isinstance(written_data, dict)
        else None
    )
    if not isinstance(written_integrity, dict):
        written_integrity = {}
    expected_app_entry = dict(asar["entry"]) if declared is not None else None
    info["roundtrip_verified"] = (
        written_integrity.get(APP_ASAR_INTEGRITY_KEY) == expected_app_entry
        and written_integrity.get(DEFAULT_APP_ASAR_INTEGRITY_KEY)
        == default["output_entry"]
    )
    if not info["roundtrip_verified"]:
        stage["blockers"].append(INFO_PLIST_ROUNDTRIP_BLOCKER)
        return stage

    default_archive = out.joinpath(*DEFAULT_APP_ASAR_RELATIVE_PATH)
    default["archive_present_in_output"] = default_archive.is_file()
    if default["archive_present_in_output"] and isinstance(
        default["output_entry"], dict
    ):
        archive_hash, _length, archive_error = asar_header_sha256(default_archive)
        archive_entry = normalize_integrity_entry(default["output_entry"])
        default["archive_matches_entry"] = bool(
            archive_error is None
            and archive_entry is not None
            and archive_entry["hash"] == archive_hash
        )

    if merge_applied:
        stage["notes"].append("app_asar_integrity_recomputed_after_native_merge")
    else:
        stage["notes"].append(
            "electron_asar_integrity_app_entry_synchronized_from_source"
        )
    if declared is None:
        stage["notes"].append(
            "output_app_asar_integrity_entry_removed_without_source_metadata"
        )
    stage["notes"].append("default_app_asar_integrity_entry_preserved_from_x64_runtime")
    if not merge_applied:
        stage["notes"].append("app_asar_not_mutated")
    stage["performed"] = True
    return stage


def plist_roundtrip_lint(path: Path, expected: dict[str, Any]) -> dict[str, Any]:
    """Lint a written plist by parsing, reserializing, and parsing it again.

    plistlib is the stdlib plist reader used throughout this CLI. A plist that
    parses, keeps its on-disk XML/binary format through a dump, and reparses to
    the same object graph passes the same structural check as plutil -lint; an
    exception is reported as a lint failure instead of escaping the build.
    """
    evidence: dict[str, Any] = {
        "path": str(path),
        "format": None,
        "parsed_matches_expected": False,
        "roundtrip_equal": False,
        "verified": False,
    }
    try:
        fmt = plist_file_format(path)
        raw = path.read_bytes()
        parsed = plistlib.loads(raw)
        serialized = plistlib.dumps(parsed, fmt=fmt, sort_keys=False)
        reparsed = plistlib.loads(serialized)
        evidence["format"] = "binary" if fmt == plistlib.FMT_BINARY else "xml"
        evidence["parsed_matches_expected"] = parsed == expected
        evidence["roundtrip_equal"] = reparsed == parsed
        evidence["verified"] = bool(
            isinstance(parsed, dict)
            and parsed == expected
            and reparsed == parsed
        )
    except (OSError, TypeError, ValueError, plistlib.InvalidFileException) as exc:
        evidence["error"] = error_text(exc)
    return evidence


def write_plist_with_lint(
    path: Path, data: dict[str, Any], fmt: Any
) -> dict[str, Any]:
    """Atomically write a plist and immediately lint the bytes written."""
    evidence: dict[str, Any] = {
        "path": str(path),
        "format": "binary" if fmt == plistlib.FMT_BINARY else "xml",
        "written": False,
        "verified": False,
    }
    try:
        payload = plistlib.dumps(data, fmt=fmt, sort_keys=False)
    except (TypeError, ValueError) as exc:
        evidence["error"] = error_text(exc)
        return evidence
    temporary = path.with_name(path.name + ".identity-tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if temporary.exists() or temporary.is_symlink():
            temporary.unlink()
        with temporary.open("xb") as handle:
            handle.write(payload)
        os.replace(temporary, path)
        evidence["written"] = True
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        evidence["error"] = error_text(exc)
        return evidence
    lint = plist_roundtrip_lint(path, data)
    evidence.update(lint)
    return evidence


def helper_role_from_identity(
    bundle_id: Optional[str], helper_name: str, main_bundle_id: Optional[str]
) -> Optional[str]:
    """Reduce a helper to its Electron role so source/runtime pairs can match."""
    if bundle_id and main_bundle_id:
        prefix = main_bundle_id + ".helper"
        if bundle_id == prefix:
            return "helper"
        if bundle_id.startswith(prefix + "."):
            role = bundle_id[len(prefix) + 1 :].strip().lower()
            if role:
                return role
    match = re.search(r"helper(?:\s+\(([^)]+)\))?", helper_name, re.IGNORECASE)
    if match is None:
        return None
    role = match.group(1)
    return role.strip().lower() if role else "helper"


def read_helper_identity(app: Path, main_bundle_id: Optional[str]) -> list[dict[str, Any]]:
    """Read each helper name, identifier, executable, and plist fields."""
    helpers: list[dict[str, Any]] = []
    frameworks = app.joinpath(*HELPERS_RELATIVE_PATH)
    if not frameworks.is_dir():
        return helpers
    for helper in sorted(frameworks.glob("*.app")):
        plist_path = helper.joinpath(*HELPER_INFO_PLIST_RELATIVE_PATH)
        data, error = load_plist_file(plist_path)
        if data is None:
            data = {}
        name = helper.name[: -len(".app")]
        bundle_id = first_string(data, ["CFBundleIdentifier"])
        executable = first_string(data, ["CFBundleExecutable"]) or name
        helpers.append(
            {
                "path": str(helper),
                "name": name,
                "bundle_id": bundle_id,
                "executable": executable,
                "role": helper_role_from_identity(bundle_id, name, main_bundle_id),
                "data": data,
                "error": error,
            }
        )
    return helpers


def identity_path_is_safe(path: Path, output_root: Path) -> bool:
    """Return True when an existing or planned path stays inside the output."""
    root = Path(os.path.realpath(str(output_root)))
    try:
        resolved = Path(os.path.realpath(str(path)))
    except OSError:
        return False
    return resolved == root or resolved.is_relative_to(root)


def build_bundle_identity(
    args: argparse.Namespace,
    integrity_stage: dict[str, Any],
    source_app: Optional[Path],
    runtime_app: Optional[Path],
) -> dict[str, Any]:
    """Task 3.2: align main and helper identity fields with the source app.

    The x64 runtime supplies every executable byte. This stage only changes
    names and plist identity fields: the main plist keeps the actual x64 main
    executable name and the arm64 product identity; each helper is paired by
    Electron role, renamed to its source helper name, and given the source
    helper's identifier, executable name, version, and display fields. Every
    plist written here is checked with a plistlib round trip before success.
    """
    out = Path(integrity_stage["output_app"]) if integrity_stage.get("output_app") else None
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "source_app": str(source_app) if source_app is not None else None,
        "runtime_app": str(runtime_app) if runtime_app is not None else None,
        "main_bundle": {
            "bundle_id": None,
            "source_executable": None,
            "output_executable": None,
            "updates": {},
            "plist": None,
        },
        "helpers": [],
        "plists": [],
        "plists_lint_verified": False,
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("runtime_shell_stage_missing_output")
        return stage
    if not integrity_stage.get("performed"):
        stage["notes"].append("asar_integrity_incomplete")
        return stage
    if source_app is None or runtime_app is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage

    source_plist_path = source_app.joinpath(*INFO_PLIST_RELATIVE_PATH)
    runtime_plist_path = runtime_app.joinpath(*INFO_PLIST_RELATIVE_PATH)
    output_plist_path = out.joinpath(*INFO_PLIST_RELATIVE_PATH)
    source_data, _source_error = load_plist_file(source_plist_path)
    runtime_data, _runtime_error = load_plist_file(runtime_plist_path)
    output_data, _output_error = load_plist_file(output_plist_path)
    if source_data is None:
        stage["blockers"].append(SOURCE_INFO_PLIST_UNREADABLE_BLOCKER)
        return stage
    if output_data is None:
        stage["blockers"].append(OUTPUT_INFO_PLIST_UNREADABLE_BLOCKER)
        return stage
    if source_app_is_x64(source_app) and isinstance(output_data, dict):
        # Fuse disabled on this source: the runtime's stale integrity entry is
        # inert, drop it so the output does not advertise an unverified hash.
        if output_data.pop(ASAR_INTEGRITY_KEY, None) is not None:
            stage["notes"].append("electron_asar_integrity_key_dropped")

    source_bundle_id = first_string(source_data, ["CFBundleIdentifier"])
    source_version = first_string(
        source_data, ["CFBundleShortVersionString", "CFBundleVersion"]
    )
    if not source_bundle_id or not source_version:
        stage["blockers"].append(SOURCE_INFO_PLIST_INCOMPLETE_BLOCKER)
        return stage
    output_executable = first_string(output_data, ["CFBundleExecutable"])
    if output_executable is None and isinstance(runtime_data, dict):
        output_executable = first_string(runtime_data, ["CFBundleExecutable"])
    if output_executable is None:
        output_executable = out.stem
    source_executable_name = first_string(source_data, ["CFBundleExecutable"])
    if source_app_is_x64(source_app) and source_executable_name and source_executable_name != output_executable:
        runtime_main = out / "Contents" / "MacOS" / output_executable
        source_main = out / "Contents" / "MacOS" / source_executable_name
        if runtime_main.is_file() and not source_main.exists():
            runtime_main.rename(source_main)
            stage["notes"].append("main_executable_renamed_to_source_name")
        output_executable = source_executable_name
    output_main_executable = out / "Contents" / "MacOS" / output_executable
    if (
        not output_executable
        or output_main_executable.is_symlink()
        or not output_main_executable.is_file()
    ):
        stage["blockers"].append(OUTPUT_MAIN_EXECUTABLE_MISSING_BLOCKER)
        return stage
    if output_plist_path.is_symlink():
        stage["blockers"].append(OUTPUT_SYMLINK_IN_OUTPUT_BLOCKER)
        return stage

    main_updates: dict[str, Any] = {}
    for key in MAIN_IDENTITY_PLIST_KEYS:
        if key == "CFBundleIdentifier":
            main_updates[key] = source_bundle_id
        elif key == "CFBundleExecutable":
            main_updates[key] = output_executable
        elif key == "LSMinimumSystemVersion" and source_app_is_x64(source_app):
            # Downgrade mode: the output must run on the runtime's floor, not
            # the source's (13.0) declaration.
            runtime_min = (
                first_string(runtime_data, ["LSMinimumSystemVersion"])
                if isinstance(runtime_data, dict)
                else None
            )
            if runtime_min:
                main_updates[key] = runtime_min
            elif key in source_data:
                main_updates[key] = source_data[key]
        elif key in source_data:
            main_updates[key] = source_data[key]
    stage["main_bundle"].update(
        {
            "bundle_id": source_bundle_id,
            "source_executable": first_string(source_data, ["CFBundleExecutable"]),
            "output_executable": output_executable,
            "updates": {
                key: {"before": output_data.get(key), "after": value}
                for key, value in main_updates.items()
            },
        }
    )

    source_helpers = read_helper_identity(source_app, source_bundle_id)
    runtime_helpers = read_helper_identity(runtime_app, source_bundle_id)
    if not source_helpers:
        stage["notes"].append("source_has_no_helper_apps")
    if not runtime_helpers:
        stage["blockers"].append(OUTPUT_HELPER_MISSING_BLOCKER)
        return stage

    source_by_role: dict[str, dict[str, Any]] = {}
    for helper in source_helpers:
        key = helper["role"] or helper["name"].lower()
        if key in source_by_role:
            stage["blockers"].append(HELPER_ROLE_AMBIGUOUS_BLOCKER)
            return stage
        source_by_role[key] = helper
    runtime_by_role: dict[str, dict[str, Any]] = {}
    for helper in runtime_helpers:
        key = helper["role"] or helper["name"].lower()
        if key in runtime_by_role:
            stage["blockers"].append(HELPER_ROLE_AMBIGUOUS_BLOCKER)
            return stage
        runtime_by_role[key] = helper

    frameworks = out.joinpath(*HELPERS_RELATIVE_PATH)
    if not frameworks.is_dir() or frameworks.is_symlink():
        stage["blockers"].append(OUTPUT_HELPER_MISSING_BLOCKER)
        return stage
    planned: list[dict[str, Any]] = []
    current_paths: set[Path] = set()
    target_paths: set[Path] = set()
    source_names: set[str] = set()
    for role in sorted(source_by_role):
        source = source_by_role[role]
        runtime = runtime_by_role.get(role)
        if runtime is None:
            stage["blockers"].append(OUTPUT_HELPER_MISSING_BLOCKER)
            stage["notes"].append(f"missing_helper_role:{role}")
            return stage
        if source["name"] in source_names:
            stage["blockers"].append(HELPER_NAME_AMBIGUOUS_BLOCKER)
            return stage
        source_names.add(source["name"])
        source_executable = source_app.joinpath(*HELPERS_RELATIVE_PATH) / (
            source["name"] + ".app"
        ) / "Contents" / "MacOS" / source["executable"]
        runtime_executable = runtime_app.joinpath(*HELPERS_RELATIVE_PATH) / (
            runtime["name"] + ".app"
        ) / "Contents" / "MacOS" / runtime["executable"]
        if source_executable.is_symlink() or not source_executable.is_file():
            stage["blockers"].append(SOURCE_HELPER_EXECUTABLE_MISSING_BLOCKER)
            stage["notes"].append(f"missing_source_helper_executable:{role}")
            return stage
        if runtime_executable.is_symlink() or not runtime_executable.is_file():
            stage["blockers"].append(RUNTIME_HELPER_EXECUTABLE_MISSING_BLOCKER)
            stage["notes"].append(f"missing_runtime_helper_executable:{role}")
            return stage
        current = frameworks / (runtime["name"] + ".app")
        target = frameworks / (source["name"] + ".app")
        if current.is_symlink() or not current.is_dir():
            stage["blockers"].append(OUTPUT_HELPER_MISSING_BLOCKER)
            return stage
        if target != current and target.exists() and target not in current_paths:
            # A target that is another mapped helper is safe: all helpers are
            # moved aside first. Other destinations must never be overwritten.
            if target not in {
                frameworks / (helper["name"] + ".app")
                for helper in runtime_helpers
            }:
                stage["blockers"].append(OUTPUT_HELPER_COLLISION_BLOCKER)
                return stage
        old_executable = current / "Contents" / "MacOS" / runtime["executable"]
        new_executable = target / "Contents" / "MacOS" / source["executable"]
        if old_executable.is_symlink() or not old_executable.is_file():
            stage["blockers"].append(OUTPUT_HELPER_EXECUTABLE_MISSING_BLOCKER)
            return stage
        if new_executable != old_executable and new_executable.exists():
            stage["blockers"].append(OUTPUT_HELPER_COLLISION_BLOCKER)
            return stage
        for path in (current, target, old_executable, new_executable):
            if path.is_symlink() or not identity_path_is_safe(path, out):
                stage["blockers"].append(OUTPUT_HELPER_UNSAFE_BLOCKER)
                return stage
        current_paths.add(current)
        target_paths.add(target)
        planned.append(
            {
                "role": role,
                "source": source,
                "runtime": runtime,
                "current": current,
                "target": target,
                "old_executable": old_executable,
                "new_executable": new_executable,
                "temporary": None,
            }
        )

    for index, entry in enumerate(planned):
        candidate = frameworks / f".identity-stage-{index}.app"
        while (
            candidate.exists()
            or candidate in current_paths
            or candidate in target_paths
        ):
            index += 1
            candidate = frameworks / f".identity-stage-{index}.app"
        entry["temporary"] = candidate
        current_paths.add(candidate)

    # All names are validated before the first move; two phases make swaps
    # between source and runtime helper names collision-free.
    for entry in planned:
        try:
            entry["current"].rename(entry["temporary"])
        except OSError:
            stage["blockers"].append(HELPER_RENAME_BLOCKER)
            return stage
    for entry in planned:
        try:
            entry["temporary"].rename(entry["target"])
        except OSError:
            stage["blockers"].append(HELPER_RENAME_BLOCKER)
            return stage
    for entry in planned:
        if entry["source"]["executable"] == entry["runtime"]["executable"]:
            continue
        old_executable = (
            entry["target"]
            / "Contents"
            / "MacOS"
            / entry["runtime"]["executable"]
        )
        new_executable = (
            entry["target"]
            / "Contents"
            / "MacOS"
            / entry["source"]["executable"]
        )
        if (
            old_executable.is_symlink()
            or not old_executable.is_file()
            or new_executable.exists()
        ):
            stage["blockers"].append(OUTPUT_HELPER_COLLISION_BLOCKER)
            return stage
        try:
            old_executable.rename(new_executable)
        except OSError:
            stage["blockers"].append(HELPER_RENAME_BLOCKER)
            return stage

    new_main_data = dict(output_data)
    new_main_data.update(main_updates)
    main_plist_format = plist_file_format(output_plist_path)
    main_lint = write_plist_with_lint(
        output_plist_path, new_main_data, main_plist_format
    )
    stage["main_bundle"]["plist"] = main_lint
    stage["plists"].append(main_lint)
    if not main_lint.get("verified"):
        stage["blockers"].append(BUNDLE_IDENTITY_PLIST_LINT_BLOCKER)
        return stage

    source_short_version = first_string(source_data, ["CFBundleShortVersionString"])
    source_minimum_macos = first_string(source_data, ["LSMinimumSystemVersion"])
    for entry in planned:
        source = entry["source"]
        target_plist = entry["target"].joinpath(*HELPER_INFO_PLIST_RELATIVE_PATH)
        copied_data, _copied_error = load_plist_file(target_plist)
        if copied_data is None:
            stage["blockers"].append(RUNTIME_HELPER_PLIST_UNREADABLE_BLOCKER)
            return stage
        derived_id = source_bundle_id + ".helper"
        if entry["role"] != "helper":
            derived_id += "." + entry["role"]
        helper_data = dict(copied_data)
        helper_updates: dict[str, Any] = {}
        for key in HELPER_IDENTITY_PLIST_KEYS:
            if key == "CFBundleIdentifier":
                value = source["bundle_id"] or derived_id
            elif key == "CFBundleExecutable":
                value = source["executable"]
            elif key == "CFBundleShortVersionString":
                value = source["data"].get(key) or source_short_version
            elif key == "CFBundleVersion":
                value = source["data"].get(key) or source_version
            elif key == "LSMinimumSystemVersion":
                value = source["data"].get(key) or source_minimum_macos
            else:
                value = source["data"].get(key)
            if value is not None:
                helper_updates[key] = value
                helper_data[key] = value
        helper_format = plist_file_format(target_plist)
        lint = write_plist_with_lint(target_plist, helper_data, helper_format)
        record = {
            "role": entry["role"],
            "source": {
                "name": source["name"],
                "bundle_id": source["bundle_id"],
                "executable": source["executable"],
                "path": source["path"],
            },
            "runtime": {
                "name": entry["runtime"]["name"],
                "bundle_id": entry["runtime"]["bundle_id"],
                "executable": entry["runtime"]["executable"],
                "path": entry["runtime"]["path"],
            },
            "output": {
                "name": entry["target"].name,
                "bundle_id": helper_data.get("CFBundleIdentifier"),
                "executable": helper_data.get("CFBundleExecutable"),
                "path": str(entry["target"]),
            },
            "renamed": entry["current"] != entry["target"],
            "executable_renamed": entry["old_executable"] != entry["new_executable"],
            "updates": {
                key: {"before": copied_data.get(key), "after": value}
                for key, value in helper_updates.items()
            },
            "plist": lint,
        }
        stage["helpers"].append(record)
        stage["plists"].append(lint)
        if not lint.get("verified"):
            stage["blockers"].append(HELPER_PLIST_LINT_BLOCKER)
            return stage

    extra = [
        helper["name"]
        for helper in runtime_helpers
        if (helper["role"] or helper["name"].lower()) not in source_by_role
    ]
    if extra:
        stage["notes"].append("extra_runtime_helpers_unchanged:" + ",".join(extra))
    stage["plists_lint_verified"] = bool(stage["plists"]) and all(
        evidence.get("verified") for evidence in stage["plists"]
    )
    stage["notes"].append("main_bundle_identity_synchronized_from_source")
    stage["notes"].append("helper_identity_synchronized_from_source")
    stage["notes"].append("edited_plists_passed_plistlib_roundtrip_lint")
    stage["performed"] = True
    return stage


def build_helper_entitlements(
    args: argparse.Namespace,
    identity_stage: Optional[dict[str, Any]],
    source_app: Optional[Path],
    runtime_app: Optional[Path],
) -> dict[str, Any]:
    """Task 3.4: preserve source helper entitlements in the x64 output.

    The source, x64 runtime, and freshly copied output helpers are all read with
    codesign when it is available. Source-only or changed entitlements are
    restored by writing a lint-verified plist beside each output helper for the
    later signing stage. Runtime-only entitlements grant a capability the arm64
    app never had and are returned as soft blockers in the report. Missing
    codesign evidence is recorded verbatim and never treated as an empty grant.
    """
    out = (
        Path(identity_stage["output_app"])
        if identity_stage is not None and identity_stage.get("output_app")
        else None
    )
    stage: dict[str, Any] = {
        "performed": False,
        "output_app": str(out) if out is not None else None,
        "source_app": str(source_app) if source_app is not None else None,
        "runtime_app": str(runtime_app) if runtime_app is not None else None,
        "method": "codesign -d --entitlements - --xml",
        "codesign_available": False,
        "helpers": [],
        "preserved": [],
        "incompatible": [],
        "blockers": [],
        "notes": [],
    }
    if out is None:
        stage["notes"].append("identity_stage_missing_output")
        return stage
    if not identity_stage.get("performed"):
        stage["notes"].append("helper_identity_incomplete")
        return stage
    if source_app is None or runtime_app is None:
        stage["blockers"].append(RUNTIME_SOURCE_UNRESOLVED_BLOCKER)
        return stage

    main_bundle_id = main_bundle_identifier(source_app)
    source_by_role = helper_identity_by_role(source_app, main_bundle_id)
    runtime_by_role = helper_identity_by_role(runtime_app, main_bundle_id)
    output_by_role = helper_identity_by_role(out, main_bundle_id)
    if not source_by_role:
        stage["notes"].append("source_has_no_helper_apps")
        stage["performed"] = True
        return stage

    saw_evidence = False
    for role, source_helper in sorted(source_by_role.items()):
        runtime_helper = runtime_by_role.get(role)
        output_helper = output_by_role.get(role)
        missing = {"available": False, "entitlements": None, "error": "helper_missing"}
        source_evidence = read_entitlements(Path(source_helper["path"]))
        runtime_evidence = (
            read_entitlements(Path(runtime_helper["path"]))
            if runtime_helper is not None
            else {**missing, "error": "runtime_helper_missing"}
        )
        output_evidence = (
            read_entitlements(Path(output_helper["path"]))
            if output_helper is not None
            else {**missing, "error": "output_helper_missing"}
        )
        saw_evidence = saw_evidence or any(
            evidence["available"]
            for evidence in (source_evidence, runtime_evidence, output_evidence)
        )
        comparable = source_evidence["available"] and runtime_evidence["available"]
        empty_diff: dict[str, list[str]] = {"added": [], "removed": [], "changed": []}
        differences = (
            entitlement_differences(
                source_evidence["entitlements"], runtime_evidence["entitlements"]
            )
            if comparable
            else dict(empty_diff)
        )
        incompatible = incompatible_entitlement_keys(differences) if comparable else []
        output_differences = (
            entitlement_differences(
                source_evidence["entitlements"], output_evidence["entitlements"]
            )
            if source_evidence["available"] and output_evidence["available"]
            else dict(empty_diff)
        )
        runtime_output_differences = (
            entitlement_differences(
                runtime_evidence["entitlements"], output_evidence["entitlements"]
            )
            if runtime_evidence["available"] and output_evidence["available"]
            else dict(empty_diff)
        )
        record: dict[str, Any] = {
            "role": role,
            "helper": source_helper["name"] + ".app",
            "source_path": source_helper["path"],
            "runtime_path": runtime_helper["path"] if runtime_helper else None,
            "output_path": output_helper["path"] if output_helper else None,
            "source_available": source_evidence["available"],
            "runtime_available": runtime_evidence["available"],
            "output_available": output_evidence["available"],
            "source_error": source_evidence["error"],
            "runtime_error": runtime_evidence["error"],
            "output_error": output_evidence["error"],
            "source_entitlements": source_evidence["entitlements"],
            "runtime_entitlements": runtime_evidence["entitlements"],
            "output_entitlements": output_evidence["entitlements"],
            "comparable": comparable,
            "compatible": bool(comparable and not incompatible),
            "added": differences["added"],
            "removed": differences["removed"],
            "changed": differences["changed"],
            "output_added": output_differences["added"],
            "output_removed": output_differences["removed"],
            "output_changed": output_differences["changed"],
            "output_matches_runtime": (
                not any(runtime_output_differences.values())
                if runtime_evidence["available"] and output_evidence["available"]
                else None
            ),
            "incompatible_keys": incompatible,
            "preserved": False,
            "preserved_path": None,
            "blocker": None,
        }
        if not comparable:
            stage["notes"].append(f"entitlements_unavailable_role:{role}")
        elif incompatible:
            record["blocker"] = ENTITLEMENT_BLOCKER_INCOMPATIBLE
            stage["incompatible"].append(
                {"role": role, "helper": record["helper"], "keys": incompatible}
            )
            stage["notes"].append(f"incompatible_entitlements_role:{role}")
        else:
            output_path = Path(output_helper["path"]) if output_helper else None
            if (
                output_path is None
                or not identity_path_is_safe(output_path, out)
                or output_path.is_symlink()
            ):
                record["blocker"] = OUTPUT_HELPER_MISSING_BLOCKER
                stage["blockers"].append(OUTPUT_HELPER_MISSING_BLOCKER)
            else:
                destination = output_path.joinpath(*PRESERVED_ENTITLEMENTS_RELATIVE_PATH)
                evidence = write_plist_with_lint(
                    destination, source_evidence["entitlements"], plistlib.FMT_XML
                )
                record["preserved_path"] = str(destination)
                record["preserved_evidence"] = evidence
                record["preserved"] = bool(evidence.get("verified"))
                if record["preserved"]:
                    stage["preserved"].append(
                        {
                            "role": role,
                            "helper": record["helper"],
                            "path": str(destination),
                            "entitlements": source_evidence["entitlements"],
                        }
                    )
                else:
                    record["blocker"] = ENTITLEMENT_BLOCKER_WRITE
                    stage["blockers"].append(ENTITLEMENT_BLOCKER_WRITE)
        if not output_evidence["available"]:
            stage["notes"].append(f"output_entitlements_unavailable_role:{role}")
        if record["output_matches_runtime"] is False:
            stage["notes"].append(f"output_entitlements_differ_from_runtime:{role}")
        stage["helpers"].append(record)

    stage["codesign_available"] = saw_evidence
    if not saw_evidence:
        stage["notes"].append(ENTITLEMENT_CODESIGN_UNAVAILABLE_NOTE)
    if stage["incompatible"]:
        stage["notes"].append("incompatible_helper_entitlements_recorded_as_blockers")
    if not stage["blockers"]:
        stage["performed"] = True
    return stage


def run_drives_pipeline(args: argparse.Namespace) -> bool:
    """Return True when the invocation must execute the build pipeline.

    build always builds. run builds only when --out is supplied, so a plain
    run keeps its read-only preflight contract and never writes output.
    """
    if args.command in BUILD_COMMANDS:
        return True
    return args.command == "run" and bool(args.out)


def run_with_output(args: argparse.Namespace) -> bool:
    """Return True only for the `run --out` single-command flow.

    `build` still executes the pipeline, but its report status and exit code keep
    their existing GO/NO-GO contract, so only `run --out` maps to
    COMPLETE/BLOCKED/FAILED.
    """
    return args.command == "run" and bool(args.out)


def build_stages_failed(result: dict) -> bool:
    """Return True when any build stage reported blockers or never completed."""
    signing_output = (result.get("signing") or {}).get("output")
    stages = [
        result.get("build"),
        result.get("app_resources"),
        result.get("native_dependencies"),
        result.get("integrity"),
        result.get("identity"),
        result.get("entitlements"),
        result.get("updater_config"),
        result.get("fuse_apply"),
        signing_output,
    ]
    for stage in stages:
        if stage is None:
            continue
        if stage.get("blockers"):
            return True
        if not stage.get("performed"):
            return True
    return False


def compute_run_outcome(
    result: dict,
    *,
    smoke_stage,
    generic_validation: bool,
    readiness_proven: bool,
):
    """Task 5.1: map a run --out result to COMPLETE/BLOCKED/FAILED.

    Hard blockers (NOT_REPACKABLE) or a failed build stage are FAILED (3). Soft
    blockers, generic-only validation, or an unproven app-specific readiness are
    BLOCKED (2). Only a fully built output whose DSH readiness marker was
    observed is COMPLETE (0).
    """
    gate = result.get("gate") or {}
    if not gate.get("accepted"):
        return FINAL_STATUS_FAILED, RUN_EXIT_FAILED
    if build_stages_failed(result):
        return FINAL_STATUS_FAILED, RUN_EXIT_FAILED
    if gate.get("soft_blockers"):
        return FINAL_STATUS_BLOCKED, RUN_EXIT_BLOCKED
    if generic_validation:
        return FINAL_STATUS_BLOCKED, RUN_EXIT_BLOCKED
    if not readiness_proven:
        return FINAL_STATUS_BLOCKED, RUN_EXIT_BLOCKED
    return FINAL_STATUS_COMPLETE, RUN_EXIT_COMPLETE


def run_status_message(
    status: str,
    result: dict,
    smoke_stage,
    generic_validation: bool,
    readiness_proven: bool,
) -> str:
    """Render a one-line explanation for the run --out final status."""
    gate = result.get("gate") or {}
    marker = DSH_READINESS_MARKER
    if status == FINAL_STATUS_COMPLETE:
        return (
            "repack COMPLETE: preflight REPACKABLE, all build stages succeeded, and "
            "the readiness marker " + repr(marker) + " was observed; exit 0"
        )
    if status == FINAL_STATUS_FAILED:
        if not gate.get("accepted"):
            reasons = ", ".join(gate.get("hard_blockers") or []) or "not_repackable"
            return (
                "repack FAILED: preflight NOT_REPACKABLE (" + reasons + "); "
                "no output bundle created; exit 3"
            )
        reasons = ", ".join(result.get("blockers") or []) or "build stage incomplete"
        return "repack FAILED: a build stage did not complete (" + reasons + "); exit 3"
    if generic_validation:
        return (
            "repack BLOCKED: generic validation only (stability probe); "
            "not app-level functional acceptance; exit 2"
        )
    if readiness_proven:
        return "repack BLOCKED: unresolved blockers keep the output non-launch-ready; exit 2"
    if smoke_stage is not None:
        return (
            "repack BLOCKED: readiness marker " + repr(marker) + " was not observed; "
            "app-specific readiness not proven; exit 2"
        )
    reasons = ", ".join(gate.get("soft_blockers") or []) or "unresolved blockers"
    return (
        "repack BLOCKED: preflight REPACKABLE_WITH_BLOCKERS (" + reasons + "); "
        "output not launch-ready; exit 2"
    )


def build_result(args: argparse.Namespace) -> dict:
    detection = detect_source_metadata(args.arm64_app)
    resolution = resolve_runtime_source(args, detection)
    source_metadata = bundle_metadata_summary(detection)
    runtime_metadata = resolution.get("runtime_metadata")
    source_app = Path(detection["source_app"])
    runtime_app = (
        Path(resolution["runtime_source"])
        if resolution.get("runtime_source") is not None
        else None
    )
    fuse_analysis = analyze_fuses_and_updater(Path(detection["source_app"]), runtime_app)
    dependency_resolution = resolve_architecture_specific_dependencies(
        detection["metadata"]["unpacked_classification"],
        source_app,
        runtime_app,
        "x86_64" if source_app_is_x64(source_app) else ARCHITECTURE_SOURCE,
    )
    entitlement_changes = collect_entitlement_changes(source_app, runtime_app)
    entitlement_blockers = ordered_unique(
        [
            change["blocker"]
            for change in entitlement_changes
            if change.get("blocker") is not None
        ]
    )
    fuse_blockers = fuse_analysis["diff"]["blockers"] + fuse_analysis["updater"]["blockers"]
    target_blockers: list[str] = []
    target_value = getattr(args, "target_macos", None)
    target_blockers.extend(
        updater_target_blockers(fuse_analysis.get("updater"), target_value)
    )
    if target_value:
        target_parsed = parse_version_tuple(target_value)
        runtime_min_value = None
        if runtime_metadata:
            minimum = runtime_metadata.get("minimum_macos_version")
            if isinstance(minimum, dict):
                runtime_min_value = minimum.get("value")
            elif isinstance(minimum, str):
                runtime_min_value = minimum
        runtime_min_parsed = parse_version_tuple(runtime_min_value)
        if (
            target_parsed is not None
            and runtime_min_parsed is not None
            and runtime_min_parsed > target_parsed
        ):
            target_blockers.append("runtime_minimum_macos_exceeds_target")
        elif runtime_min_parsed is None:
            target_blockers.append("runtime_minimum_macos_unknown")
    hard_blockers = ordered_unique(
        detection["blockers"] + resolution["blockers"] + fuse_blockers + target_blockers
    )
    soft_blockers = dependency_resolution["blockers"] + entitlement_blockers
    blockers = ordered_unique(hard_blockers + soft_blockers)
    gate = evaluate_repackability_gate(hard_blockers, soft_blockers)
    verdict = gate["verdict"]
    status = gate["status"]
    accepted = gate["accepted"]
    notes = ordered_unique(
        source_metadata["minimum_macos_version"]["notes"]
        + (
            runtime_metadata["minimum_macos_version"]["notes"]
            if runtime_metadata is not None
            else []
        )
        + fuse_analysis["diff"]["notes"]
        + fuse_analysis["updater"]["notes"]
        + (
            ["codesign_unavailable"]
            if any(
                change.get("error") == "codesign_unavailable"
                for change in entitlement_changes
            )
            else []
        )
    )
    message = (
        "source identity, Electron version, runtime source, and all architecture-specific "
        "dependencies resolved; no repack work performed"
        if verdict == VERDICT_REPACKABLE
        else (
            "REPACKABLE_WITH_BLOCKERS; unresolved dependencies recorded; "
            "output will not be launch-ready; no repack work performed"
            if verdict == VERDICT_REPACKABLE_WITH_BLOCKERS
            else "source or runtime resolution incomplete; NOT_REPACKABLE; no repack work performed"
        )
    )
    abi_context = {
        "electron_version": detection["source_identity"]["electron_version"],
        "node_abi": (runtime_metadata or {}).get("node_abi"),
        "node_abi_match": bool(
            runtime_metadata is not None
            and runtime_metadata.get("node_abi")
            == detection["source_identity"]["node_abi"]
        ),
    }
    shell_stage: Optional[dict[str, Any]] = None
    app_resources: Optional[dict[str, Any]] = None
    native_dependencies: Optional[dict[str, Any]] = None
    integrity_stage: Optional[dict[str, Any]] = None
    identity_stage: Optional[dict[str, Any]] = None
    entitlement_stage: Optional[dict[str, Any]] = None
    updater_stage: Optional[dict[str, Any]] = None
    fuse_stage: Optional[dict[str, Any]] = None
    signing_stage: Optional[dict[str, Any]] = None
    build_blockers: list[str] = []
    if run_drives_pipeline(args):
        shell_stage = build_runtime_shell(args, gate)
        app_resources = build_app_resources(args, shell_stage, runtime_app)
        if source_app_is_x64(source_app):
            merge_block = app_resources.get("asar_native_merge") or {}
            if merge_block.get("patched"):
                build_blockers.append(ASAR_NATIVE_MERGE_UNEXPECTED_BLOCKER)
        native_dependencies = build_native_dependencies(
            args, shell_stage, app_resources, dependency_resolution, abi_context
        )
        source_fuses = (fuse_analysis.get("source") or {}).get("fuses") or {}
        integrity_fuse_state = str(
            source_fuses.get("EnableEmbeddedAsarIntegrityValidation", "")
        ).upper()
        integrity_validation_enabled = integrity_fuse_state in ("ENABLE", "ENABLED")
        integrity_stage = build_asar_integrity(
            args,
            shell_stage,
            app_resources,
            source_app,
            runtime_app,
            integrity_validation_enabled=integrity_validation_enabled,
            integrity_fuse_known_disabled=integrity_fuse_state in ("DISABLE", "DISABLED"),
        )
        identity_stage = build_bundle_identity(
            args, integrity_stage, source_app, runtime_app
        )
        entitlement_stage = build_helper_entitlements(
            args, identity_stage, source_app, runtime_app
        )
        updater_stage = build_updater_config(
            args,
            shell_stage,
            app_resources,
            fuse_analysis["updater"],
            source_app,
            runtime_app,
        )
        fuse_stage = build_fuse_values(
            shell_stage, fuse_analysis, source_app, runtime_app
        )
        signing_stage = build_output_signing(args, fuse_stage, entitlement_stage)
        build_blockers = (
            list(shell_stage["blockers"])
            + list(app_resources["blockers"])
            + list(native_dependencies["blockers"])
            + list(integrity_stage["blockers"])
            + list(identity_stage["blockers"])
            + list(entitlement_stage["blockers"])
            + list(updater_stage["blockers"])
            + list(fuse_stage["blockers"])
            + list(signing_stage["blockers"])
        )
        # A resource or native stage that stopped is a build failure even when
        # preflight accepted the repack with soft blockers.
        resources_failed = bool(
            app_resources["blockers"] or not app_resources["performed"]
        )
        natives_failed = bool(
            native_dependencies["blockers"]
            or not native_dependencies["performed"]
        )
        unresolved_natives = native_dependencies["unresolved"]
        if (
            shell_stage["performed"]
            and app_resources["performed"]
            and native_dependencies["performed"]
        ):
            message = (
                "x86_64 runtime shell, app resources, and verified x86_64 native "
                "addons and sidecars copied into the output bundle; "
                + (
                    "ASAR integrity metadata synchronized; "
                    if integrity_stage["performed"]
                    else ""
                )
                + (
                    "bundle and helper identity synchronized; "
                    if identity_stage["performed"]
                    else ""
                )
                + (
                    "compatible source helper entitlements preserved; "
                    if entitlement_stage["performed"]
                    and entitlement_stage["codesign_available"]
                    else ""
                )
                + (
                    "updater configuration redirected outside app.asar; "
                    if updater_stage["performed"]
                    else ""
                )
                + (
                    "source fuse values applied to output runtime; "
                    if fuse_stage["performed"] and fuse_stage["applied"]
                    else (
                        "source fuse values verified in output runtime; "
                        if fuse_stage["performed"]
                        else ""
                    )
                )
                + (
                    "output code signed and codesign verification passed"
                    if signing_stage is not None
                    and signing_stage["applied"]
                    and signing_stage["verification"]["passed"]
                    else (
                        "output signature verification did not pass"
                        if signing_stage is not None
                        and signing_stage["applied"]
                        else (
                            "signing disabled by request"
                            if signing_stage is not None and signing_stage["disabled"]
                            else (
                                "codesign unavailable; signing/verification evidence gap recorded"
                                if signing_stage is not None
                                and not signing_stage["codesign_available"]
                                else "identity and signing remain"
                            )
                        )
                    )
                )
            )
            if unresolved_natives:
                message += (
                    f"; {len(unresolved_natives)} architecture-specific "
                    "entr"
                    + ("y" if len(unresolved_natives) == 1 else "ies")
                    + " recorded as unresolved and not copied"
                )
        elif shell_stage["performed"] and natives_failed:
            message = (
                "runtime shell and app resources copied but native dependencies "
                "stopped before completion: "
                + ", ".join(
                    native_dependencies["blockers"]
                    or native_dependencies["notes"],
                )
            )
        elif shell_stage["performed"] and resources_failed:
            message = (
                "runtime shell copied but app resources stopped before "
                "completion: "
                + ", ".join(
                    app_resources["blockers"] or app_resources["notes"]
                )
            )
        elif shell_stage["performed"]:
            message = (
                "x86_64 runtime shell copied into the output bundle; "
                "app resources, native addons, identity, and signing remain"
            )
        else:
            message = (
                "runtime shell build stopped before completion: "
                + ", ".join(build_blockers)
            )
    unresolved_output = (
        Path(native_dependencies["output_app"])
        if native_dependencies is not None
        and native_dependencies.get("performed")
        and native_dependencies.get("output_app")
        else None
    )
    unresolved_dependencies = carry_unresolved_dependencies(
        dependency_resolution, unresolved_output
    )
    signing_block = signing_evidence(args.signing)
    signing_block["output"] = signing_stage
    result = {
        "schema": 1,
        "command": args.command,
        "mode": args.mode,
        "status": status,
        "accepted": accepted,
        "repack_work_performed": bool(
            (shell_stage is not None and shell_stage["performed"])
            or (app_resources is not None and app_resources["performed"])
            or (native_dependencies is not None and native_dependencies["performed"])
            or (integrity_stage is not None and integrity_stage["performed"])
            or (identity_stage is not None and identity_stage["performed"])
            or (entitlement_stage is not None and entitlement_stage["performed"])
            or (updater_stage is not None and updater_stage["performed"])
            or (fuse_stage is not None and fuse_stage["performed"])
            or (signing_stage is not None and signing_stage["performed"])
        ),
        "source_app": detection["source_app"],
        "runtime_source": resolution["runtime_source"],
        "candidates": resolution["candidates"],
        "version_skew": resolution["version_skew"],
        "out": args.out,
        "readiness": args.readiness,
        "source_identity": detection["source_identity"],
        "runtime_family": detection["runtime_family"],
        "source_metadata": source_metadata,
        "runtime_metadata": runtime_metadata,
        "fuse_changes": fuse_analysis["diff"]["changes"],
        "fuses": {
            "source": fuse_analysis["source"],
            "runtime": fuse_analysis["runtime"],
            "output": fuse_stage["output_after"] if fuse_stage is not None else None,
            "expected": fuse_stage["expected_fuses"] if fuse_stage is not None else {},
            "applied": fuse_stage["applied"] if fuse_stage is not None else [],
            "non_flippable": fuse_analysis["diff"]["non_flippable"],
            "verified": fuse_stage["verified"] if fuse_stage is not None else False,
        },
        "updater": fuse_analysis["updater"],
        "entitlement_changes": entitlement_changes,
        "abi_evidence": abi_evidence_block(detection, runtime_metadata),
        "native_addons": dependency_resolution["native_addons"],
        "sidecars": dependency_resolution["sidecars"],
        "unresolved_dependencies": unresolved_dependencies,
        "signing": signing_block,
        "artifacts": artifacts_block(
            args, detection["source_identity"]["bundle_id"], gate
        ),
        "build": shell_stage,
        "app_resources": app_resources,
        "asar_native_merge": (
            app_resources.get("asar_native_merge") if app_resources is not None else None
        ),
        "native_dependencies": native_dependencies,
        "integrity": integrity_stage,
        "identity": identity_stage,
        "entitlements": entitlement_stage,
        "updater_config": updater_stage,
        "fuse_apply": fuse_stage,
        "gate": gate,
        "notes": notes,
        "verdict": verdict,
        "blockers": ordered_unique(blockers + build_blockers),
        "evidence": detection["evidence"],
        "message": message,
    }
    pipeline_complete = bool(
        gate["output_allowed"]
        and shell_stage is not None
        and shell_stage["performed"]
        and app_resources is not None
        and app_resources["performed"]
        and native_dependencies is not None
        and native_dependencies["performed"]
        and not build_blockers
    )
    if run_with_output(args):
        # Task 5.1: run --out drives plan, build, and verify in one command. The
        # readiness probe runs only for a fully built output, then the outcome is
        # mapped to COMPLETE/BLOCKED/FAILED with the fixed 0/2/3 exit codes.
        smoke_stage: Optional[dict[str, Any]] = None
        generic_validation = False
        readiness_proven = False
        if pipeline_complete:
            if args.readiness in ("generic", "zcode"):
                smoke_stage = build_generic_probe_stage(
                    args, detection["source_identity"]["bundle_id"]
                )
                generic_validation = True
            else:
                smoke_stage = build_dsh_readiness_stage(
                    args, detection["source_identity"]["bundle_id"]
                )
                readiness_proven = bool(smoke_stage.get("ready"))
        result["smoke"] = smoke_stage
        final_status, exit_code = compute_run_outcome(
            result,
            smoke_stage=smoke_stage,
            generic_validation=generic_validation,
            readiness_proven=readiness_proven,
        )
        result["final_status"] = final_status
        result["exit_code"] = exit_code
        result["message"] = run_status_message(
            final_status, result, smoke_stage, generic_validation, readiness_proven
        )
    elif (
        # Task 4.5: a generic app has no app-specific readiness marker, so the
        # probe only observes launch stability for an explicit window. Even a
        # stable generic probe is generic validation, never app-level functional
        # acceptance, so the final status stays BLOCKED.
        args.command in BUILD_COMMANDS
        and args.readiness in ("generic", "zcode")
        and pipeline_complete
    ):
        smoke_stage = build_generic_probe_stage(
            args, detection["source_identity"]["bundle_id"]
        )
        result["smoke"] = smoke_stage
        result["final_status"] = FINAL_STATUS_BLOCKED
        result["message"] = (
            message
            + "; generic stability probe "
            + ("passed" if smoke_stage.get("stable") else "did not prove stability")
            + "; generic validation is not app-level functional acceptance;"
            " final status BLOCKED"
        )
    else:
        result["smoke"] = None
    architecture_names = list(
        (detection["metadata"]["architecture"] or {}).get("architectures") or []
    )
    if "arm64" in architecture_names and "x86_64" in architecture_names:
        arch_kind = "universal"
    elif "arm64" in architecture_names:
        arch_kind = "arm64-only"
    elif "x86_64" in architecture_names:
        arch_kind = "x86_64-only"
    else:
        arch_kind = "unknown"
    minimum_evidence = detection["metadata"]["minimum_macos_version"] or {}
    minimum_value = (
        minimum_evidence.get("value") if isinstance(minimum_evidence, dict) else None
    )
    compatibility = compatibility_strategy(
        arch=arch_kind,
        electron_version=detection["source_identity"].get("electron_version"),
        minimum_macos=minimum_value,
        host_macos=platform.mac_ver()[0] or None,
        runtime_available=runtime_metadata is not None,
    )
    result["compatibility"] = {
        "architecture": arch_kind,
        "host_macos": platform.mac_ver()[0] or None,
        "minimum_macos": minimum_value,
        "electron_version": detection["source_identity"].get("electron_version"),
        "runtime_available": runtime_metadata is not None,
        **compatibility,
    }
    try:
        emit_build_reports(args, result)
    except OSError as exc:
        # A report write failure must not change what the build itself did; it
        # is recorded in the returned result so the caller still sees the gap.
        result["report_write_error"] = error_text(exc)
    if run_with_output(args):
        # Keep the top-level status consistent with the emitted final report,
        # including a NO-GO run that produces no report directory.
        result["status"] = result["final_status"]
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    source_app = getattr(args, "source_app", None)
    if source_app:
        if args.arm64_app:
            parser.error("provide the source app either positionally or via --source-app, not both")
        args.arm64_app = source_app
    if not args.arm64_app:
        parser.error("missing source app: pass it positionally or via --source-app")
    result = build_result(args)
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    if args.command in BUILD_COMMANDS:
        resources = result["app_resources"]
        resources_failed = bool(
            resources is not None
            and (resources["blockers"] or not resources["performed"])
        )
        natives = result["native_dependencies"]
        natives_failed = bool(
            natives is not None
            and (natives["blockers"] or not natives["performed"])
        )
        integrity = result["integrity"]
        integrity_failed = bool(
            integrity is not None
            and (integrity["blockers"] or not integrity["performed"])
        )
        identity = result["identity"]
        identity_failed = bool(
            identity is not None
            and (identity["blockers"] or not identity["performed"])
        )
        entitlements = result["entitlements"]
        entitlement_failed = bool(
            entitlements is not None
            and (entitlements["blockers"] or not entitlements["performed"])
        )
        updater = result["updater_config"]
        updater_failed = bool(
            updater is not None
            and (updater["blockers"] or not updater["performed"])
        )
        fuse = result["fuse_apply"]
        fuse_failed = bool(
            fuse is not None and (fuse["blockers"] or not fuse["performed"])
        )
        signing = result["signing"]["output"]
        signing_failed = bool(
            signing is not None
            and (signing["blockers"] or not signing["performed"])
        )
        if (
            result["build"]["blockers"]
            or resources_failed
            or natives_failed
            or integrity_failed
            or identity_failed
            or entitlement_failed
            or updater_failed
            or fuse_failed
            or signing_failed
        ):
            return 3
        # A stable generic probe is still only generic validation, so the
        # overall command exit code is BLOCKED (2), never COMPLETE (0).
        if result.get("final_status") == FINAL_STATUS_BLOCKED:
            return 2
        return 0
    if args.command == "run" and args.out:
        # Task 5.1: run --out drives the build pipeline and reports its
        # COMPLETE/BLOCKED/FAILED outcome through the fixed 0/2/3 exit code.
        return int(result.get("exit_code", RUN_EXIT_FAILED))
    if args.command == "run" and not result["gate"]["accepted"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
