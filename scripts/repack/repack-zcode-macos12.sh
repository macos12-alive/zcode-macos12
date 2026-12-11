#!/bin/bash
# repack-zcode-macos12.sh — D19 orchestration for task groups 1-7.
#
# Stages: preflight | runtime | build | sign | updater | native | host-baseline | all
# Default is dry-run friendly: --dry-run prints the commands without executing
# destructive stages. The tool (electron-repack) owns every decision; this
# script only sequences stages and asserts their observable outcomes.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CLI="$ROOT/scripts/electron-repack/electron-repack"
VERIFY="$ROOT/scripts/repack/verify.sh"
SOURCE="${ZCODE_SOURCE:-$ROOT/bench/apps/zcode/ZCode-4.1.2-mac-x64.dmg}"
DEFAULT_CACHE="${MACLATOR_REPACK_RUNTIME_DIR:-$HOME/.maclator/repack-runtimes}"
RUNTIME="${E43_RUNTIME:-$DEFAULT_CACHE/43.9.1/Electron.app}"
OUT="${ZCODE_OUT:-$ROOT/bench/apps/zcode/repacked/ZCode.app}"
STAGE=all
DRY=0
SIGNING="${SIGNING:-ad-hoc}"
TARGET="${TARGET_MACOS:-12}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-3}"
# Defense in depth: never let a stray updater reach a real feed while testing/building.
export ZCODE_UPDATE_FEED="${ZCODE_UPDATE_FEED:-http://127.0.0.1:9}"
PLAN_JSON="" ; BUILD_JSON="" ; MNT="" ; SRC_APP=""

log() { printf '%s\n' "$*" >&2; }
die() { log "error: $*"; exit 2; }

usage() {
  sed -n '2,5p' "$0" | sed 's/^# //'
  cat <<'EOF'

Options:
  --source <app|dmg>   source bundle or disk image (default: bundled ZCode DMG)
  --runtime <app>      Electron 43.9.1 .app runtime shell
  --out <app>          output bundle path
  --stage <name>       preflight|runtime|build|sign|updater|native|host-baseline|all
  --signing <mode>     ad-hoc|none|identity:<codesign-identity> (default ad-hoc)
  --target-macos <v>   target macOS version (default 12)
  --probe-timeout <s>  generic stability probe window (default 3)
  --dry-run            print commands without running destructive stages
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --source) SOURCE=$2; shift 2 ;;
    --runtime) RUNTIME=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --stage) STAGE=$2; shift 2 ;;
    --signing) SIGNING=$2; shift 2 ;;
    --target-macos) TARGET=$2; shift 2 ;;
    --probe-timeout) PROBE_TIMEOUT=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

TMP=$(mktemp -d "${TMPDIR:-/tmp}/zcode-repack.XXXXXX") || die "cannot create temp dir"
cleanup() {
  [ -n "$MNT" ] && hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

resolve_source() {
  [ -e "$SOURCE" ] || die "source not found: $SOURCE"
  case "$SOURCE" in
    *.dmg)
      MNT=${ZCODE_REPACK_MNT:-/tmp/zcode-repack-mnt}
      if [ -d "$MNT" ]; then hdiutil detach "$MNT" -force >/dev/null 2>&1 || true; fi
      rm -rf "$MNT"; mkdir -p "$MNT"
      hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$SOURCE" >/dev/null 2>&1 \
        || die "cannot mount $SOURCE"
      SRC_APP=$(find "$MNT" -maxdepth 2 -name '*.app' -print -quit)
      [ -n "$SRC_APP" ] || die "no .app inside $SOURCE"
      ;;
    *.app|*.APP) SRC_APP="$SOURCE" ;;
    *) die "unsupported source (need .app or .dmg): $SOURCE" ;;
  esac
  log "source_app=$SRC_APP"
}

run_cmd() {
  if [ "$DRY" = 1 ]; then log "dry-run: $*"; else "$@"; fi
}

plan_json() {
  [ -n "$PLAN_JSON" ] || PLAN_JSON="$TMP/plan.json"
  echo "$PLAN_JSON"
}

stage_preflight() {
  resolve_source
  [ -x "$CLI" ] || die "electron-repack CLI not executable: $CLI"
  local plan; plan=$(plan_json)
  if [ "$DRY" = 1 ]; then
    log "dry-run: $CLI plan --source-app $SRC_APP --runtime $RUNTIME --target-macos $TARGET --readiness zcode"
    return 0
  fi
  "$CLI" plan --source-app "$SRC_APP" --runtime "$RUNTIME" --target-macos "$TARGET" --readiness zcode >"$plan" \
    || die "plan command failed"
  python3 - "$plan" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print('preflight status=%s verdict=%s blockers=%s' % (d.get('status'), d.get('verdict'), d.get('blockers')))
if d.get('status') != 'GO':
    raise SystemExit(1)
PY
  [ $? -eq 0 ] || die "preflight not GO"
}

stage_runtime() {
  [ -d "$RUNTIME" ] || die "runtime not found: $RUNTIME"
  local main="$RUNTIME/Contents/MacOS/Electron"
  [ -x "$main" ] || die "runtime main executable missing: $main"
  if [ "$DRY" = 1 ]; then log "dry-run: verify $main versions"; return 0; fi
  ELECTRON_RUN_AS_NODE=1 "$main" -e 'console.log(JSON.stringify({electron:process.versions.electron,chrome:process.versions.chrome,abi:process.versions.modules}))' 2>/dev/null \
    | grep -q '"electron":"43.9.1"' || die "runtime is not Electron 43.9.1"
  log "runtime verified: Electron 43.9.1"
}

stage_build() {
  [ -n "$SRC_APP" ] || resolve_source
  local build; build="$TMP/build.json"; BUILD_JSON="$build"
  if [ "$DRY" = 1 ]; then
    log "dry-run: $CLI build --source-app $SRC_APP --runtime $RUNTIME --out $OUT --target-macos $TARGET --signing $SIGNING --readiness zcode --probe-timeout $PROBE_TIMEOUT"
    return 0
  fi
  rm -rf "$OUT"
  "$CLI" build --source-app "$SRC_APP" --runtime "$RUNTIME" --out "$OUT" \
    --target-macos "$TARGET" --signing "$SIGNING" --readiness zcode \
    --probe-timeout "$PROBE_TIMEOUT" >"$build" 2>"$TMP/build.err"
  local rc=$?
  python3 - "$build" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print('build status=%s verdict=%s blockers=%s' % (d.get('status'), d.get('verdict'), d.get('blockers')))
if d.get('blockers'):
    raise SystemExit(1)
PY
  [ $? -eq 0 ] || { tail -5 "$TMP/build.err" >&2; die "build produced blockers"; }
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then die "build exited $rc"; fi
}

stage_sign() {
  if [ "$DRY" = 1 ]; then log "dry-run: codesign --verify --deep --strict $OUT"; return 0; fi
  [ -d "$OUT" ] || die "output not built: $OUT"
  codesign --verify --deep --strict "$OUT" || die "codesign verification failed"
  [ "$DRY" = 1 ] || log "signature verified"
}

stage_updater() {
  if [ "$DRY" = 1 ]; then log "dry-run: assert $OUT/Contents/Resources/app-update.yml absent"; return 0; fi
  [ -d "$OUT" ] || die "output not built: $OUT"
  if [ -e "$OUT/Contents/Resources/app-update.yml" ]; then
    die "app-update.yml still present in output"
  fi
  [ "$DRY" = 1 ] || log "updater configuration removed"
}

stage_saved_state() {
  local bid
  bid=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$OUT/Contents/Info.plist" 2>/dev/null || echo "")
  [ -n "$bid" ] || { log "warn: cannot read bundle id, skip saved-state cleanup"; return 0; }
  local dir="$HOME/Library/Saved Application State/$bid.savedState"
  if [ -d "$dir" ]; then
    if [ "$DRY" = 1 ]; then log "dry-run: rm -rf $dir"; else rm -rf "$dir" && log "saved state cleared: $dir"; fi
  else
    log "saved state absent (nothing to clear)"
  fi
}

stage_native() {
  if [ "$DRY" = 1 ]; then log "dry-run: ELECTRON_RUN_AS_NODE versions + native module check for $OUT"; return 0; fi
  [ -d "$OUT" ] || die "output not built: $OUT"
  local main; main=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$OUT/Contents/Info.plist")
  ELECTRON_RUN_AS_NODE=1 "$OUT/Contents/MacOS/$main" -e 'console.log(JSON.stringify({electron:process.versions.electron,chrome:process.versions.chrome,abi:process.versions.modules}))' 2>/dev/null \
    | grep -q '"electron":"43.9.1"' || die "output runtime is not Electron 43.9.1"
  local count; count=$(find "$OUT/Contents/Resources/app.asar.unpacked" -name '*.node' 2>/dev/null | wc -l | tr -d ' ')
  [ "$count" -ge 1 ] || die "no native modules found in output"
  if find "$OUT" -name 'sshcrypto.node' | grep -q .; then die "arm64 sshcrypto.node should have been skipped"; fi
  log "native modules: $count (sshcrypto skipped)"
}

stage_host_baseline() {
  if [ "$DRY" = 1 ]; then log "dry-run: verify.sh $OUT --target $TARGET"; return 0; fi
  [ -d "$OUT" ] || die "output not built: $OUT"
  if [ -n "$BUILD_JSON" ] && [ -f "$BUILD_JSON" ]; then
    python3 - "$BUILD_JSON" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); s=(d.get('smoke') or {})
print('smoke probe=%s stable=%s' % (s.get('probe_status'), s.get('stable')))
if s.get('probe_status') != 'STABLE': raise SystemExit(1)
PY
    [ $? -eq 0 ] || die "generic probe did not prove stability"
  fi
  run_cmd "$VERIFY" "$OUT" --target "$TARGET" || die "verify.sh failed"
  log "host baseline checks passed (generic probe is not app-level acceptance)"
}

case "$STAGE" in
  preflight) stage_preflight ;;
  runtime) stage_runtime ;;
  build) stage_build ;;
  sign) stage_sign ;;
  updater) stage_updater ;;
  native) stage_native ;;
  host-baseline) stage_host_baseline ;;
  all)
    stage_preflight
    stage_runtime
    stage_build
    stage_sign
    stage_updater
    stage_saved_state
    stage_native
    stage_host_baseline
    ;;
  saved-state) stage_saved_state ;;
  *) die "unknown stage: $STAGE" ;;
esac
log "stage $STAGE: OK"
exit 0
