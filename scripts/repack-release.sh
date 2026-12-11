#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${1:-}
if [ -z "$VERSION" ]; then
  VERSION=$(python3 -c "import json;print(json.load(open('$ROOT/upstream.lock.json')).get('latest_version',''))")
fi
TAG=$VERSION
case "$TAG" in v*) ;; *) TAG="v$TAG";; esac
NUM=${TAG#v}
ARCH=x64
E43_VERSION=${ELECTRON_VERSION:-43.9.1}
UPSTREAM_DIR="$ROOT/upstream"
OUT_DIR="$ROOT/dist"
DMG="$UPSTREAM_DIR/ZCode-${NUM}-mac-${ARCH}.dmg"
RUNTIME_DIR="${MACLATOR_REPACK_RUNTIME_DIR:-$HOME/.maclator/repack-runtimes}/${E43_VERSION}"
RUNTIME="$RUNTIME_DIR/Electron.app"
mkdir -p "$UPSTREAM_DIR" "$OUT_DIR" "$RUNTIME_DIR"

if [ ! -f "$DMG" ]; then
  # Version truth source: official electron update manifest. GitHub Releases can lag.
  manifest_platform_arch=x86_64
  [ "$ARCH" = "arm64" ] && manifest_platform_arch=aarch64
  manifest_url="${ZCODE_MANIFEST_URL:-https://zcode.z.ai/api/v1/releases/electron/manifest?platform=darwin-${manifest_platform_arch}&channel=1}"
  manifest="$UPSTREAM_DIR/manifest-${NUM}.yaml"
  url=""
  if curl -fsSL --max-time 30 "$manifest_url" -o "$manifest"; then
    manifest_version=$(python3 -c "import re;t=open('$manifest').read();m=re.search(r'^version:\\s*(\\S+)',t,re.M);print(m.group(1) if m else '')")
    if [ "$manifest_version" = "$NUM" ]; then
      url=$(python3 -c "import re;t=open('$manifest').read();u=re.findall(r'-\\s*url:\\s*(\\S+)',t);print(next((x for x in u if x.lower().endswith('.dmg')), ''))")
    fi
  fi
  if [ -z "$url" ]; then
    url="https://github.com/zai-org/ZCode/releases/download/${TAG}/ZCode-${NUM}-mac-${ARCH}.dmg"
  fi
  echo "download $url"
  curl -fL --retry 3 --retry-delay 2 "$url" -o "$DMG"
fi

if [ ! -d "$RUNTIME" ]; then
  zip="$UPSTREAM_DIR/electron-v${E43_VERSION}-darwin-${ARCH}.zip"
  if [ ! -f "$zip" ]; then
    url="https://github.com/electron/electron/releases/download/v${E43_VERSION}/electron-v${E43_VERSION}-darwin-${ARCH}.zip"
    echo "download $url"
    curl -fL --retry 3 --retry-delay 2 "$url" -o "$zip"
  fi
  tmp="$UPSTREAM_DIR/.electron-${E43_VERSION}-${ARCH}"
  rm -rf "$tmp"; mkdir -p "$tmp"
  ditto -x -k "$zip" "$tmp"
  found=$(find "$tmp" -maxdepth 2 -name 'Electron.app' -type d -print -quit)
  [ -n "$found" ] || { echo "Electron.app not found in $zip" >&2; exit 2; }
  rm -rf "$RUNTIME"
  mv "$found" "$RUNTIME"
fi

echo "== upstream=$TAG runtime=$E43_VERSION $ARCH =="
"$ROOT/scripts/repack/repack-zcode-macos12.sh" \
  --source "$DMG" --runtime "$RUNTIME" --out "$OUT_DIR/ZCode.app" \
  --stage all --signing ad-hoc --target-macos 12

"$ROOT/scripts/repack/verify.sh" "$OUT_DIR/ZCode.app" --target 12
zip="$OUT_DIR/ZCode-${NUM}-macos12-${ARCH}.zip"
rm -f "$zip"
ditto -c -k --sequesterRsrc --keepParent "$OUT_DIR/ZCode.app" "$zip"
echo "built $OUT_DIR/ZCode.app"
echo "artifact $zip"
