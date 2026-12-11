#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
REPO=${UPSTREAM_REPO:-zai-org/ZCode}
LOCK="$ROOT/upstream.lock.json"
MANIFEST_URL=${ZCODE_MANIFEST_URL:-https://zcode.z.ai/api/v1/releases/electron/manifest?platform=darwin-x86_64&channel=1}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/zcode-upstream.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

auth=(-H 'Accept: application/vnd.github+json')
if [ -n "${GITHUB_TOKEN:-}" ]; then auth+=(-H "Authorization: Bearer $GITHUB_TOKEN"); fi

# Version truth source: ZCode's official electron update manifest (GitHub tags can lag behind)
curl -fsSL --max-time 30 "$MANIFEST_URL" -o "$TMP/manifest.yaml"
# Source code tracker: upstream main commit
curl -fsSL "${auth[@]}" "https://api.github.com/repos/${REPO}/commits/main" -o "$TMP/commit.json"

out=$(python3 - "$TMP/manifest.yaml" "$TMP/commit.json" "$LOCK" <<'PY'
import json, re, sys
manifest = open(sys.argv[1], encoding='utf-8').read()
commit = json.load(open(sys.argv[2]))
lock = json.load(open(sys.argv[3]))
m = re.search(r'^version:\s*(\S+)', manifest, re.M)
version = m.group(1) if m else ''
urls = re.findall(r'-\s*url:\s*(\S+)', manifest)
dmg = next((u for u in urls if u.lower().endswith('.dmg')), '')
zip = next((u for u in urls if u.lower().endswith('.zip')), '')
tag = 'v' + version if version else ''
commit_sha = commit.get('sha', '')
changed = version != lock.get('latest_version') or commit_sha != lock.get('default_branch_commit')
print(f'version={version}')
print(f'tag={tag}')
print(f'commit={commit_sha}')
print(f'dmg_url={dmg}')
print(f'zip_url={zip}')
print(f'changed={str(changed).lower()}')
PY
)
echo "$out"
if [ -n "${GITHUB_OUTPUT:-}" ]; then printf '%s\n' "$out" >> "$GITHUB_OUTPUT"; fi
