#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
REPO=${UPSTREAM_REPO:-zai-org/ZCode}
LOCK="$ROOT/upstream.lock.json"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/zcode-upstream.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

auth=(-H 'Accept: application/vnd.github+json')
if [ -n "${GITHUB_TOKEN:-}" ]; then auth+=(-H "Authorization: Bearer $GITHUB_TOKEN"); fi

curl -fsSL "${auth[@]}" "https://api.github.com/repos/${REPO}/releases/latest" -o "$TMP/release.json"
curl -fsSL "${auth[@]}" "https://api.github.com/repos/${REPO}/commits/main" -o "$TMP/commit.json"

out=$(python3 - "$TMP/release.json" "$TMP/commit.json" "$LOCK" <<'PY'
import json, sys
release = json.load(open(sys.argv[1]))
commit = json.load(open(sys.argv[2]))
lock = json.load(open(sys.argv[3]))
tag = release.get('tag_name', '')
commit_sha = commit.get('sha', '')
commit_date = (commit.get('commit') or {}).get('author', {}).get('date', '')
changed = tag != lock.get('release_tag') or commit_sha != lock.get('default_branch_commit')
print(f'tag={tag}')
print(f'commit={commit_sha}')
print(f'commit_date={commit_date}')
print(f'changed={str(changed).lower()}')
PY
)
echo "$out"
if [ -n "${GITHUB_OUTPUT:-}" ]; then printf '%s\n' "$out" >> "$GITHUB_OUTPUT"; fi
