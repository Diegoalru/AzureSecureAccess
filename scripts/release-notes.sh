#!/usr/bin/env bash
# Prints the CHANGELOG.md section of a version. Fails when there is none.
set -euo pipefail
cd "$(dirname "$0")/.."

notes=$(tr -d '\r' < CHANGELOG.md | awk -v heading="## $1" '/^## /{found = ($0 == heading); next} found')
if [[ -z "${notes//[[:space:]]/}" ]]; then
  echo "CHANGELOG.md has no notes under '## $1'." >&2
  exit 1
fi
printf '%s\n' "$notes"
