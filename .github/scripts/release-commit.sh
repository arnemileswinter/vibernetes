#!/usr/bin/env bash
# Prints the tag to release if the commit changes the version in
# .release-please-manifest.json and origin has no tag of that version; nothing otherwise.
# Usage: release-commit.sh <commit>
set -euo pipefail

commit=$(git rev-parse --verify --quiet "$1^{commit}")
manifest=.release-please-manifest.json

git rev-parse --verify --quiet "$commit^1" > /dev/null || exit 0
git diff --quiet "$commit^1" "$commit" -- "$manifest" && exit 0

version=$(git show "$commit:$manifest" | jq -er '."."')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "$manifest has no version: $version" >&2; exit 1; }

status=0
git ls-remote --exit-code --tags origin "refs/tags/v$version" > /dev/null || status=$?
case $status in
  0) ;;
  2) echo "v$version" ;;
  *) exit "$status" ;;
esac
