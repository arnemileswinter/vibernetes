#!/usr/bin/env bash
# Fails unless the commit is signed with a key in .github/release-keys.asc, is on main, and
# .release-please-manifest.json, Cargo.toml and CHANGELOG.md in it have the version of the tag.
# Usage: verify-release-commit.sh <commit> <tag>
set -euo pipefail

commit=$(git rev-parse --verify --quiet "$1^{commit}")
tag=$2
git fetch --quiet origin "+refs/heads/main:refs/remotes/origin/main"

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
gpg --quiet --batch --import "$(dirname "$0")/../release-keys.asc"
status=$(git -c gpg.format=openpgp -c gpg.program=gpg verify-commit --raw "$commit" 2>&1) ||
  { echo "$commit has no good signature of a release key" >&2; echo "$status" >&2; exit 1; }
# A signature in another format is checked against other keys than these.
signer=$(awk '$2 == "VALIDSIG" { print $NF }' <<< "$status")
gpg --batch --with-colons --list-keys "$signer" > /dev/null 2>&1 ||
  { echo "$commit is not signed with a release key" >&2; exit 1; }
echo "$commit is signed with $signer" >&2

git merge-base --is-ancestor "$commit" origin/main || { echo "$commit is not on main" >&2; exit 1; }

manifest=$(git show "$commit:.release-please-manifest.json" | jq -er '."."')
cargo=$(git show "$commit:Cargo.toml" |
  awk -F'"' '/^\[/ { on = $0 == "[workspace.package]" } on && /^version *=/ { print $2; exit }')
changelog=$(git show "$commit:CHANGELOG.md" |
  awk '/^## / { v = $2; gsub(/^\[|\].*$/, "", v); print v; exit }')
for found in "manifest $manifest" "Cargo.toml $cargo" "CHANGELOG.md $changelog"; do
  [[ v${found#* } == "$tag" ]] || { echo "$tag is not the version of ${found% *}: ${found#* }" >&2; exit 1; }
done
