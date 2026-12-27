#!/usr/bin/env bash
# Fails unless the tag is signed with a key in .github/release-keys.asc, was signed under
# this name, and is on main.
# Usage: verify-release-tag.sh <tag>
set -euo pipefail

tag=$1
ref=refs/tags/$tag
git fetch --quiet --force origin "$ref:$ref" "+refs/heads/main:refs/remotes/origin/main"

[[ $(git cat-file -t "$ref") == tag ]] || { echo "$tag is not a signed tag" >&2; exit 1; }
# The signature covers the name in the tag, not the name of the ref.
named=$(git for-each-ref --format='%(tag)' "$ref")
[[ $named == "$tag" ]] || { echo "$tag was signed as $named" >&2; exit 1; }

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
gpg --quiet --batch --import "$(dirname "$0")/../release-keys.asc"
git -c gpg.format=openpgp -c gpg.program=gpg verify-tag "$ref"

git merge-base --is-ancestor "$ref^{commit}" origin/main || { echo "$tag is not on main" >&2; exit 1; }
