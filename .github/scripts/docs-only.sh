#!/usr/bin/env bash
# Prints `docs-only=true` for a pull request that changes nothing but documentation, which no
# build and no test there reads. Everything else, a push to main too, is `docs-only=false`:
# there the run of the commit before may have been cancelled. Needs the merge commit that
# GitHub makes for a pull request, with its parents (fetch-depth: 2).
set -euo pipefail

answer=false
if [[ ${GITHUB_EVENT_NAME:-} == pull_request ]]; then
  changed=$(git diff --name-only --no-renames HEAD^1 HEAD)
  if [[ -n $changed ]] && ! grep -qvE '^(docs/.+\.(md|svg|png)|[^/]+\.md)$' <<<"$changed"; then
    answer=true
  fi
fi
echo "docs-only=$answer"
