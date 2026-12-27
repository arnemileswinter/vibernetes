#!/usr/bin/env bash
# Fails if the commit holds files that a build or a test run left behind: binaries, except
# small protobuf samples, and anything large outside vendor/.
set -euo pipefail

most_sample=$((64 << 10))
most=$((1 << 20))
status=0

refuse() {
  echo "$1: $2" >&2
  status=1
}

empty=$(git hash-object -t tree /dev/null)
while IFS=$'\t' read -r -d '' added _ path; do
  size=$(git cat-file -s "HEAD:$path")
  if [[ $added == - ]]; then
    [[ $path == *.pb ]] || refuse "$path" "binary file"
    ((size <= most_sample)) || refuse "$path" "binary file of $size bytes"
  elif [[ $path != vendor/* ]]; then
    ((size <= most)) || refuse "$path" "$size bytes"
  fi
done < <(git diff --numstat --no-renames -z "$empty" HEAD)
exit "$status"
