#!/usr/bin/env bash
# Keeps one open issue per advisory that `cargo deny check advisories` reports:
# opens it, refreshes it, and closes it when the advisory no longer applies.
# Usage: track-advisories.sh <cargo-deny JSON lines>
set -euo pipefail

report=$(mktemp)
grep '^{' "$1" >"$report" || true

if ! jq -es 'any(.[]; .type == "summary")' "$report" >/dev/null; then
  echo "cargo deny did not complete:" >&2
  cat "$1" >&2
  exit 1
fi

gh label create security --color B60205 --description "Security" 2>/dev/null || true
gh label create advisory --color B60205 --description "Opened by the advisories workflow" 2>/dev/null || true

# One record per finding: {id, title, body}. Yanked crates carry no advisory.
findings=$(jq -cs '
  [ .[] | select(.type == "diagnostic" and .fields.severity == "error") | .fields
    | (.labels[0].span // "" | split(" ")) as $crate
    | {
        id: (.advisory.id // "\(.code | ascii_upcase)-\($crate[0])-\($crate[1])"),
        title: (if .advisory then "\(.advisory.package): \(.advisory.title)" else .message end),
        body: ([
          "`cargo deny check advisories` reports this against `main`.",
          "",
          "- Kind: \(.code)",
          "- Crate: `\($crate[0:2] | join(" "))`",
          (.advisory | select(.) | "- Advisory: https://rustsec.org/advisories/\(.id)"),
          (.advisory | select(.) | .aliases | select(length > 0) | "- Aliases: \(join(", "))"),
          (.advisory | select(.) | .cvss | select(.) | "- CVSS: `\(.)`"),
          "",
          "This issue closes itself when the advisory no longer applies."
        ] | join("\n"))
      } ]
  | unique_by(.id)' "$report")

open=$(gh issue list --label advisory --state open --limit 500 --json number,title)

while read -r finding; do
  id=$(jq -r .id <<<"$finding")
  title="$id: $(jq -r .title <<<"$finding")"
  body=$(jq -r .body <<<"$finding")
  number=$(jq -r --arg id "$id" 'first(.[] | select(.title | startswith($id + ": ")) | .number) // empty' <<<"$open")
  if [[ -n $number ]]; then
    gh issue edit "$number" --title "$title" --body "$body" >/dev/null
    echo "open: #$number $id"
  else
    gh issue create --title "$title" --body "$body" --label security --label advisory
  fi
done < <(jq -c '.[]' <<<"$findings")

while read -r issue; do
  id=$(jq -r '.title | split(": ")[0]' <<<"$issue")
  if ! jq -e --arg id "$id" 'any(.[]; .id == $id)' <<<"$findings" >/dev/null; then
    gh issue close "$(jq -r .number <<<"$issue")" --comment "No longer reported against \`main\`."
  fi
done < <(jq -c '.[]' <<<"$open")
