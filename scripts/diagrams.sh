#!/usr/bin/env bash
# Render docs/diagrams/*.d2 to SVG next to each source, with one theme and layout for all.
# Names starting with `_` are imports, not diagrams.
# `--check` renders to a temporary directory and fails if any committed SVG differs.
set -euo pipefail
cd "$(dirname "$0")/.."

check=false
[[ "${1:-}" == "--check" ]] && check=true
out_dir=docs/diagrams
if $check; then out_dir="$(mktemp -d)"; trap 'rm -rf "$out_dir"' EXIT; fi

render() {
  # Theme 0 (neutral) as the base; colours come from the classes in _style.d2. ELK gives
  # straighter, more structured edges than dagre. Fonts are embedded, so GitHub renders it as-is.
  local log
  if ! log="$(d2 --layout elk --theme 0 --pad 24 --scale 1 --omit-version "$1" "$2" 2>&1)"; then
    echo "diagrams: $1: $log" >&2
    return 1
  fi
  chmod 644 "$2"
}
status=0
for src in docs/diagrams/[!_]*.d2; do
  while (( $(jobs -rp | wc -l) >= 4 )); do wait -n || status=1; done
  render "$src" "$out_dir/$(basename "$src" .d2).svg" &
done
while [[ -n "$(jobs -p)" ]]; do wait -n || status=1; done

if $check; then
  for src in docs/diagrams/[!_]*.d2; do
    name="$(basename "$src" .d2)"
    if ! cmp -s "$out_dir/$name.svg" "docs/diagrams/$name.svg"; then
      echo "diagrams: docs/diagrams/$name.svg is stale; run \`mise run diagrams\`" >&2
      status=1
    fi
  done
fi
exit $status
