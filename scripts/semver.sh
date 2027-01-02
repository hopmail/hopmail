#!/usr/bin/env bash
# cargo-semver-checks against the last release on crates.io, for each published crate. Crates not
# yet on crates.io are skipped: there's nothing to compare with. Only a 404 says so; any other
# answer fails, because CI caches a pass.
set -euo pipefail
cd "$(dirname "$0")/.."

for crate in hopmail-core hopmail-relay hopmail-drain; do
  status=$(curl -sS --retry 3 -o /dev/null -w '%{http_code}' -A "hopmail-ci (semver check)" \
    "https://crates.io/api/v1/crates/$crate")
  case "$status" in
    200) cargo semver-checks check-release -p "$crate" ;;
    404) echo "semver: $crate isn't on crates.io yet; skipped" ;;
    *)
      echo "semver: crates.io answered $status for $crate" >&2
      exit 1
      ;;
  esac
done
