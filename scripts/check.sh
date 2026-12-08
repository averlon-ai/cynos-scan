#!/usr/bin/env bash
# Every check a change must pass before it is done, the same ones CI's test job runs: the tests,
# the typecheck, lint, the format check and the build.
#
#   bun run check
#
# Each check runs even after an earlier one failed, so one run reports every failure; the exit
# status is 1 when any failed. CI runs this script too, so passing here means passing there.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 2

# CI and scripts/e2e.sh run the Node in .nvmrc. Another Node in engines' range still builds and
# tests, so a different one is a warning; one outside the range fails e2e.sh at the CLI's guard.
pinned="$(tr -d '[:space:]v' < .nvmrc)"
found="$(node --version 2>/dev/null || echo none)"
major="${found#v}"
major="${major%%.*}"
if [ "$major" != "$pinned" ]; then
  echo "warning: Node $found is not .nvmrc's $pinned: run \`nvm use\` (CI and scripts/e2e.sh use $pinned)" >&2
fi

failed=()
for check in test typecheck lint format:check build; do
  echo "== bun run $check"
  bun run "$check" || failed+=("$check")
done

if [ "${#failed[@]}" -gt 0 ]; then
  echo "check: failed: ${failed[*]}" >&2
  exit 1
fi
echo "check: all passed"
