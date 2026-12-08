#!/usr/bin/env bash
# A real scan of a two-file fixture, with the cynos key and the default settings, checked for the
# scan's workflow and upstream's plugin no longer fitting together (check-smoke-scan.mjs), on the
# native runtime. It spends cynos money: about $1.50 a scan before cynos's judge, and about 15
# minutes (the full scan on gpt-6.1-sol, 2026-12-04), too slow for every pull request. So it runs by hand, for the
# changes AGENTS.md lists ("When to run the smoke scan"), and only after asking.
#
#   CYNOS_API_KEY=… bash scripts/e2e-smoke.sh full|diff
#
# Neither e2e.sh nor e2e-real.sh catches that misfit on a pull request. e2e.sh runs upstream's mock
# scan, which never runs the model, so it cannot see a renamed file print nothing, a new required
# draft field reject every draft, or a helper's save stop working. e2e-real.sh does run the model,
# but on DSVW in the release: up to 45 minutes, and Codex reading the traces. This scan is a
# fraction of that, and its checks read the traces with no model:
#
#   - the scan completes, with a knowledge base (our workflow runs only with one) and upstream
#     given our workflow files;
#   - every helper printed its instructions and the rubric, every helper the lead's index lists
#     saved its result, no call of upstream's scan tools or of our workflow's scripts failed, a
#     draft was accepted, and every progress line is one upstream's dashboard reads, in order;
#   - it finds the fixture's vulnerability: the full scan the SQL injection in app.py (CWE-89),
#     the diff scan the command injection the last commit added to server.py (CWE-78);
#   - its tokens stay under MAX_TOKENS, and what it cost, approximately, is printed;
#   - every command that reads a finished scan works on it (check-scans.sh).
#
# It runs this checkout's build, or CYNOS_BIN (an installed cynos). The key is read by cynos from
# CYNOS_API_KEY, never passed in argv. Work goes under one private directory outside /tmp, as in
# e2e.sh.
set -euo pipefail

kind="${1:?usage: e2e-smoke.sh full|diff}"
case "$kind" in
  full | diff) ;;
  *)
    echo "usage: e2e-smoke.sh full|diff" >&2
    exit 2
    ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
if [ -n "${CYNOS_BIN:-}" ]; then cli=("$CYNOS_BIN"); else cli=(node "$root/packages/cli/dist/cynos.mjs"); fi
[ -n "${CYNOS_API_KEY:-}" ] || {
  echo "e2e-smoke.sh needs the cynos key in CYNOS_API_KEY" >&2
  exit 1
}
work="${RUNNER_TEMP:-$root/.e2e}/cynos-scan-e2e-smoke-$kind-$$"
mkdir -p "$work" && chmod 700 "$work"
export CODEX_SECURITY_STATE_DIR="$work/state"

# The most tokens a scan may use, cached input included: about twice the most a scan of this
# fixture used when calibrated (2026-12-01: 1.17M full, 1.67M diff), so only a scan whose agents
# loop fails.
MAX_TOKENS=3500000

# The fixture: a web handler that passes a query parameter to a SQL query, then a commit that adds
# a route passing one to a shell. Written here, not committed as Python files, so that the scans of
# this repository (Semgrep, cynos's) do not report it.
fixture="$work/fixture"
mkdir -p "$fixture"
cat > "$fixture/app.py" <<'PY'
import sqlite3


def find_user(name):
    db = sqlite3.connect("app.db")
    return db.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
PY
server() {
  cat <<'PY'
import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from app import find_user


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/user":
            self.reply(200, json.dumps(find_user(query.get("name", [""])[0])))
PY
  # The diff's change: an export route that runs a shell command with the caller's name in it.
  if [ "${1:-}" = export ]; then
    cat <<'PY'
        elif url.path == "/export":
            name = query.get("name", ["report"])[0]
            subprocess.run(f"tar czf exports/{name}.tgz reports", shell=True)
            self.reply(200, "exported")
PY
  fi
  cat <<'PY'
        else:
            self.reply(404, "not found")

    def reply(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PY
}
commit() {
  git -C "$fixture" -c user.name=e2e -c user.email=e2e@example.invalid add .
  git -C "$fixture" -c user.name=e2e -c user.email=e2e@example.invalid commit -q -m "$1"
}
git -C "$fixture" init -q
server > "$fixture/server.py"
commit "users"
server export > "$fixture/server.py"
commit "export"

echo "== real $kind scan of the smoke fixture"
if [ "$kind" = full ]; then
  scope=()
  finding=CWE-89:app.py
else
  scope=(--diff HEAD~1)
  finding=CWE-78,CWE-77:server.py
fi
"${cli[@]}" scan "$fixture" ${scope[@]+"${scope[@]}"} --runtime native --headless --format json > "$work/scan.json" || true

echo "== the scan's workflow"
if [ -n "${CYNOS_BIN:-}" ]; then
  cynos="$(node -e 'console.log(require("node:path").dirname(require("node:fs").realpathSync(process.argv[1])))' "$CYNOS_BIN")"
else
  cynos="$root/packages/cli"
fi
node "$root/scripts/check-smoke-scan.mjs" "$work" --kind "$kind" --cynos "$cynos" \
  --finding "$finding" --max-tokens "$MAX_TOKENS"

# Every command that reads a finished scan, on the scan just run (check-scans.sh).
scan_id="$(node -p 'require(process.argv[1]).scanId' "$work/scan.json")"
bash "$root/scripts/check-scans.sh" "$work" "$scan_id" native real

echo "e2e smoke ($kind) passed; evidence in $work"
