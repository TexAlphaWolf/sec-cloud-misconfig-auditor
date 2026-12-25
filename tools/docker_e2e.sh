#!/usr/bin/env bash
# End to end inside the image: the demo project and the trap set scanned in every format, exit codes, the rule
# list, and the image's own Dockerfile (read-only root, no capabilities, no network).
# Usage: tools/docker_e2e.sh [image]
set -euo pipefail
image="${1:-iacaudit}"
here="$(cd "$(dirname "$0")/.." && pwd)"
vol="iacaudit-e2e-$$"
secure=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none)
run() { docker run --rm "${secure[@]}" -v "$vol:/work" -v "$here/bench:/bench:ro" "$image" "$@"; }
code() { set +e; run "$@" >/tmp/iacaudit-e2e.out 2>&1; local c=$?; set -e; echo "$c"; }
expect() { grep -qF -- "$2" <<<"$1" || { echo "expected '$2' in: $1"; exit 1; }; }
cleanup() { docker volume rm -f "$vol" >/dev/null 2>&1 || true; }
trap cleanup EXIT

[ "$(docker run --rm --entrypoint id "$image" -u)" != "0" ] || { echo "the image runs as root"; exit 1; }
docker volume create "$vol" >/dev/null
docker run --rm --user 0 -v "$vol:/work" --entrypoint chown "$image" 10001 /work

run demo /work/demo >/dev/null
[ "$(code scan /work/demo)" = 1 ] || { echo "a scan with findings must exit 1"; exit 1; }
expect "$(cat /tmp/iacaudit-e2e.out)" "26 findings (4 critical, 8 high, 5 medium, 9 low), 1 suppressed"
[ "$(code scan /work/demo --fail-on none)" = 0 ]
[ "$(code scan /work/demo --only AWS031)" = 0 ] || { echo "a suppressed finding must not fail the scan"; exit 1; }
[ "$(code scan /work/missing)" = 2 ]
for fmt in json sarif markdown; do
  [ "$(code scan /work/demo -f "$fmt" -o "/work/report.$fmt")" = 1 ]
done
expect "$(run --version 2>&1 || true)" "iacaudit "
check='import json; s = json.load(open("/work/report.sarif")); r = s["runs"][0]; assert s["version"] == "2.1.0"; assert len(r["tool"]["driver"]["rules"]) == 59; assert len(r["results"]) == 27; assert sum(1 for x in r["results"] if "suppressions" in x) == 1; j = json.load(open("/work/report.json")); assert j["summary"]["findings"] == 26; print("reports ok")'
docker run --rm "${secure[@]}" -v "$vol:/work" --entrypoint python "$image" -c "$check"

docker run --rm "${secure[@]}" -v "$vol:/work" -v "$here/bench:/bench:ro" --entrypoint python "$image" /bench/prepare_trap.py /bench/trap /work/trap
[ "$(code scan /work/trap -f json -o /work/trap.json)" = 1 ]
check='import json; e = json.load(open("/work/trap/expected.json"))["cases"]; j = json.load(open("/work/trap.json")); assert j["errors"] == []; assert j["summary"]["findings"] == sum(len(c["expected"]) for c in e.values()), j["summary"]; print("trap ok:", len(e), "cases")'
docker run --rm "${secure[@]}" -v "$vol:/work" --entrypoint python "$image" -c "$check"

[ "$(run rules | wc -l)" = 59 ] || { echo "expected 59 rules"; exit 1; }
docker run --rm "${secure[@]}" -v "$here/Dockerfile:/src/Dockerfile:ro" "$image" scan /src
echo "docker e2e ok"
