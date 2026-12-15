#!/usr/bin/env bash
# Run the three-home + observer acceptance harness on THIS machine and print an
# evidence report with host facts. Attach the output when reporting a device run.
# Evidence only: it exercises the `mini` command line, not radios, phones, or a
# network. See docs/design/pilot-three-phone-journey.md.
set -euo pipefail
cd "$(dirname "$0")/.."
report="${MININET_ACCEPTANCE_REPORT:-$(mktemp -t mini-acceptance.XXXXXX.json)}"
# Cargo runs a test with the package directory as its working directory, so a
# relative path would be written under crates/mini-cli but read from here.
case "$report" in
  /*) ;;
  *) report="$(pwd)/$report" ;;
esac
export MININET_ACCEPTANCE_REPORT="$report"
echo "== host =="
echo "date_utc=$(date -u +%FT%TZ)"
echo "kernel=$(uname -srm)"
echo "cpus=$(nproc 2>/dev/null || echo unknown)"
echo "mem_kib=$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null || echo unknown)"
echo "commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
echo "== run =="
start=$(date +%s)
cargo test -p mini-cli --test pilot_acceptance -- --nocapture
echo "elapsed_secs=$(( $(date +%s) - start ))"
echo "== report ($report) =="
cat "$report"
