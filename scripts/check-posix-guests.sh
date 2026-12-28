#!/usr/bin/env bash
set -euo pipefail

mode=${1:-parallel}
case "$mode" in serial|parallel) ;; *) echo "Expected serial or parallel" >&2; exit 2 ;; esac
pids=()
result=0

check_guest() {
  local suite=$1 start=$SECONDS status=0
  shift
  node "$@" || status=$?
  echo "POSIX guest $suite exit=$status elapsed=$((SECONDS-start))s"
  return "$status"
}

schedule() {
  if [[ "$mode" == serial ]]; then
    check_guest "$@" || result=1
  else
    check_guest "$@" &
    pids+=("$!")
  fi
}

native=target/release/autoreview
schedule v0.9.1 scripts/check-handoff.mjs target/qualification-reference/skills/autoreview/scripts/autoreview "$native"
schedule v0.12.0 scripts/check-handoff.mjs target/qualification-current/skills/autoreview/scripts/autoreview "$native"
schedule guest-cli scripts/check-guest-cli.mjs "$native"

if [[ "$mode" == parallel ]]; then
  for pid in "${pids[@]}"; do wait "$pid" || result=1; done
fi
exit "$result"
