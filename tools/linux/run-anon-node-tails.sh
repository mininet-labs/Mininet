#!/usr/bin/env bash
# Launch mini-anon-node against the Tor that Tails (or any system) already runs.
#
# Usage:
#   run-anon-node-tails.sh check
#       Only verify that the system Tor's SOCKS and control ports answer on
#       loopback. Starts nothing.
#   run-anon-node-tails.sh run [extra mini-anon-node options...]
#       Start the node with --external-tor --enable-anonymous --require-bootstrap.
#   run-anon-node-tails.sh journeys [mininet-journey options...]
#       Start the local identity-journey service (D-0790) and print its
#       single-use loopback link. This is a DIFFERENT profile from `run`: it
#       signs with your identity root and is NOT anonymous; offline file
#       Import/Export only (no Tor, no relay). Verified only on ordinary
#       Linux over loopback HTTP; NOT verified on Tails or in a real browser.
#
# Environment (all optional):
#   MININET_STATE_DIR   node state; default ~/Persistent/mininet-anon on Tails
#                       if that directory exists, otherwise ~/.mininet-anon.
#   MININET_NETWORK_ID  64 hex chars shared by every tester in a cohort
#                       (required for `run`).
#   TOR_SOCKS_PORT      default 9050.
#   TOR_CONTROL_PORT    default 9051.
#   TOR_CONTROL_COOKIE  path to a Tor control cookie, if the control port needs one.
#   MININET_JOURNEY_HOME  state of the journeys mode; default ~/Persistent/mininet-journey
#                       if ~/Persistent exists, otherwise ~/.mininet-journey.
#   MININET_JOURNEY_BIN path to mininet-journey; default next to this script.
#
# What this does NOT do: it does not start or configure Tor, it does not prove
# the Tor it reaches is the one that owns your network, and it makes no
# anonymity claim. See docs/guides/tails-beta-testing.md.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
node="${MININET_NODE_BIN:-$here/mini-anon-node}"
socks="${TOR_SOCKS_PORT:-9050}"
control="${TOR_CONTROL_PORT:-9051}"

if [ -n "${MININET_STATE_DIR:-}" ]; then
  state="$MININET_STATE_DIR"
elif [ -d "$HOME/Persistent" ]; then
  state="$HOME/Persistent/mininet-anon"
else
  state="$HOME/.mininet-anon"
fi

probe() { # loopback-only TCP probe using bash's /dev/tcp
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

check() {
  local ok=0
  if probe "$socks"; then
    echo "ok:   SOCKS port $socks answers on 127.0.0.1"
  else
    echo "FAIL: nothing answers on 127.0.0.1:$socks (is Tor running / connected?)" >&2
    ok=1
  fi
  if probe "$control"; then
    echo "ok:   control port $control answers on 127.0.0.1"
  else
    echo "FAIL: nothing answers on 127.0.0.1:$control (hosting needs it)" >&2
    ok=1
  fi
  return "$ok"
}

case "${1:-}" in
  check)
    check
    ;;
  run)
    shift
    : "${MININET_NETWORK_ID:?set MININET_NETWORK_ID to 64 hex chars (shared by your cohort)}"
    [ -x "$node" ] || { echo "mini-anon-node not found or not executable: $node" >&2; exit 2; }
    check
    umask 077
    mkdir -p "$state"
    args=(--state-dir "$state" --external-tor
          --socks-port "$socks" --tor-control-port "$control"
          --network-id "$MININET_NETWORK_ID"
          --service-port 0 --ui-port 0
          --enable-anonymous --require-bootstrap)
    if [ -n "${TOR_CONTROL_COOKIE:-}" ]; then
      args+=(--tor-control-cookie "$TOR_CONTROL_COOKIE")
    fi
    echo "state dir: $state"
    echo "Open the printed launch URL in Tor Browser (loopback). It is single-use."
    exec "$node" "${args[@]}" "$@"
    ;;
  journeys)
    shift
    journey="${MININET_JOURNEY_BIN:-$here/mininet-journey}"
    [ -x "$journey" ] || { echo "mininet-journey not found or not executable: $journey" >&2; exit 2; }
    if [ -z "${MININET_JOURNEY_HOME:-}" ]; then
      if [ -d "$HOME/Persistent" ]; then
        MININET_JOURNEY_HOME="$HOME/Persistent/mininet-journey"
      else
        MININET_JOURNEY_HOME="$HOME/.mininet-journey"
      fi
    fi
    export MININET_JOURNEY_HOME
    umask 077
    echo "Identity journeys: identity root, NOT anonymous, offline Import/Export only."
    echo "journey home: $MININET_JOURNEY_HOME"
    exec "$journey" "$@"
    ;;
  *)
    sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
