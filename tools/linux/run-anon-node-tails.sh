#!/usr/bin/env bash
# Launch mini-anon-node against the Tor that Tails (or any system) already runs.
#
# Usage:
#   run-anon-node-tails.sh check
#       Verify that the system Tor's SOCKS and control ports answer on loopback,
#       then authenticate and send the two read-only queries the node sends
#       (GETINFO version, GETINFO status/bootstrap-phase). Starts nothing and
#       creates no onion service. Exit 3 means the control port refused a query
#       with 510 (Tails: no matching onion-grater profile for this client).
#       onion-grater decides per client PROGRAM: this script asks as bash, not
#       as mini-anon-node, so on Tails neither a pass nor a refusal here proves
#       what the node itself will get. Only `run` does.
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

# Send one command on fd 3 and read its reply. Sets reply_code, reply_data (the
# first line's text) and stops at a bounded number of lines and seconds.
control_ask() { # $1 = command line without CRLF
  local line="" lines=0 deadline=$((SECONDS + 10))
  reply_code="" reply_data=""
  printf '%s\r\n' "$1" >&3 2>/dev/null || return 1
  while [ "$lines" -lt 32 ] && [ "$SECONDS" -lt "$deadline" ]; do
    IFS= read -r -t 5 -n 4096 line <&3 || return 1
    line="${line%$'\r'}"
    lines=$((lines + 1))
    [[ "$line" =~ ^[0-9]{3}[-\ ] ]] || return 1
    if [ "$lines" -eq 1 ]; then
      # Printable characters only: this text is echoed to a terminal.
      reply_data="${line:4}"
      reply_data="${reply_data//[^[:print:]]/}"
    fi
    if [ "${line:3:1}" = " " ]; then
      reply_code="${line:0:3}"
      return 0
    fi
  done
  return 1
}

# Authenticate the way the node does, then ask its two read-only questions.
# Runs in a subshell so the connection closes with it. 0 ok, 3 refused with 510,
# 1 anything else. Never prints the cookie.
control_check() (
  trap '' PIPE
  auth="AUTHENTICATE"
  if [ -n "${TOR_CONTROL_COOKIE:-}" ]; then
    hex="$(head -c 33 -- "$TOR_CONTROL_COOKIE" 2>/dev/null | od -An -v -tx1 | tr -d ' \n')" || hex=""
    if [ "${#hex}" -ne 64 ]; then
      echo "FAIL: TOR_CONTROL_COOKIE is not a readable 32-byte cookie file" >&2
      exit 1
    fi
    auth="AUTHENTICATE $hex"
  fi
  { exec 3<>"/dev/tcp/127.0.0.1/$control"; } 2>/dev/null || exit 1
  if ! control_ask "$auth"; then
    echo "FAIL: the control port gave no usable reply to AUTHENTICATE" >&2
    exit 1
  fi
  if [ "$reply_code" != 250 ]; then
    echo "FAIL: the control port refused AUTHENTICATE ($reply_code); does it need TOR_CONTROL_COOKIE?" >&2
    exit 1
  fi
  echo "ok:   control port accepted AUTHENTICATE (by itself this proves nothing on Tails)"
  for query in version status/bootstrap-phase; do
    if ! control_ask "GETINFO $query"; then
      echo "FAIL: the control port gave no usable reply to GETINFO $query" >&2
      exit 1
    fi
    if [ "$reply_code" = 510 ]; then
      echo "FAIL: the control port refused GETINFO $query with 510." >&2
      echo "      On Tails this means onion-grater has no profile allowing this client to" >&2
      echo "      ask. Tor itself may be fine. See docs/guides/tails-beta-testing.md, 4a." >&2
      exit 3
    fi
    if [ "$reply_code" != 250 ]; then
      echo "FAIL: the control port refused GETINFO $query ($reply_code)" >&2
      exit 1
    fi
    echo "ok:   $reply_data"
  done
  if ! [[ "$reply_data" =~ ^status/bootstrap-phase=.*\ PROGRESS=100(\ |$) ]]; then
    echo "FAIL: Tor has not finished connecting yet (bootstrap is not at 100)" >&2
    exit 1
  fi
  echo "note: creating the onion service (ADD_ONION) was not tried; only \`run\` does that"
)

check_ports() {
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
    check_ports
    control_check
    ;;
  run)
    shift
    : "${MININET_NETWORK_ID:?set MININET_NETWORK_ID to 64 hex chars (shared by your cohort)}"
    [ -x "$node" ] || { echo "mini-anon-node not found or not executable: $node" >&2; exit 2; }
    check_ports
    # Only a warning: this asks as bash, and a filtering control port may answer
    # the node differently. The node asks the same questions itself and stops if
    # it is refused.
    control_check || echo "warning: the control-port check above failed; the node will ask for itself and stop if refused" >&2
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
    sed -n '2,37p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
