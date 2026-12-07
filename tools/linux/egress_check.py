#!/usr/bin/env python3
"""Check that a running process opens only loopback network sockets.

Usage:  egress_check.py PID [PID ...]     (Linux only; reads /proc, needs no root for your own processes)

For each PID it maps the process's socket inodes (from /proc/PID/fd) to the kernel's TCP and UDP
tables and reports every socket. It exits 1 if any process has:
  * a TCP socket LISTENING on a non-loopback address,
  * a TCP connection to a non-loopback remote address (including a connection in progress),
  * any UDP socket not bound to loopback with no remote peer, or talking to a non-loopback peer.

This is a point-in-time check of what the process holds open when you run it. It is not a packet
capture, it cannot see a socket that opens and closes between runs, and it does not replace the OS
firewall that Tails provides. A pass means "nothing non-loopback was open right now", not
"nothing ever left the machine". Use it repeatedly while exercising the node, and alongside the
runbook's other checks (docs/guides/tails-beta-testing.md).
"""
import os
import sys

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def decode_addr(hexaddr: str):
    """Decode a /proc/net address like '0100007F:1F90' -> ('127.0.0.1', 8080)."""
    host, _, port = hexaddr.partition(":")
    raw = bytes.fromhex(host)
    if len(raw) == 4:
        ip = ".".join(str(b) for b in raw[::-1])
    elif len(raw) == 16:
        # /proc stores IPv6 as four 32-bit words, each in host (little-endian) byte order.
        ip = _ipv6(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    else:
        raise ValueError(f"unexpected address length in {hexaddr!r}")
    return ip, int(port, 16)


def _ipv6(b: bytes) -> str:
    groups = [b[i:i + 2].hex() for i in range(0, 16, 2)]
    return ":".join(groups)


def is_loopback(ip: str) -> bool:
    if ip.startswith("127."):
        return True
    if ip in ("::1", "0000:0000:0000:0000:0000:0000:0000:0001"):
        return True
    # IPv4-mapped IPv6 loopback ::ffff:127.x.x.x
    if ip.startswith("0000:0000:0000:0000:0000:ffff:"):
        tail = ip.split(":")[-2:]
        first = int(tail[0], 16) >> 8
        return first == 127
    return False


def is_unspecified(ip: str) -> bool:
    return ip in ("0.0.0.0",) or set(ip.replace(":", "")) == {"0"}


def parse_table(text: str, proto: str):
    """Yield (proto, local, remote, state, inode) for each row of a /proc/net table."""
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10:
            continue
        try:
            local = decode_addr(cols[1])
            remote = decode_addr(cols[2])
        except ValueError:
            continue
        yield proto, local, remote, cols[3].upper(), cols[9]


def classify(proto, local, remote, state):
    """Return a list of problems (empty if this socket is acceptable)."""
    problems = []
    lip, lport = local
    rip, rport = remote
    if proto.startswith("tcp"):
        if state == "0A":  # LISTEN
            if not is_loopback(lip):
                problems.append(f"TCP listening on non-loopback {lip}:{lport}")
        elif not is_loopback(rip) and not is_unspecified(rip):
            problems.append(
                f"TCP {TCP_STATES.get(state, state)} to non-loopback {rip}:{rport}"
            )
    else:  # udp
        if not is_loopback(lip):
            problems.append(f"UDP socket bound to non-loopback {lip}:{lport}")
        if not is_unspecified(rip) and not is_loopback(rip):
            problems.append(f"UDP socket talking to non-loopback {rip}:{rport}")
    return problems


def process_inodes(pid: int):
    inodes = set()
    fd_dir = f"/proc/{pid}/fd"
    for name in os.listdir(fd_dir):
        try:
            target = os.readlink(os.path.join(fd_dir, name))
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[len("socket:["):-1])
    return inodes


def check_pid(pid: int):
    inodes = process_inodes(pid)
    rows, problems = [], []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        path = f"/proc/{pid}/net/{proto}"
        try:
            with open(path, encoding="ascii") as f:
                text = f.read()
        except OSError:
            continue
        for p, local, remote, state, inode in parse_table(text, proto):
            if inode not in inodes:
                continue
            rows.append((p, local, remote, state))
            problems += classify(p, local, remote, state)
    return rows, problems


def main(argv):
    if not argv or any(not a.isdigit() for a in argv):
        print(__doc__.strip().split("\n")[0], file=sys.stderr)
        print("usage: egress_check.py PID [PID ...]", file=sys.stderr)
        return 2
    failed = False
    for arg in argv:
        pid = int(arg)
        try:
            rows, problems = check_pid(pid)
        except (FileNotFoundError, PermissionError) as e:
            print(f"pid {pid}: cannot inspect ({e.__class__.__name__}); is it running and yours?")
            return 2
        print(f"pid {pid}: {len(rows)} network socket(s)")
        for proto, (lip, lport), (rip, rport), state in rows:
            label = TCP_STATES.get(state, state) if proto.startswith("tcp") else "-"
            print(f"  {proto:<4} {lip}:{lport} -> {rip}:{rport} {label}")
        for p in problems:
            print(f"  PROBLEM: {p}")
        failed = failed or bool(problems)
    print("FAIL: non-loopback network activity found" if failed else "ok: loopback only (at this instant)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
