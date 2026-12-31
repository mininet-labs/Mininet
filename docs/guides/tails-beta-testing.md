# Beta testing the anonymous node on Linux and Tails

Status: **beta test kit. Unaudited. No anonymity claim is made by this
document or by the software.** The purpose of running on Tails is to *find out*
whether the design holds up on a system built for anonymity, by people trying
to break it, not to assert that it does.

This covers `mini-anon-node` (the anonymous public node) and `mini-anon-owner`
(the offline persona-root tool). It does not cover `mininet-desktop` or the
`mini` CLI except through the explicit proxy option in section 4b; the
desktop client does not use `mini-anon`. Do not use anything else over Tor and
expect the anonymous-only guarantees below.

## 1. What is built and what is not

Built and tested **without a live Tor** (a fake SOCKS listener and a fake Tor
control port stand in; `crates/mini-anon/tests/node_binary.rs`):

- The node starts **offline** and touches no network until `--enable-anonymous`.
- With `--external-tor` it spawns nothing, trusts no Tor binary, waits for the
  system Tor's SOCKS port, optionally waits for Tor to report `PROGRESS=100`,
  and asks the control port for **one ephemeral v3 onion service** that
  forwards to the node's loopback listener. The service is created with
  `DiscardPK` and without `Detach`: Tor never returns the key, and the service
  disappears when the node's control connection closes.
- The node accepts only loopback control and SOCKS addresses, sends only four
  fixed request types to the control port (`AUTHENTICATE`, `GETINFO
  status/bootstrap-phase`, `GETINFO version`, `ADD_ONION`), and **stops itself
  if the control connection dies**.
- Reads go out only through the SOCKS port, with the onion name sent as a
  domain name (no local DNS lookup) and a random per-connection isolation
  token. There is no direct, LAN or UPnP path in `mini-anon`; a test fails the
  build if a socket constructor appears outside the two reviewed modules.
- Persona keys are split: the offline tool holds the persona **root**; the
  node holds only a **publisher** device key (and only with `--signer`).

**Not built / not verified (these are the things to test):**

- Not run against a real Tails, a real system Tor, or the real Tor network by
  anyone yet. Every Tails-specific statement below is an **assumption to
  verify** on your Tails version.
- The node's own onion address is **ephemeral**: each run is a new address.
  Readers holding an old locator cannot find the new address by themselves;
  you must hand them the new locator file (see 5). A stable-address mode would
  mean storing a Tor-generated onion key on disk and is deliberately not built.
- Key files are **plaintext seeds in owner-only directories**, not a vault.
- Traffic-analysis, timing, guard-selection and Tails-wide leak behaviour are
  untested. Tor Browser fingerprinting is out of scope here.
- No audit. See `docs/gates/REAL_VALUE_RELEASE_CHECKLIST.md`.

## 2. Prerequisites

- A Linux machine to **build** (not Tails): `tools/linux/build-anon-beta-bundle.sh`
  produces `dist/mininet-anon-beta-<sha>.tar.gz` and a `.sha256`.
- Verify the tarball digest against a second source (a different machine, or
  the digest the build host prints) **before** copying it to Tails. The bundle
  is unsigned; this packaging is not a reproducible-build proof.
- Tails with a persistent volume if you want state to survive a reboot
  (assumption: `~/Persistent` exists; the launcher uses it when present).
- Tor Browser (shipped with Tails) to use the node's loopback web page.

## 3. One-time setup (persona)

On an **offline** machine you trust (not the Tails box that will host):

```
./mini-anon-owner create --root cold/root.secret --signer hot/signer.secret
```

`root.secret` is the persona root: keep it off the hosting machine. Copy only
`hot/signer.secret` to the hosting machine. If the host is lost, run
`mini-anon-owner replace-publisher` offline and install the new signer file.

Pick a **network id** shared by your tester cohort (64 hex chars), for example:

```
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo
```

## 4. Run on Tails

Assumptions to verify on your Tails version: Tor listens for SOCKS on
`127.0.0.1:9050`, and a control port that permits creating onion services is
reachable on `127.0.0.1:9051` (Tails ships a filtering control port for
applications, see 4a; if yours needs a cookie, set `TOR_CONTROL_COOKIE`). Tails'
firewall should block anything not routed through Tor, which is exactly why the
node does not start its own Tor.

```
tar xzf mininet-anon-beta-*.tar.gz && cd mininet-anon-beta-*/   # trailing slash: the directory, not the tarball
sha256sum -c SHA256SUMS
./run-anon-node-tails.sh check            # loopback ports, then two read-only questions to Tor
export MININET_NETWORK_ID=<your 64 hex>
./run-anon-node-tails.sh run \
    --signer /path/to/signer.secret \
    --post "hello from tails" \
    --write-locator ~/Persistent/locator.bin
```

The node prints a single-use `launch:` URL (loopback). Open it in Tor Browser.
It also prints `persona:` and `post:` links and the path of the signed locator.
Press **Stop node** in the page (or Ctrl-C) to stop; the control connection
closes and Tor removes the onion service.

If a port does not answer, `run` stops there: fix Tor first. If only the
control-port questions fail, `run` warns and starts the node, which asks the same
questions itself and stops if it is refused (see 4a for why the two can differ).

## 4a. If the control port answers `510`

We expect this on a stock Tails; nobody has tried it yet. Tails puts a filter,
onion-grater, in front of Tor's control port. A program without a matching
profile can connect and gets `250 OK` to `AUTHENTICATE`, but its other commands
are refused with `510`. An open port and a successful login therefore show
nothing, so `check` also sends the two read-only questions the node sends
(`GETINFO version` and `GETINFO status/bootstrap-phase`). It exits with status 3
on a `510`. It does not try `ADD_ONION`, because that changes something.

Read the result with one limit in mind. onion-grater decides per **program**, and
`check` asks as `bash`, not as `mini-anon-node`. So on Tails:

- a `510` from `check` says the filter is active, not that the node is refused;
- a pass does not say that the node will be allowed;
- only `run` shows what the node gets. If it is refused, it reports that Tor
  refused a query and stops. It does not fall back to anything.

`onion-grater-mini-anon-node.yml.example` in this bundle (in the repository:
`tools/linux/`) is a draft of the profile the node would need: the two questions
above and one temporary onion service on port 80 to this machine. It is
**untested on real Tails**, its format has not been compared with a Tails
release, and nothing here installs it. A profile changes a security filter for
the whole system, so read it and compare it with the profiles your Tails ships
before you decide. Please report what you find, also if the answer is that it
does not work.

## 4b. The `mini` CLI through the system Tor (beta, unaudited)

The `mini` binary is **not in the Tails bundle yet**: build it
(`cargo build --release -p mini-cli`) and verify and copy it the same way as the
bundle. By default it dials directly, which Tails blocks. To reach a peer, name
the system Tor's SOCKS port explicitly (loopback only; anything else is
refused), or export `MININET_ANON_SOCKS=127.0.0.1:9050`:

```
mini --anon-socks 127.0.0.1:9050 sync connect <peer-onion>.onion:4455
mini --anon-socks 127.0.0.1:9050 remote add friend <peer-onion>.onion:4455
mini --anon-socks 127.0.0.1:9050 remote sync friend
```

In this mode there is **no fallback**: if the proxy is down, refuses, or does
not answer within 60 seconds (`MININET_ANON_DIAL_TIMEOUT_SECS` changes it) the
command fails and nothing is dialed directly. The onion name goes to Tor as a
name; this machine never resolves it. A non-loopback listener is refused in this
mode, and a `.onion` peer without the option is refused rather than looked up.

To receive, publish one ephemeral onion service through the control port (same
filtered port as section 4; add `--tor-cookie FILE` if yours needs one):

```
mini sync listen --onion --tor-control 127.0.0.1:9051 [--onion-port 4455] [--repeat N]
```

It requires Tor to report 100% bootstrapped, prints
`onion service: <name>.onion:<port>` before waiting, and the service is gone when
the command exits. Give that locator to the other tester. Peers reaching you
through it all look like 127.0.0.1 to the admission gate.

Encrypted piece swarm (D-0720, unaudited). The publisher runs
`mini swarm publish FILE --out DIR --data 3 --parity 2` (offline), gives each of
five hosts one `DIR/host-N` directory, and gives the reader the manifest id and,
over a different channel, the capability string. Each host runs
`mini swarm host --dir host-N --onion --tor-control 127.0.0.1:9051` and reports
its locator. The reader saves the capability in a file and runs
`mini --anon-socks 127.0.0.1:9050 swarm fetch --manifest ID --capability-file cap --peer <a>.onion:4455 ... --out file`.
Every piece is its own SOCKS connection. Hosts see piece ids, sizes and timing,
never the key. Without `--anon-socks` the fetch refuses to run. No real Tor run
has been done by us.

Check a signed contact file before importing it, and print a persona link:

```
./mini-anon-owner verify-contact --file contact.bin --network-id <64 hex>
./mini-anon-owner link --persona <did>
```

This keeps no rollback pins; importing with `--contact` does. Limits: Tor is not
audited here, the proxy and control port are trusted, timing and volume are
visible, and your peer still sees your identity root. **This is not an anonymity
claim.** Record what you saw; a real Tails run is exactly the evidence missing.

## 5. Two-machine test (publisher and reader)

1. Machine A (publisher) runs step 4 and copies `locator.bin` to machine B by a
   channel you consider acceptable for the test (USB stick is fine; the
   locator is public and signed, but it reveals which onion you run).
2. Machine B (reader) runs the same launcher with the same
   `MININET_NETWORK_ID` and `--contact locator.bin` (or drops the file into a
   directory passed as `--inbox DIR`), with no `--signer`. Reading requires the
   anonymous-only profile, which `--enable-anonymous` sets, so the reader's
   node also creates its own (unpublished, ephemeral) onion service; that is
   how the node is built today.
3. In B's page open A's `mininet://…` post link. The first read may take a
   while: a new onion service needs time to publish its descriptor. Retry for
   several minutes before calling it a failure.
4. Restart A. Its onion address changes: B's old locator no longer reaches it.
   Hand B the new locator. **Record how annoying this is**; it informs whether
   a stable-address mode is worth its on-disk key.

## 6. What to try to break (and record)

For each, record Tails version, Tor Browser version, bundle git sha, whether it
held, and a plain description. Do not record real names, locations, or
anything you would not want public.

- **Egress**: while the node runs (and again while you read, post, withdraw and
  stop it), run `python3 egress_check.py $(pgrep -f mini-anon-node)`. It lists
  every network socket the process holds and exits non-zero if any is not
  loopback: a listener on a non-loopback address, a connection (or connection
  attempt) to a non-loopback peer, or a UDP socket that is not loopback-only.
  It is a point-in-time snapshot of `/proc`, not a packet capture: it cannot
  see a socket that opens and closes between runs and it does not replace
  Tails' own firewall. Any problem it prints is a bug worth reporting.
- **Offline really is offline**: start without `--enable-anonymous`; expect no
  sockets at all beyond loopback listeners.
- **Fail closed**: stop Tor (or disconnect Tails from the network) while the
  node runs. Expect the node to stop itself within seconds, not report a
  working profile.
- **Control-port death**: restart Tor. Expect the node to stop (the onion
  service died with the control connection) rather than keep running.
- **Wrong network id**: a reader with a different id must refuse the locator.
- **Replay/rollback**: give the reader an older locator after a newer one;
  expect it to be refused.
- **Withdrawal**: `mini-anon-owner withdraw --state-dir DIR --object ID` while
  the node runs; expect the object to stop being served without a restart.
- **Hostile reader**: make many requests, send oversize frames; expect bounded
  behaviour, no crash, no identifying data in replies.
- **Amnesia**: reboot Tails without persistence; expect no state, no keys left
  outside the persistent directory you chose.

## 7. Diagnostics (beta builds only, opt-in, local)

The beta bundle is built with diagnostics available; **a production build
contains no log writer at all** (a CI check fails if a default build could).
Nothing is written unless you pass `--diagnostics-dir DIR`, e.g. on Tails:

```
./run-anon-node-tails.sh run --diagnostics-dir ~/Persistent/mininet-diag ...
```

What is recorded is a **closed vocabulary** of coarse events: node started
(offline or anonymous), which Tor backend, Tor bootstrap in tenths, onion
service created, locator issued or renewed, the outcome *class* of each public
read (served / not available / bad request / unavailable), withdrawals applied
(bucketed 0, 1, 2-9, 10+), Tor lost (process exit or control-connection loss),
node stopped (owner or failure), and a coarse error class. It **cannot**
contain addresses, onion names, personas, links, object ids, post text, IPs,
paths or error strings, because the event type has nowhere to put them. Times
are seconds since that run started, not wall-clock. One file per run, 256 KiB
cap, at most 8 runs kept, files older than 7 days deleted at the next start,
owner-only permissions.

```
./mini-anon-node --print-diagnostics ~/Persistent/mininet-diag   # read it before sharing
./mini-anon-node --clear-diagnostics ~/Persistent/mininet-diag   # delete it
```

The `mini` CLI, when built with `--features beta-diagnostics` and given
`MININET_BETA_DIAGNOSTICS_DIR`, adds two more event kinds in the same closed
vocabulary: `sync_connect route=direct|via_proxy outcome=connected|refused|
timeout|failed` and `storage_guard before=... after=...` (ok, low, critical).
It records no peer, address, onion name, port or path.

Event counts and timing still say something about what a machine did, which is
why this is beta-only and opt-in. Share a report only if you choose to. On
Tails, keep the directory in the persistent volume only if you want it to
survive a reboot; otherwise use a path in the amnesic filesystem and it is gone
at shutdown.

### Delivery and wallet diagnostics, and the offline self-test

Beyond the node, a beta build of the app service
(`cargo build -p mini-app-service --features beta-diagnostics`) records
delivery outcomes (send or receive: delivered, rejected, unavailable,
interrupted) and beta-wallet commits (which operation, succeeded or not) in the
same closed vocabulary, only when `MININET_BETA_DIAGNOSTICS_DIR` is set. No
peer, object, account, amount or error text is recorded. A production build
ignores the variable.

`mini selftest anonymity` runs three offline checks (onion-address round trip,
typo refusal, diagnostics vocabulary). It starts no Tor and no node; a pass is
not evidence of anonymity, only that the offline pieces are intact.

## 8. Reporting

Use a public issue only for findings that do not endanger anyone. A finding
that could unmask a user or break the node should go through the private
channel in `SECURITY.md`. Negative results (it held) are as useful as failures:
please report them.
