# Beta test surface — what you can run, and what you cannot

This page is for beta testers. It says plainly which parts of Mininet you can
run today, how, and which parts exist only as library code that nothing you can
launch reaches. It makes **no** security, anonymity, audit or real-value claim.
Real-value use is **NO-GO** until the external cryptography audit gates are
discharged (D-0037, D-0047). Everything here is for test value only.

Source for the reachability facts: `docs/BETA_INTEGRATION_AUDIT.md` (a dependency
and grep review, not a proof that every path works end to end) plus the work
merged since. When this page and a decision-log entry disagree, the decision log
wins; tell us.

## 1. Things you can run

| Area | How you run it | Platform | Notes |
|---|---|---|---|
| Desktop client: identity, posts, messages, communities, library | `docs/BETA_TESTING.md` | Windows 11 | Not anonymous: peers see your IP. |
| Identity, KELs, pairwise pseudonyms | `mini identity ...`, `mini kel ...` | Linux, Windows | |
| Forge: repo, proposal, review, governed merge, release, build, provenance, installer | `mini repo/pr/release/build/provenance/installer ...` | Linux (installer activation is Unix-only) | Strongest end-to-end coverage in the repository. |
| BETA wallet, grants, claims (test value) | `mini beta ...`, desktop wallet panel | Linux, Windows | The one money-shaped path. Direct TCP, not anonymous. |
| Anonymous public node (onion service, local browser UI) | `docs/guides/tails-beta-testing.md` | Linux, Tails | Uses the system Tor. **No anonymity is claimed**; it has had no live Tor test by us. |
| Beta diagnostics (opt-in, local, closed vocabulary) | `--diagnostics-dir`, `MININET_BETA_DIAGNOSTICS_DIR` | beta builds only | A production build keeps no logs. |
| Egress check | `tools/linux/egress_check.py PID` | Linux | A point-in-time snapshot, not a packet capture. |
| Offline self-test | `mini selftest`, `mini selftest anonymity` | Linux, Windows | A pass says the offline pieces are intact, nothing about a network. |
| Chain follower (D-0600) | `mini-chain-node follow\|status\|serve` | Linux | Follower only, not a validator. Pinned validator set. Do not expose `serve` to untrusted networks. |
| V3 test wallet (D-0620) | `mini v3 ...` (runs `mini-v3-wallet`) | Linux | Simulated local ledger, claims move as files, no chain or settlement. |
| Personhood evidence and standing (D-0640) | `mini vouch ...`, `mini standing ...` | Linux, desktop votes | **Identity-root standing, not verified personhood.** |
| Local search (D-0660) | `mini search ...` | Linux | Over `mini intake` material only; no crawler. A peer query needs two explicit acknowledgement flags. |
| Witness and KEL freshness (D-0680) | `mini witness ...`, `mini kel freshness` | Linux | No daemon; witness keys are pinned by hand. |
| Encrypted piece swarm (D-0720) | `mini swarm publish/host/fetch ...` | Linux | Encrypt, split into k-of-n pieces, spread over hosts, fetch piece by piece (own connection each; with `--anon-socks`, own SOCKS5 isolation token). Peers are given by hand; tested against fake proxies only. **No anonymity is claimed.** |
| Node appliance | `deploy/` (Debian server profile) | Debian | Not a Tails or desktop profile. |

## 2. Things you cannot test (library code only, or missing)

Nothing a tester can launch reaches these. They have unit and library tests, and
some are described as "shipped" in the status document because the library
exists. Treat "shipped" there as "library written", not "usable".

- **A real validator or live consensus network.** There is a follower; there is
  no validator node, no block production, no key custody, no live network.
- **Settlement on the V3 path.** Intents stay `Submitted`; nothing reaches
  `Settled`. The fee registry cannot run on a live network (D-0574).
- **Airdrop, treasury, bounty, attest, engagement, provider.** Library and
  `mini-value-selftest` only.
- **Verified personhood and Sybil resistance.** Unsolved (roadmap #18). Standing
  counts identity roots.
- **Proof-of-replication, erasure repair and storage fraud checks on the path
  you run.** The seeding commands you can run do not use them.
- **Search beyond your own intake material:** crawling, ranking over the web,
  federation discovery, private retrieval. A peer you query sees the whole query
  text, and the peer is not authenticated yet.
- **Wiring `mini-update` into the install path**; forced updates do not exist by
  design.
- **Anything over BLE or on a phone,** except what the Android shell shows. It
  builds in CI and has **not** been verified on physical devices.
- **Anonymous routing of `mini` traffic** is not available unless a build and
  release note says so; direct commands reveal your IP address.
- **A Linux or Tails desktop client.** The desktop client is Windows-first.

## 3. If something here surprises you

- A command exists but a doc says it does nothing: report the doc.
- A doc says it works and it does not: report that, with the exact command.
- Anything that could unmask a person or break a node: use the private channel in
  `SECURITY.md`, not a public issue.

Negative results (it held) are as useful as failures. Please report them.
