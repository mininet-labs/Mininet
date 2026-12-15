# Beta integration audit: what a tester can actually reach

**Snapshot:** `origin/main` at `7dc4a07` (after PR #454), 2026-12-07. This is a review of every
pull request in the repository (298: 281 merged, 14 closed unmerged, 3 open), grouped by
feature area, against the code and the project's own status text. It makes no security,
anonymity or audit claim and does not change any code.

## 1. Method and limits

For each area I asked: (a) is the crate in the dependency closure of a crate that builds a
binary (`cargo metadata --no-deps`, normal dependencies only); (b) does a CLI subcommand, UI
path or FFI function call it (grep of `crates/mini-cli`, `mini-desktop`, `mini-ffi`,
`mini-app-service`); (c) does a test drive it through that surface; and (d) do the decision
log and `docs/STATUS.md` say what the code does.

Binary targets in the tree: `mini` (`crates/mini-cli`), `mininet-desktop` (`crates/mini-desktop`),
`mininet-app-service` (`crates/mini-app-service`), `mininet-setup` (`crates/mini-setup`),
`mini-anon-node` and `mini-anon-owner` (`crates/mini-anon/src/bin`),
`mini-build-runner-wasmtime`, `mini-extract-host`, `mini-value-selftest`, `mini-econ-sim`, a
test fixture `fake_pt_fixture` in `mini-bridge`, and the UniFFI library `mini-ffi` that the
Android shell (`app/android`) loads.

Limits that matter when reading the tables:

- **Closure is not use.** `mini-cli` and `mini-desktop` link `mini-selftest`, which pulls in
  most of the library crates so the diagnostics can exercise them. Counting that edge, 31 of
  the 98 workspace crates are outside every binary's closure; ignoring it (the honest view of
  what a user can reach) 43 are. The table uses the second view.
- Reachability through a spawned process (the desktop starts `mininet-app-service`,
  `crates/mini-desktop/src/app_service.rs:185`) is invisible to `cargo metadata`; I traced that
  case only.
- Tests were located by reading file names and grepping; I did not run the suites. A cell
  saying "library tests" means I found tests in the crate but none that go through a binary
  surface. "Not traced" means I did not look.
- Decision numbers come from PR titles and the decision log. Coverage of Resident AI, the
  content mesh and search is shallower than the rest.

Crates in no binary's closure (excluding the diagnostics edge): `mini-airdrop`,
`mini-airdrop-treasury`, `mini-attest`, `mini-bootstrap`, `mini-bootstrap-state`, `mini-bounty`,
`mini-chain`, `mini-chain-observer`, `mini-claim-transport`, `mini-commons-policy`,
`mini-consensus`, `mini-contribution`, `mini-crawler`, `mini-crawler-fetch`, `mini-crdt`,
`mini-custody`, `mini-dtn`, `mini-engagement`, `mini-erasure`, `mini-execution`,
`mini-fee-policy`, `mini-lexical-index`, `mini-payment-intent`, `mini-porep`, `mini-pq-anchor`,
`mini-private-index`, `mini-private-payment`, `mini-provider`, `mini-publication-policy`,
`mini-query`, `mini-ranker`, `mini-replication-policy`, `mini-safety`, `mini-search-federation`,
`mini-search-federation-net`, `mini-selftest` (itself), `mini-shielded-verify`, `mini-spacetime`,
`mini-storage-fraud`, `mini-update`, `mini-web-extract`, `mini-web-types`,
`mini-witness-service`. `mini-anon` has no dependents but builds its own two binaries.
`mini-bridge` is a dev-dependency only (`crates/mini-transport-security/Cargo.toml`).

## 2. Feature areas

"Reachable from" means a surface a tester can run. Size is a rough estimate of the work to close
the stated gap (S under a day, M a few days, L a week or more).

| Area | PRs / D-numbers | Reachable from | E2E through that surface | Docs vs code | Gap to beta-usable | Size |
|---|---|---|---|---|---|---|
| Anonymous node (onion service, loopback UI, owner tool) | #444-#448; D-0567 to D-0571 | Only `mini-anon-node` / `mini-anon-owner`; no crate depends on `mini-anon`. | `crates/mini-anon/tests/node_binary.rs` (stand-in Tor script); real-Tor test is `#[ignore]` (`MININET_REAL_TOR_BIN`). | STATUS is candid ("No anonymity is claimed; unaudited"). Its test counts are stale (79 and 74 quoted; 197 `#[test]` now) and the D-0569 section still lists "a wired node binary" under *Not done*, superseded by D-0570. STATUS calls #448 a draft; it merged. | Spawns its own pinned `tor` (`TorConfig`, `crates/mini-anon/src/tor.rs`: binary plus digest, no system-Tor or external-SOCKS mode). Posts are `--post` text, not store objects. Keys are plaintext files. No packaging. | M |
| V3 private payment: claims, validator, fees, intents, transport | #305, #307, #308, #312, #313, #365, #372, #428, #430, #431, #440, #452-#454, #457; D-0447 to D-0451, D-0455 to D-0458, D-0549, D-0573 to D-0575, D-0577 | None. `mini-private-payment`, `mini-shielded-verify`, `mini-execution`, `mini-fee-policy`, `mini-payment-intent`, `mini-claim-transport` are outside every binary's closure; `mini-value` and `mini-treasury` are reached only from `mini-value-selftest`. | Library tests only, e.g. `crates/mini-shielded-verify/tests/canonical_chain_v3.rs`, `mini-payment-intent/tests/lifecycle.rs`, `mini-claim-transport/tests/transport.rs`. The only user-reachable "claim" is the BETA one (`mini beta claim`), a different system. | STATUS D-0573 to D-0575 state plainly what is not built and are consistent with the code. | The whole spend path has no wallet, node or CLI. Fee registry cannot run on a live network (STATUS says so). | L |
| Chain, consensus, Day-0 MINI kernel | #1, #114, #116, #119, #120, #124, #130, #271-#274, #289, #300, #316, #319, #326, #330, #331, #332; D-0200 to D-0207, D-0442, D-0443, D-0460 to D-0463, D-0469, D-0472 | `mini-settlement` only (via `mini` and `mini-econ-sim`). `mini-chain`, `mini-consensus`, `mini-execution`, `mini-economy` (except in `mini-econ-sim`) are not linked by any user surface. No validator or node binary exists. | Multi-process and real-TCP tests inside the crates. | The decision entries D-0413 to D-0415 are still headed "Proposed" though #271-#273 merged. `CLAUDE.md` still says `mini-execution` is "not networked consensus (#36-#45)" although `mini-consensus` shipped (#114). | A runnable validator or follower node is the largest missing piece for anything chain-shaped. | L |
| Identity, KEL witnesses, device hierarchy | #125, #149, #180, #187, #191, #195, #314, #320-#325, #329, #360, #449, #450; D-0088, D-0096, D-0321 to D-0332, D-0459, D-0464 to D-0468, D-0471 | `did-mini` is in every binary: `mini identity`/`kel`, FFI root and device enrollment. `mini-witness-service` has no binary. | `mini-cli/tests/two_developers.rs` and others for identity; FFI enrollment tested in `mini-ffi`. Witness collection tested in-crate only. | STATUS line 553 says device hierarchy is "not started (#14)" though #360 "closes #14". `CLAUDE.md` still lists stale-KEL freshness/witnesses (M3) as an open launch blocker although the witness protocol, journal and gossip merged. | No witness process to run; freshness is not exposed to a tester. | M |
| Personhood, vouching, governor, simulator | #3, #5, #123, #220, #405, #409, #414; D-0037 to D-0039, D-0086 | `mini-uniqueness` is linked, but the only call from an app crate is `|_| mini_uniqueness::Standing::Full` in `crates/mini-app-service/src/lib.rs:338` (comment: "no personhood evidence store yet"). No vouch command, UI or FFI function. | Library tests and the adversarial simulator. | Consistent: the app reply carries `standing_checked: false`. README keeps "an identity root is not a verified human". | A tester cannot vouch, be vouched, or have standing judged. | L |
| Community votes | #417-#420 | App service `CommunityVote`; desktop discussion UI (`crates/mini-desktop/src/main.rs:2095`, `:2128`). Not in `mini` or FFI. | `crates/mini-app-service/src/tests/community_vote_tests.rs`. | Honest about unchecked standing. | Counts every member ballot; Windows-first client only. | M |
| Airdrop, treasury, bounty, attest, engagement, provider | #94, #208, #219, #237-#241, #415; D-0049, D-0356 to D-0359, D-0400 to D-0404 | None (library, `mini-value-selftest` for treasury and value). | `crates/mini-airdrop-treasury/tests/end_to_end.rs` (library). | STATUS labels these "shipped, prototype" and states the no-production-airdrop boundary. | No surface. | L |
| Storage: proofs, PoRep, erasure, fraud, capacity, tiers | #2, #101, #106, #253, #293, #297-#299, #302, #306; D-0064, D-0065, D-0072, D-0372, D-0434, D-0437 to D-0441, D-0445, D-0448 | `mini-storage` and `mini-seed` via `mini seed ...` and `mini service`; `mini-spacetime`, `mini-porep`, `mini-erasure`, `mini-storage-fraud`, `mini-replication-policy` are not reachable (erasure and spacetime only via diagnostics). | `crates/mini-cli/tests/seed_network.rs` for seeding. Proof and fraud crates: library tests. | `D-0372` appears twice in the decision log (the only duplicate id); PR titles also reuse D-0437 and D-0450. | Real proofs are not on the seeding path a tester runs. | L |
| Storage guard, housekeeping, eviction, outbox pruning | #406, #407, #412, #413, #416; D-0576 (open #438) | `mini` housekeeping runs before every command (`crates/mini-cli/src/cli.rs:87`), `mini storage status`; app-service `cache_policy::evict_expired`; desktop warnings; Android `StorageGuard.kt`. | `cache_policy_tests.rs`, `mini-durable` tests. | After #438 lands, crashed-writer temporaries are not cleaned by anyone (stated in its D-0576 entry). | S |
| Admission cost (escalating work) | #408, #410, #411, #458 (open) | `mini service run`, `mini sync listen`, seed serving (`crates/mini-cli/src/admission_gate.rs`; `sync.rs:88-96`, `service.rs:229`, `seed.rs:578`); app-service delivery listener. | Unit tests only; no CLI test provokes the challenge frame. #458 adds a real-TCP test for the desktop delivery listener. | #411's title says "every listener it can protect"; the `mini-anon` listener does not use it. | A live flood test through `mini service run`. | S |
| Transport, discovery, relay, bridges, onion | #6, #120, #128-#130, #138, #145-#147, #150, #292, #296, #318, #319, #330, #331; D-0042, D-0091 to D-0093, D-0301 to D-0309, D-0377, D-0438 | `mini-bearer`, `mini-relay`, `mini-transport-security`, `mini-transport-policy` are linked by `mini`, desktop and app service; `mini-net` only by `mini-ffi`; `mini-bridge` is test-only. | `mini-cli/tests/network_sync.rs`, `native_service.rs`; onion forwarding: crate tests. | STATUS "Privacy transport runtime convergence" still says "implemented in draft PR #296"; #296 merged. D-0377 and D-0438 are still headed "Proposed". | Nothing routes `mini` traffic through relay, bridge or Tor. | M |
| BLE, mesh, Android shell | #179, #206-#217, #250, #251, #258-#260, #333, #355, #443; D-0334 to D-0351, D-0370 to D-0375, D-0539 | `app/android` loads `mini-ffi` (root, device enrollment, messaging, mesh, BLE radio callbacks). | CI builds the APK (`android-apk`); no UI-driven test found. `docs/BETA_OPEN.md` marks phone routes "Pending APK gate". | STATUS line 1149 says real BLE adapters are "not started" and line 2746 "not started - mobile and browser clients"; both predate the Android shell and BLE bearer. `CLAUDE.md` lists real BLE as "not startable here". | Physical-device evidence; FFI has no wallet, vote, personhood or anonymity function. | L |
| Desktop client and durable app service | #170, #345-#350, #379-#393, #398; D-0520 to D-0528 | `mininet-desktop` + `mininet-app-service`, Windows-first (`crates/mini-desktop/src/main.rs:1`), UPnP via `igd`. | `mini-app-service` tests; `lab/` drill (#398). `docs/BETA_TESTING.md` says everything was exercised on Windows 11 and "Not anonymous: peers see your IP". | Consistent. `docs/BETA_TESTING.md` still names the `claude/connected-desktop-beta` branch line. | No native Linux build or package verified; only `packaging/windows`. | M |
| Forge, governed merge, release, build, provenance, installer | #101, #103-#116, #163-#166, #171, #269, #270, #276, #287, #373, #378, #402, #433, #437, #439, #441; D-0066 to D-0081, D-0408, D-0418 | `mini repo/pr/team/task/campaign/finding/disposition/git/build/release/provenance/installer` (`cli.rs:143-178`). `mini-update` has no binary dependent. | `self_hosted_spine_e2e.rs`, `adversarial_release_install.rs`, `native_forge_review.rs`, `two_developers.rs`, `no_github_outage_demo.rs`, `network_sync_release.rs`. Strongest e2e coverage in the repo. | `CLAUDE.md` says installer activation has "no real package-manager/OS integration": matches the code. STATUS says wiring `mini-update` to the install path is not started: matches. | Peer sync is direct TCP; installer activates a Unix symlink only. | M |
| BETA wallet, grants, claims, coordination | #267, #334, #341-#343, #371, #396-#404, #426, #427; D-0407, D-0548 | `mini beta ...` and `mini beta grant*`, desktop wallet panel, app service. | `beta_two_node_loop.rs`, `beta_wallet_cli.rs`, `beta_grants_cli.rs`, `beta_native_loop.rs`; `beta_wallet_tests.rs`. | `docs/BETA_STATUS.md` says "NOT real-value ready"; consistent. | The one money-shaped path a tester can run; direct TCP, not anonymous. | S |
| Windows packaging, installer, lab | #345, #349, #398; D-0520, D-0521 | `packaging/windows`, `mininet-setup`, `mini windows`. | `mini-cli/tests/windows_packaging.rs`; CI `windows-packaging-pipeline`. | `docs/DEVELOPER_START.md:68` says "62 crates"; the workspace has 98. `docs/TESTING.md:34` mentions "22 crates". | n/a | S |
| Node appliance (Debian server) | #304; D-0446 | `deploy/` installer and systemd units that run `mini sync listen`. | `deploy/verification/verify.sh` (lint plus live state; not run here). | Fine. Debian server profile, not a Tails or desktop-user package. | Not a Tails profile (Tails is amnesic, Tor-only). | M |
| MiniSearch: intake, crawler, extract, index, ranker, federation | #152-#160, #172, #242-#246, #252, #256, #257, #278, #281-#284, #286, #290, #294; D-0311 to D-0317, D-0319, D-0360 to D-0365, D-0371, D-0405, D-0406, D-0420 to D-0426, D-0429, D-0432 to D-0435 | Only `mini intake ...` (`mini-intake*`) and `mini-extract-host`. Query, ranker, lexical index, federation, crawler, web-extract are library-only. | Intake: `crates/mini-cli/tests/intake_commands.rs`. Others: library tests. | STATUS says "Still no CLI" for several of these; D-0420 to D-0426 and D-0429 are headed "Proposed". | No search a tester can run. | L |
| Privacy policy, pricing, tickets, credit | #131, #143, #352, #421-#423, #425; D-0094, D-0302, D-0543 to D-0546 | `mini-privacy-policy`, `mini-resource-pricing`, `mini-ticket` via desktop and app service. Credit and Human Share primitives (`mini-economy`) only in `mini-econ-sim`. | Not traced. | Not traced. | Credit primitives unwired. | M |
| Resident AI, content mesh, media | #278, #328, #374-#376; D-0419, D-0470 | `mini resident` and desktop; `mini-media` in `mini` and app service. | `mini-cli/tests/resident_commands.rs`. | Not traced beyond that. | Not assessed. | n/a |
| Small libraries | #356 `mini-safety`, #357, #361, #362, #359, #400; `mini-dtn` scaffold | `mini-safety` and `mini-dtn`: none. `mini-objects`, `mini-crdt` (via diagnostics), `mini-sync`: reachable. | Library and stress tests (`mini-sync` partition tests, #359). | n/a | Not needed for an anonymity beta. | n/a |
| Bootstrap state and Go-Live | #367, #432, #442; D-0555, D-0565 | `mini-bootstrap-state` has no dependents. | `crates/mini-bootstrap-state/tests`. | Library. | No tool writes or reads it. | S |
| Governance pack, directives, audits, research | #7, #94, #95, #117, #118, #126, #127, #220, #309-#311, #321, #327, #334, #340, #351, #353, #377, #424, #429; D-0043 to D-0054, D-0082 to D-0090, D-0452 to D-0454 | Documents only. | `governance-baseline` CI job. | `CLAUDE.md` is stale on scale (see section 4). | n/a | n/a |
| Dependency and supply-chain hygiene | #212, #214, #216, #277, #368, #394, #434, #440, #443, #455, #456 (closed), #451 (closed); D-0341, D-0343, D-0349, D-0450, D-0561, D-0572 | CI. | `dependency-deny`, `dependency-audit`, Android reproducibility. | #456 used D-0576, the number #438 now uses; #456 is closed unmerged so no collision on `main`. | n/a | n/a |

Closed without merging (14): #121 (superseded by #124), #139-#142 (consolidated in #143), #280, #295, #298 (rebuilt as #299), #344, #347, #354, #429, #451, #456. Their
content is not on `main` unless a later PR carried it.

## 3. Open pull requests

| PR | State at snapshot | Readiness |
|---|---|---|
| #438 devcontainer, durable-write and installer hardening (D-0576) | 17 of 17 checks green at `8611fc2`, mergeable state clean, all 7 review threads resolved with replies. | Ready for human review. Not verified: building the devcontainer. `mini-cli`'s `native_service` test fails in my sandbox on `main` as well as this branch (cause undiagnosed); CI is green. |
| #457 claim-evidence retention (D-0577) | 14 checks green, 3 still running; mergeable state "blocked" only by pending required checks; review threads resolved. | Wait for checks. Library only (`mini-claim-transport`), no surface. |
| #458 desktop delivery admission gate over real TCP | 15 checks green, 2 running; blocked by pending required checks; no review threads. | Wait for checks. Adds the missing real-TCP test for the app-service listener, not for `mini service run`. |

## 4. Overclaims and stale docs found

Ordered by how likely they are to mislead a tester or contributor. None is a code defect; all
are text that disagrees with the code or the merge history. The decision log is append-only,
so the decision-log items need a new superseding entry, not an edit.

1. **`CLAUDE.md` describes a smaller project.** "~33 `mini-*` crates" (98 now); "D-0001 to
   D-0084 so far" (575 on `main`); roadmap "#8-#93" with hub #92; "`mini-execution` ... still
   not networked consensus" (`mini-consensus`, #114, merged); the launch-blockers list says
   stale-KEL witnessing and BLE are open or "not startable" without noting that the witness
   protocol (#320-#329) and BLE bearer/mesh (#259, #260, #333) merged. It is the first file an
   AI session loads, so this misleads future work.
2. **Merged work still described as draft** in `docs/STATUS.md`: PR #296 (privacy transport
   convergence, line 3035), PR #379 (line 3351), PR #448 (line 3409). All three merged.
3. **Decisions still headed "Proposed" for merged code.** 95 entries in `docs/DECISION_LOG.md`
   carry `*Proposed` in the heading, including D-0377 (#292), D-0409 (#270), D-0413 to D-0415
   (#271-#273), D-0425 (#283), D-0438 (#296), D-0443 (#300), D-0447 (#305) and the D-0455 to
   D-0472 run. Whether acceptance is recorded elsewhere (for example the Founder direction
   noted in `CLAUDE.md`) I did not establish; a reader of the log cannot tell.
4. **`docs/STATUS.md` "not started" items that have shipped:** device hierarchy beyond
   single-tier (line 553; #360 closes #14), real BLE adapters (line 1149), mobile clients
   (line 2746).
5. **`mini-anon` figures:** the D-0568 and D-0569 sections quote 79 and 74 tests; the crate
   has 197 `#[test]` functions. The D-0569 "Not done: a wired node binary" is superseded by
   D-0570 and reads as a contradiction when taken alone.
6. **Crate counts:** `docs/DEVELOPER_START.md:68` ("62 crates"), `docs/TESTING.md:34` ("22
   crates"), versus 98 workspace crates and `docs/_generated/REPO_MAP.md`.
7. **Duplicate decision id:** `D-0372` appears twice. PR titles also reuse D-0437 (#297,
   #298), D-0450 (#307, #308), D-0522 (#346, #354) and D-0576 (#456 closed, #438).
8. **Library-only code that reads as shipped.** The V3 private-payment stack, consensus,
   airdrop, MiniSearch query/federation, PoRep/erasure, witness service, `mini-update` and
   `mini-safety` have honest "Not built" notes in STATUS but appear under "shipped"
   headings and in the README crate map; nothing in a tester-facing document (`docs/BETA_*.md`)
   says that none of them can be run. The one place a tester is told this plainly is
   `docs/BETA_TESTING.md` ("Not anonymous").
9. **`mini-selftest` coverage is mostly gaps.** `crates/mini-selftest/src/coverage.rs`
   records about two thirds of the crates as `Coverage::Gap` (grep count 67; the grep may
   include non-entry lines). The diagnostics are real but a green `mini selftest` says little
   about the crates a tester cannot reach.
10. **Admission "on every listener it can protect" (#411)** is true of the listeners wired in
    `mini-cli` and the app service; it is not true of the `mini-anon` public service, and the
    CLI path has no integration test of the challenge (only #458's desktop-listener test is
    in flight).
11. **`docs/BETA_TESTING.md`** still names the `claude/connected-desktop-beta` branch line as
    its scope; I did not check whether that branch is current.

## 5. Ranked wiring backlog

Linux standalone plus Tails anonymity testing first. Tails routes everything through its own
Tor and blocks direct connections, so these make the one anonymous path real and testable.

| # | Task | Evidence for the gap | Size |
|---|---|---|---|
| 1 | Use the system Tor: external-SOCKS (and control-port) mode in `TorConfig` / `mini-anon-node`, instead of spawning a pinned second `tor`. | `TorConfig` requires `tor_binary` and a digest. | M |
| 2 | Anonymous transport for `mini`: a SOCKS5 connector for `mini sync connect`, `remote`, seed fetch; serve `sync listen` through a hidden service. | These use `TcpBearer` directly; the `mini-anon` provider already has a SOCKS client.  **Done (D-0700), fake-proxy tests only:** `--anon-socks`, fail-closed, `sync listen --onion`; no real-Tor run. | M |
| 3 | Give `mini-anon-node` a Mininet store (make `mini-anon` and `mini` share `mini-store` content) so it publishes approved objects rather than `--post` text. | No crate depends on `mini-anon`. | M |
| 4 | A Linux/Tails archive: static `mini`, `mini-anon-node`, `mini-anon-owner`, verified like the Windows `.mnpkg`, state under Persistent Storage, no systemd or root. | Only `packaging/windows` and the Debian server `deploy/` exist; "Tails" appears nowhere in the repository. | M |
| 5 | Egress audit for every binary a tester runs; make UPnP (`igd`) and direct listen impossible to enable on this profile. | `mini-anon` has an egress inventory guard; `mini` and desktop do not. | M |
| 6 | Run the real-Tor test in the lab or CI. | `#[ignore]` today; no automated evidence of interoperation over real Tor. | S |
| 7 | CLI for signed `.mininet.alt` locators and contact files (create, verify, import). | Done by hand through the node's flags today.  **Partly done (D-0700):** `mini-anon-owner verify-contact` and `link`; create/import still via node flags. | M |
| 8 | Passphrase-encrypted persona root and signer files. | Plaintext seeds by design today (its own docs).  **Blocked (D-0700):** no password-hardening KDF in `mini-crypto`; decision needed. | M |
| 9 | A scripted two-node anonymous publish-and-read smoke test and a tester guide for an amnesic, Tor-only host. | No Tails mention in the tree. | S |
| 10 | Document and test state lifecycle on an amnesic system (what is lost at shutdown, what lives in Persistent Storage, fail-closed journal behaviour). | Not documented. | S |
| 11 | Fix the stale-doc list in section 4 (new superseding decision entries, STATUS corrections, `CLAUDE.md` refresh) so testers and future sessions start from true statements. | Section 4. | S |
| 12 | Native Linux build and package of the desktop client, with UPnP and listen defaults off. | Windows-first source; only Windows packaging. | M |
| 13 | A node binary for consensus/validation (follower first). | No binary links `mini-consensus`. | L |
| 14 | Wallet command and service for the V3 path (intent journal, claim fetch, fee registry), after the audit gates. | Six V3 crates unreachable. **Partly done (D-0620):** `mini-v3-wallet` / `mini v3 ...` runs intent, claim, fee, claim-file import and scan on a simulated ledger (files only: no transport, no chain edge); no service, finality, live-network registry or change outputs yet. | L |
| 15 | Personhood: an evidence store, vouch commands and a real `standing` for votes and airdrop. | Hard-coded `Standing::Full` at `crates/mini-app-service/src/lib.rs:338`. **First slice done (D-0640):** `mini-standing` store, `mini vouch` / `mini standing` commands, and `CommunityVote` now judges standing from it (identity-root standing, not verified personhood). Still open: airdrop use (must wait for D-0047 review), presence evidence, vouch UI/FFI, per-epoch quota, fresh-KEL checks. | L |
| 16 | `mini search` over the existing query/ranker/federation crates. | Partial (D-0660): local index/query/explain and optional one-peer TCP query from the `mini` CLI over intake material; no crawler, daemon, discovery or UI. | L |
| 17 | A process for `mini-witness-service` and KEL freshness exposure. | No binary. | M |

## 6. Not claimed

- No binary was run and no test suite was executed for this audit. The one run I made
  (`mini-cli`'s `native_service` tests) fails identically on current `main` in my sandbox, cause
  undiagnosed.
- "Reachable" is a dependency and grep result, not proof that a path works end to end.
- Decision-log acceptance status, Android behaviour on hardware, a native Linux desktop build
  and the Tails environment itself were not tested.
- Rows marked "not traced" were not reviewed. Search, Resident AI, the content mesh and
  pricing/credit need a deeper pass.
- Anything about `crates/mini-anon` holds for `7dc4a07` only; it is being edited elsewhere.
- Nothing here says any feature is secure, anonymous, audited, or ready for real value.
