# What each kind of client accepts, refuses, or reports degraded (D-0773, D-0779)

**Status:** evidence note (D-0785). It decides no policy and changes no code. Every
row names the test that produces the outcome; nothing here was observed on a real
network, a real clock drift or a real adversary, and nothing is audited. The window
defaults (10,000 heights, 30 days, 5 minutes of skew) are placeholders for the
Founder. Real value stays NO-GO (D-0037, D-0047).

Three client classes, from the pinned-trust model (D-0765): the operator supplies the
pinned validator set, genesis and optionally `checkpoints.txt`; everything a peer
sends is re-verified locally against that set.

| Client | Situation | Outcome | Evidence |
|---|---|---|---|
| **Fresh** (no state) | no checkpoint file | syncs and verifies every block against the pinned set; `checkpoint=none`; `catch_up=confirmed` means one peer's answer, not the network head | `checkpoint_processes::a_node_with_no_checkpoint_behaves_as_before`; `crates/mini-chain-node/tests/follower_processes.rs` |
| **Fresh** | checkpoint pinned and honest, ahead of the empty head | accepted as `ahead:N`; sync must **land on the checkpoint height exactly** (snapshots refused, block runs cut at that height) and the state there must equal the pinned commitment; then `checkpoint=accepted` | `sync_must_land_on_a_pinned_checkpoint_and_cannot_skip_or_contradict_it` |
| **Fresh** | checkpoint pinned but contradicting the real chain | the follower **fails the sync and is quarantined**: later syncs fail, a watching follower stops, a reopen refuses. The conflicting blocks were already written to the archive when the comparison ran and stay on disk until the state directory is discarded | same test; `a_watching_follower_stops_after_a_contradicting_sync_and_never_blesses_the_history`; D-0779 |
| **Returning, inside the window** | head within `max_height_lag`, checkpoint no older than `max_age_ms`, quorum-signed | accepted; head unchanged (a checkpoint installs nothing); relation `matches`, `ahead:N` or `behind:N`; the accepted height is recorded durably | `a_quorum_signed_fresh_checkpoint_is_accepted_and_does_not_move_the_head` |
| **Returning, inside the window** | a renewed checkpoint for the same state appended after an expired one | the newest issuance wins whatever the file order; two checkpoints disagreeing about one height are refused | `a_renewed_checkpoint_for_the_same_state_wins_whatever_the_file_order` |
| **Returning, outside the window** | node far behind the checkpoint | refused: `local head L is more than W behind checkpoint C: a fresh out-of-band anchor is required`. The pinned set cannot be trusted across an arbitrary gap, so the node needs a new anchor from the operator, not a longer window | `a_stale_future_dated_and_conflicting_checkpoint_is_refused` |
| **Returning, outside the window** | checkpoint too old by clock | refused: `checkpoint is N ms old (window M)`. Future-dated beyond the skew allowance is refused | same test; `a_renewed_checkpoint...` |
| **Returning** | replay of an older valid checkpoint after a newer one | refused: `below the already accepted`; if the durable record is truncated or corrupt the node **refuses to start** rather than treat it as absent | `replaying_an_old_valid_checkpoint_after_a_newer_one_is_refused`; `a_corrupted_checkpoint_record_refuses_start_instead_of_resetting_replay_protection` |
| **Any** | forged, sub-threshold, wrong-set, wrong-network or malformed checkpoint | refused at startup (`checkpoint-refused: ...`): the same more-than-2/3 distinct-roots rule as a quorum certificate | `forged_sub_threshold_wrong_set_and_wrong_network_checkpoints_are_refused` |
| **Any, running** | peers serve nothing verified | catch-up stays `degraded` or fails closed; one verified peer is enough to finish `degraded`; a stale node self-repairs mid-run from one verified peer | `crates/mini-consensus/tests/dynamic_mesh.rs` (D-0773) |

## What this does not show

- No real network, real clock skew or real adversary was used; the clock is a flag
  (`--now-ms`) in these tests.
- A checkpoint is exactly as trustworthy as the pinned set that signed it. It cannot
  tell a node holding a very old set which set is current, adds no admission rule, and
  is not a proof of liveness or of the absence of a fork elsewhere.
- A node already **past** a checkpoint cannot compare commitments at that height.
- There is no checkpoint distribution channel and no head fast-forward from a
  checkpoint; set transitions through QC-finalized blocks are not built.
- The conflicting-sync quarantine is guarded, not atomic (see D-0779).
