# Beta UI: capability matrix and app boundary

Status: **design and inventory (D-0788).** Nothing in this file is built unless a row
says so. Nothing here is an anonymity claim, an audit, or a statement that a real-value
flow exists (D-0037/D-0047 still gate value).

The milestone: the same ZIP on Tails and on ordinary Linux, one launcher, and one
browser UI where a tester completes every supported beta journey without opening a
second terminal. This file answers "can testers test everything?" row by row, and
fixes the application boundary the UI work must respect.

## 1. What exists today

| Piece | Where | What it is |
|---|---|---|
| Launcher and node | `tools/linux/run-anon-node-tails.sh`, `mini-anon-node` | The Linux ZIP's entry point. Offline mode or system-Tor mode; one ephemeral onion service; **public persona read/publish only**. |
| Loopback browser adapter | `crates/mini-anon/src/adapter.rs` | Authenticated loopback HTTP (Host/Origin/CSRF/session/CSP), a fixed route table, a `LocalCore` trait with `status`, `read`, `stop`. It cannot name a route and serves no private data. |
| App service | `crates/mini-app-service`, `mini-app-protocol` | Per-user IPC core with a large typed `Command` enum (beta wallet, feed, delivery, storage). Serves `mini-desktop` over IPC. Not part of the Linux ZIP. |
| Identity, contacts, messages | `crates/mini-cli` (`identity`, `identity_lifecycle`, `contact`, `msg`, `sealed`, `sequence`) | Merged in D-0780 and D-0787, **inside the CLI binary crate**. Not reachable from the UI crates. |
| Credit | `mini-settlement`, `mini-economy` | Value-side. `mini-cli` carries credit objects as opaque bytes and must not link these crates. |
| First-contact policy | `crates/mini-inbox-policy` | Pure library, exercised only by simulation tests. **No runtime caller.** |

Two facts decide the boundary:

1. The anonymous node holds a persona **publisher** key and never an identity root. The
   journeys (identity, contacts, messages, credit) sign with the identity root and so are
   **not anonymous**. They cannot live inside the anonymous node without breaking its
   guarantee, and the UI must never blur the two.
2. The identity, contact and message implementations are private to `mini-cli`. "Reuse the
   existing implementations so UI and CLI agree" means those modules must become a
   library both can call, not a second implementation.

## 2. Boundary decision (D-0788)

- **Two local services, one ZIP, one launcher.** The launcher gains a `journeys` mode next
  to the existing `offline` and `run`. The anonymous node is unchanged. The journey service
  is a separate process with its own state directory and its own loopback port. The page
  always shows which profile is active: **public publisher (persona, no identity root)** or
  **identity journeys (identity root, not anonymous)**.
- **Extract, do not copy.** The identity, generation, contact, sealed and message modules
  move into a library crate (working name `mini-journey`) with no behaviour change; `mini-cli`
  becomes a thin dispatcher over it, and the journey service calls the same functions. The
  existing CLI tests are the regression gate for the move.
- **Reuse the hardened HTTP adapter.** The Host/Origin/CSRF/session/CSP and fixed-route
  properties are reused (extracted to a small shared module or crate), with a separate typed
  operation set for the journey service. No generic "run command" route, no route named by a
  request.
- **Credit stays on the value side of a process boundary.** The journey service carries
  credit objects as opaque bytes exactly as `mini-cli` does. Inspecting one needs
  `mini-settlement`, which the journey service must not link (the wall, P1, Directive 16).
  A separate value-side inspection tool (`mini-settlement` only, no forge) opens an object
  and returns a typed, display-only result; the launcher mediates, the processes never link.
- **Import and Export first, relay later.** Every transfer is a file the tester exports or
  imports. A relay mailbox is a later transport behind the same two buttons; until it exists
  the UI says so.

Not decided here, left to the first slice: the exact crate name, the port selection, and
how the page is bundled. These are implementation choices, not constitutional ones.

## 3. Capability matrix

`Built` means merged and tested at the level stated; none of it is audited. `Gap` rows have
an owner column so "missing" is never anonymous.

| # | Feature | UI entry point | Modes | Prerequisites | Expected outcome | Acceptance test | Status | Owner |
|---|---|---|---|---|---|---|---|---|
| 1 | Launch, mode shown, clean stop | Launcher + page header | Offline, System Tor | ZIP; for Tor, system Tor ports | Active mode and profile shown; stop closes control connection | `smoke-anon-beta.py`; Tails/Linux manual run | **Built** (HTTP smoke on Debian only; browser rendering and Tails unverified) | Release |
| 2 | Public post publish and read | Existing persona page | System Tor | Persona created offline; same network id | Reader sees post; locator renewal works | Two-host Tor run, both directions | **Built, unrun on real Tor** | Release |
| 3 | Node stops when Tor control is lost | Page shows stopped | System Tor | Running node | Node stops within seconds | Kill/restart Tor test | **Built, unrun on real Tor** | Release |
| 4 | Create identity, show, backup, recover | Journeys: Identity | Offline | Journey service | Same DID after restart and recovery; plaintext-seed warning shown | Service tests: two services, restart, `an_interrupted_send_retried...`; CLI parity test | **UI built for file Import/Export (D-0790)**; over loopback HTTP only: not rendered in a real browser, not run on Tails (show, init, backup export, recover from an imported backup and KEL bundle) | App service |
| 5 | Protect seed with passphrase | Journeys: Identity | Offline | Passphrase | Seed sealed; warning cleared | Harness | **CLI built (D-0778); UI Gap** (no encrypt operation in the first service slice; the page shows the plaintext-seed warning from the result) | App service |
| 6 | Rotate key, replace device | Journeys: Identity | Offline | Identity | Old generation collected; restart-safe | Harness | **CLI built; UI Gap** (rotate and replace-device are not in the first service slice) | App service |
| 7 | Issue and accept a contact card | Journeys: Contacts | Offline, Import/Export | Two homes | Card imported; prekeys accounted | Service test `two_services_complete_the_journey_and_survive_a_restart` | **UI built for file Import/Export (D-0790)**; over loopback HTTP only: not rendered in a real browser, not run on Tails (card create/export, KEL export and trust, import by upload) | App service |
| 8 | Issue, accept, revoke a contact grant | Journeys: Contacts | Import/Export | Cards exchanged | Revoked grant refused after sync | Service test (revocation refused after a restart) | **UI built for file Import/Export (D-0790)**; over loopback HTTP only: not rendered in a real browser, not run on Tails (grant create/export, accept/import, revoke; a revoked grant is refused) | App service |
| 9 | Distrust a sender key state | Journeys: Contacts | Offline | A grant | Messages under that state refused | Service test (`contact_distrust` / `contact_distrust_clear`); CLI test `a_message_queued_before...` | **UI built for file Import/Export (D-0790)**; over loopback HTTP only: not rendered in a real browser, not run on Tails (distrust and clear) | App service |
| 10 | Send, receive, list sealed messages | Journeys: Messages | Import/Export | Accepted grant | One visible message per send; retry exactly-once; restart-stable | Service tests: journey, restart equality, interrupted-send retry at every boundary | **UI built for file Import/Export (D-0790)**; over loopback HTTP only: not rendered in a real browser, not run on Tails (send, retry, receive, list, outbox; one visible message per send; restart-stable) | App service |
| 11 | Relay delivery of grants and messages | Journeys: Messages | Relay | Relay mailbox | Delivery without a shared file path | Journey over relay | **Not built** (no mailbox store exists) | Network |
| 12 | Receive a credit object, inspect it | Journeys: Test credit | Import/Export | Value-side inspector | Typed display; delivery shown as **not final** | Service tests over the golden vectors: list, structure, open as borrower and payee, every refusal, missing inspector, injection, hang and flood stubs; inspector tests | **Inspector built (D-0791), display-only**: a separate value-side process; the page lists received credit objects and shows Delivery and Settlement as two separate boxes, settlement always "not established, pending". Test credit only. Not rendered in a real browser; not run on Tails | Value side |
| 13 | Open credit journal, reconcile, show pending/final/conflicted | Journeys: Test credit | Import/Export | Value-side API | Evidence moves a claim pending to final or conflicted; delivery state kept separate | Three-party journey | **Journal and reconciliation still Gap** (primitives built D-0782/D-0784, no runtime caller). The delivery-versus-settlement separation is shown (D-0791), but no state beyond pending can be shown: `final` and `conflicted` need evidence nothing here collects | Value side |
| 14 | First-contact policy: queue, refuse, block | Journeys: Inbox | Offline | Recipient-set policy | Stranger without sponsor queued or refused visibly; established contacts unaffected | Third-tester journey | **Library and simulations built (D-0781); runtime wiring Gap; design: D-0792** | Inbox policy |
| 15 | Welcome-desk staffing and queue instrumentation | Journeys: Inbox (operator) | Offline | Desks | Staffing assumption measured, not assumed | Instrumented run | **Gap**; selection is conditional on staffing (D-0781) | Inbox policy |
| 16 | Pseudonymous scoped-persona posts | Distinct from row 2 | System Tor | Scoped persona | Post under a scope key, unlinkable to the identity root | Harness | **Not built** | Anon |
| 17 | Confidential credit amounts and payees | Test credit | n/a | External review | Amounts hidden from relays and later holders | n/a | **Spec only** (D-0786), not reviewed | Value side |
| 18 | Opt-in sanitized evidence report | Page footer | Any | Tester opt-in | Report excludes launch URLs, message text, private ids | Redaction test | **Gap** | Release |

## 4. Slices and gates

1. **Prove the shell** on Tails and ordinary Linux from one archive: browser launch, rows
   1 to 3, both directions, plus Tor-control loss. Closes the biggest unknown; needs real
   hosts.
2. **Identity, contacts, messaging through the UI** (rows 4 to 10) over Import/Export. Gate:
   recovery after restart, a revoked grant refused after synchronization, a retry yielding
   one visible message.
3. **Third tester and test credit** (rows 12 to 15): a newcomer attempts first contact while
   two testers exchange credit across a disconnect; the observer records what a relay could
   see; reconnection reports the canonical result including a conflict, and an unsettled
   claim stays visibly pending.

The first ticket is slice 2's smallest case: two testers exchange a contact grant, send a
sealed message, restart both apps, and see the same conversation and delivery state.

## 5. What this does not claim

No part of the journey service is built yet; rows marked `UI Gap` are CLI-only today. Moving
code into a library is a mechanical change gated by the existing CLI tests, not a security
review. The journey service is **not anonymous** and must say so on every screen. Real Tor,
real Tails and real devices have not been run by us.
