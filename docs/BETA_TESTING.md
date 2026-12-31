# Mininet desktop beta — setup and test guide

For testers of the Windows client built from `main` (D-0523–D-0528, D-0798).
The steps were exercised on Windows 11 when they were written; newer builds
are checked by CI on Windows Server, not by hand. Other platforms are not part
of this beta. Nothing here moves money and nothing
here is anonymous: read "What this beta is not" before inviting anyone.

## 1. Get the client

**Option A — the built installer (recommended).** Download
`mininet-setup-<version>-x86_64-pc-windows-msvc.exe` and `SHA256SUMS.txt` from
the newest **Mininet Windows beta** on the
[releases page](https://github.com/mininet-labs/Mininet/releases). For a newer
build that is not released yet, open **Actions → ci** on GitHub, pick a run on
`main` whose **windows-client** job is green, and download
`mininet-windows-client-<commit>` from **Artifacts** (needs a GitHub login;
deleted after 14 days). Then:

1. Compare the installer with `SHA256SUMS.txt`:
   `Get-FileHash .\mininet-setup-*.exe`.
2. Run `mininet-setup-<version>-x86_64-pc-windows-msvc.exe`. **It is not
   code-signed**, so Windows shows "Windows protected your PC"; choose **More
   info → Run anyway** only if the hash matched.
3. Follow the wizard. It needs no administrator rights, checks every file
   against its manifest, and refuses downgrades.
4. Check that the installation works. This uses a temporary folder and no
   network, and never touches your identity:

```powershell
$app = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Mininet\versions" -Recurse -Filter mininet-desktop.exe | Sort-Object LastWriteTime)[-1].FullName
& $app --check | Out-Host
```

Every line should say `ok`, ending in `PASS`. If the app's window does not
open, a text file with the reason opens instead
(`%LOCALAPPDATA%\Mininet\startup-error.txt`); send us that.

**Option B — build from source.**

```powershell
git clone https://github.com/mininet-labs/Mininet.git
cd Mininet
cargo build --release -p mini-app-service
cargo run --release -p mini-desktop
```

Requirements: the pinned Rust toolchain in `rust-toolchain.toml` (rustup
installs it), MSVC Build Tools (C++ — the in-process video decoder compiles
OpenH264 from source), and about 10 minutes for the first build.

**Data location.** Each identity lives in `%LOCALAPPDATA%\Mininet`. To run
two testers on one machine, start each with its own `MININET_HOME`:

```powershell
$env:MININET_HOME="$env:LOCALAPPDATA\Mininet\profiles\alice"; .\mininet-desktop.exe
```

## 2. First launch: identity and public account

1. Type your name and press **Create account**. That is all: the signing
   identity is created on this PC, protected by your Windows sign-in (DPAPI),
   and your public profile is saved. There is no account server, and an
   account on a lost or reset PC cannot be recovered.
2. You land on **Home**, ready to post. After a restart the identity is
   locked again; buttons then read **Unlock and post** or **Unlock and
   reply** and do both in one press. Add a photo and other details in
   **Creator studio**.

Nothing has touched the network yet. The app never starts networking on
launch unless you enable that yourself in Connections (step 4).

## 3. Windows Firewall

The first time you **host** (accept connections), Windows asks whether to
allow `mininet-desktop` on private/public networks. Click **Allow** —
hosting does not work otherwise. Sessions (outgoing) need no prompt.

## 4. Connect two machines

Pick one tester to **host**; the other **dials**. Both can host if both are
reachable.

**On the host (A):**

1. **Connections → Accept connections (host)**: port defaults to 46000.
   Press **Start hosting**. The pill turns **Hosting**.
2. **Reach me from the internet → Open port on router (UPnP)**. Outcomes:
   - **MAPPED** with a public address: your card now carries it. Done.
   - **MAPPED · NO PUBLIC ADDRESS**: your router is itself behind another
     NAT or carrier-grade NAT. Forward the port on the upstream router, host
     from a machine with a public address, or test on the same LAN
     (use **Detect LAN address**).
   - **Router mapping failed**: UPnP is off on the router. Forward TCP 46000
     to this machine by hand and type your public IP into *Reachable host*.
3. **Your connection card → Copy card** and send the text to B over any
   channel you trust (it carries your address and public DID; it grants
   nothing by itself).

**On the dialer (B):**

1. **Connections → Saved peers → Add from a connection card**: paste, press
   **Add peer and follow**. That saves A's endpoint and signs a follow of A's
   DID.
2. Choose a **session length** (15 min / 1 h / while open) and press
   **Start session**. The pill goes **Connecting → Connected** within ~30 s.
   A's Activity shows "public exchange: received …"; B's shows "Peer sync
   complete …". Both sides show **tickets: attested … KB**.
3. Optional, both sides: **Connection policy** — "Start a session with my
   saved peers when Mininet opens" / "Accept connections when Mininet opens"
   / "Renew the router mapping…". All default off.

**What to check:** A's profile appears in B's **People** and in **Who to
follow**; B appears on A's side after A follows back (People → Follow, or
the discovery column). A follow is mutual only after both signed follows
have crossed.

## 5. Post, read, react

- **Home → What is happening? → Post.** It shares on the next exchange
  (≤30 s in a session).
- **Photo or video** opens the normal Windows file window; you can also drop
  a file on Home. You see it before you post it. Photos (JPEG, PNG, WebP,
  GIF) are turned upright, scaled to 2048 px, and lose camera details such as
  GPS position; location tags inside MP4/MOV files are blanked. HEIC photos
  are not supported yet. One photo or video per post.
- Posting works offline. The other side sees **Home (1 new)** in the
  rail.
- **Following** shows you + people you follow; **Everyone** shows all
  received posts. **Explore** searches the last 50 received posts.
- **♥** likes, **💬** opens the thread (replies are threaded, nested), the
  **ℹ** menu shows the author DID, lets you copy it or **mute** the author on
  this device (hides them from timelines, suggestions and directory; publishes
  nothing).

## 6. Files, movies and music (Library)

1. **Library → Choose a file**, or drop one on the window; change the name if
   you like, then **Add to library**. Files can be up to 64 GiB. Progress
   shows chunks present / total.
2. **Share as post** with a caption. The first caption line is the title
   people search for; the rest is the description.
3. The other side sees it in **Media** (grid with posters), **Shorts**, and
   **Watch**. Seeding: everything complete on a hosting machine is served;
   a machine holding some parts seeds those parts.
4. **Save a copy** writes a complete file wherever you choose.

**Playback:**
- Music (MP3/FLAC/Ogg/WAV/AAC-in-MP4): **Play**, **Play next**, **Play all**
  in Library; now-playing bar with seek, pause, volume, skip.
- GIF/WebP: loops in Shorts and Watch.
- Video: **H.264 in MP4/M4V/MOV without B-frames** plays in-process with
  AAC. A file **with B-frames** (common for phone recordings and x264
  defaults), and most iPhone MOV files, show a warning before you post and
  do not play in the app yet — re-encode with
  `ffmpeg -i in.mp4 -c:v libx264 -bf 0 -c:a aac out.mp4`, or save a
  copy to watch. H.265/VP9/AV1/WebM/MKV do not decode in-app.

## 7. Find things (Media catalog, channels)

**Media**: search box (words over title, description, author, DID, type),
filters (Video / Music / Images / GIFs / Files), sort (Newest / Most liked /
Most discussed), grid of poster cards. Click a card → **Watch** (big stage,
comments, "Up next"). Click an author name or avatar → **Channel** (profile,
follow, message, their media and posts). The search box covers what your
device holds; **🌐 Search my peers** asks every saved peer for matches and
lists them under "On your peers" with a **Fetch** button that retrieves
exactly that post (identity, manifest, chunks) verified on arrival, after
which it plays like anything local. A hosting peer that allows it
(**Connections → "answer searches with what my saved peers hold too"**, on
by default) also forwards your query to *its* saved peers and lists those
hits as "on X, reachable through Y"; fetching one asks Y, which pulls it
from X first (you see "peer is fetching", then it arrives) and seeds it from
then on. Reach is two hops, not the whole network.

## 7a. Search your own notes (`mini search`, command line only)

This is a local, command-line-only slice; the desktop app does not use it.
It searches text and Markdown files you have put through `mini intake`. It
does not crawl the web and says nothing about whether a note is true.

1. `mini intake add notes.md` (repeat per file). Note the printed intake id.
2. `mini search index` builds the index (stored under `<home>/search/`).
   Material you `mini intake advance <id> rejected` is left out.
3. `mini search query "ownership" --max 5` prints ranked hits with the
   per-signal explanation (lexical, phrase, link, freshness, originality,
   diversity, in basis points). Add the global `--json` for one JSON line.
   Quotes make an exact phrase; `-word`, `site:`, `before:YYYY-MM-DD`,
   `after:` and `type:` filters work too. Queries over 512 bytes are refused.
4. `mini search verify` re-derives the index from intake; any mismatch
   (edited index file, edited intake source) is reported and queries refuse
   to show the affected entry. Fix with `mini search index`.
5. Optional, two machines on a network you control: on B,
   `mini intake advance <id> under-review` then `accepted` for what B is
   willing to share, then `mini search serve --addr 0.0.0.0:7700
   --accept-anonymous-queries` (answers one query then exits). On A,
   `mini search query "word" --peer B-IP:7700 --peer-sees-query
   --peer-unauthenticated`. The peer is an UNAUTHENTICATED responder: its
   identity is not verified, so an on-path attacker could receive your
   query text; the second flag acknowledges this.
   **B sees your exact query text and A is not hidden** (no private
   retrieval). B's hits are labelled `remote-unverified`. Use a numeric
   address; no DNS lookup is done.

Report: did hits match what you indexed, was the explanation understandable,
did a tampered file get refused, and did a peer that is down or hostile leave
your local results intact (it should print `FAILED` for the peer only).

## 8. Private messages

1. **People → Message** on a profile (or **Messages → Create an invitation**
   with the peer's DID). Create the invite and send the code to the peer over
   a trusted channel — **it contains the conversation key**.
2. The peer imports it in **Messages → Import an invitation**.
3. Both sides enable **Connections → Connection policy → Include my private
   conversations in sessions and hosting**. Messages then deliver on the
   next exchange; otherwise use the manual "Deliver selected conversation"
   controls. The Messages list shows peer, last message and counts.

## 9. Communities (Reddit-style)

**Communities → Create** (name, charter). **Open** it → **Start a
discussion** (title + body) → threads with **⬆ upvotes**, nested **Reply**,
collapse, mute, Top/New ordering. Discussions are ordinary signed comments
and replicate like posts. **Join** publishes a signed membership.

**Vote results and standing (beta, D-0640).** The 📊 Result count only
includes a member whose identity root has **full standing on your device**;
every other ballot is shown as "not counted", including every root your device
has no evidence about, so a fresh install counts nobody. Standing comes from
vouches kept by the `mini` command-line tool in `<home>/standing` (start the
service with the same `MININET_HOME`, or use `mini --home`). Two testers vouch
for each other with three small files: `mini vouch offer --out offer.txt`
(A), `mini vouch accept --offer offer.txt --peer A_ID --out partial.txt`
(B), `mini vouch finish --partial partial.txt --peer B_ID --out vouch.txt`
(A), then `mini vouch import --bundle vouch.txt` (B). You choose whom to trust
as a starting point with `mini standing seed add ID` (that person counts as
full standing on your device only); `mini standing show` explains a result.
This is identity-root standing from your own web of trust. It is **not**
verified personhood, not one human one vote, and another tester's device can
count different ballots.

## 10. Earnings (service tickets)

Every exchange ends with each side signing a **service ticket** for what it
received, naming the other side's DID. **Earnings** shows credit as host and
as creator (media you authored that completed on someone else's device),
what you owe, the agreed rate per ticket, and lets you build a
**redemption request** only your DID can build or verify. Credit is
**unsettled**: nothing is paid until the audited settlement layer admits a
request. Rates: **Your rate** (your ask) and **most I pay per MB** (your
ceiling); each exchange agrees `min(provider ask, receiver ceiling)`.

## 11. What to test and report

Please report each item as pass/fail with the two `Activity` texts:

0. `mininet-desktop.exe --check` (section 1): paste its output.
1. Two machines on **different networks** (one with UPnP or a port-forward):
   session connects, posts and profiles cross both ways, tickets appear.
2. **Restart both apps**: with launch policies on, hosting/session resume;
   with them off, nothing connects until you press a button.
3. Follow, like, reply, mute, unmute; Home (N new) appears on the other side.
4. Upload a 5–50 MB file; it appears on the other side with a poster and
   plays (no-B-frame H.264) or explains why not.
5. A file **>256 MiB** (collection): progress across parts, export matches
   the original (compare SHA-256).
6. Private conversation with "include private conversations" on both sides:
   messages deliver without manual sync.
7. Community: thread, reply, upvote cross to the other side.
8. Earnings: host credit on the serving side, creator credit for your own
   media completed on the other side, redemption request verifies.
9. Stop a session mid-exchange; the app stays responsive; the next exchange
   resumes chunks rather than starting over.
10. Media → type a title word → **Search my peers** → **Fetch** a hit you do
    not hold; it should flip to "on this device" and play/export.
    With three testers (C only knows B, B knows A): C finds A's clip through
    B ("reachable through B") and the fetch completes after B pulls it.
11. Diagnostics → run the suite; note any failed check.

Include: Windows build, both `Activity` panels, the connection card host
part (redact the DID if you like), and whether UPnP reported a public
address.

## 12. What this beta is not

For exactly which parts you can run and which exist only as library code,
see `docs/BETA_TEST_SURFACE.md`.

- Not anonymous: peers see your IP. Not a relay: behind CGNAT you need one
  reachable partner (everything you post and receive flows through that
  hub, so two CGNAT testers can still see each other's posts via it).
  Search reaches saved peers and their saved peers, not an index of the
  whole network.
- Not money: tickets are signed evidence with unsettled credit.
- Not production messaging: invites carry the conversation key; there is no
  ratchet or mailbox yet.
- Not moderation: muting is device-local.
- Ticket objects replicate to everyone and are not pruned yet (only
  exchanges that moved something mint one).
