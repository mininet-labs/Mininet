//! `mini swarm publish | host | fetch`: the first runnable slice of an
//! anonymous encrypted swarm for content (D-0720).
//!
//! A file is encrypted chunk by chunk under a fresh random content key, the
//! ciphertext is grouped and erasure-coded into `data + parity` pieces, each
//! piece of a group goes to a *different* host directory, and an encrypted
//! manifest lists the piece ids. A reader who holds the manifest id and the
//! capability string fetches the pieces one at a time, each over its own fresh
//! connection (in anonymous mode: its own SOCKS5 CONNECT with its own random
//! isolation token), verifies every piece against its content id, repairs
//! around missing or corrupt pieces by asking another peer or by erasure
//! decoding, decrypts and re-verifies the whole payload before the output file
//! appears.
//!
//! Constructions (all existing, none invented):
//! * AEAD: `mini-crypto` ChaCha20-Poly1305. There is no STREAM construction in
//!   `mini-crypto`, so each chunk gets its **own subkey**, `HKDF-SHA256(content
//!   key, info = label || chunk index || chunk count || payload length)`, and a
//!   fixed all-zero nonce. A (key, nonce) pair is never reused because every
//!   subkey encrypts exactly one chunk of one file and the content key is
//!   fresh per publish. Binding the index, count and length into the subkey
//!   makes reordering, dropping, duplicating or truncating chunks fail
//!   authentication.
//! * Piece id and manifest id: BLAKE3 of the stored bytes.
//! * Manifest: JSON, AEAD-encrypted under another HKDF subkey of the content
//!   key, so a host that stores it learns nothing about the piece list. It
//!   contains no key.
//! * Whole-payload check: BLAKE3 in its **keyed** mode under an HKDF subkey,
//!   so the manifest does not let anyone confirm a guessed plaintext.
//! * Erasure coding: `mini-erasure` (systematic Reed-Solomon). Placement:
//!   `mini-replication-policy`.
//!
//! What this is not: it is not anonymous (see the host/observer limits in
//! D-0720), the wire protocol between fetcher and host is new but carries only
//! public ciphertext requests, the hosts are not authenticated, there is no
//! discovery (the reader is given peer addresses), no repair of the swarm, no
//! incentives, and nothing here has been audited.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use did_mini::{Controller, Did};
use mini_bearer::{Bearer, Channel, Initiator, Responder, TcpBearer};
use mini_crypto::{AeadKey, AeadNonce, AeadSuite, KdfSuite};
use mini_erasure::{ErasureParams, Shard};
use mini_replication_policy::{plan_placement, ReplicationPlan};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{CliError, Result};
use crate::json::{CommandResult, JsonValue};

/// Largest stored blob (piece or encrypted manifest).
const MAX_BLOB: usize = mini_media::CHUNK_SIZE;
const TAG_LEN: usize = 16;
/// Plaintext bytes per chunk, so a sealed chunk is at most one media chunk.
const PLAIN_CHUNK: usize = mini_media::CHUNK_SIZE - TAG_LEN;
/// Limits a reader enforces on any manifest, whoever made it.
const MAX_DATA_SHARDS: usize = 16;
const MAX_PARITY_SHARDS: usize = 16;
const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
const HARD_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_HOSTS: usize = 64;
const MAX_PEERS: usize = 64;
const FRAME: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HOST_CONNECTIONS: usize = 8;
const AAD_WIRE: &[u8] = b"MINI/SWARM1 wire";
const AAD_CHUNK: &[u8] = b"MINI/SWARM1 chunk";
const AAD_MANIFEST: &[u8] = b"MINI/SWARM1 manifest";
const CAP_PREFIX: &str = "mnswarm-cap1-";
/// Environment variable read when no `--capability`/`--capability-file` given.
pub const ENV_CAPABILITY: &str = "MININET_SWARM_CAPABILITY";

fn usage(msg: impl std::fmt::Display) -> CliError {
    CliError::Usage(format!("swarm: {msg}"))
}
fn netfail(msg: impl std::fmt::Display) -> CliError {
    CliError::Sync(format!("swarm: {msg}"))
}
fn iofail(msg: impl std::fmt::Display) -> CliError {
    CliError::Io(format!("swarm: {msg}"))
}

// ---------------------------------------------------------------- encoding

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        if pair[0].is_ascii_uppercase() || pair[1].is_ascii_uppercase() {
            return None;
        }
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

// -------------------------------------------------------------- capability

/// The content key as a reader-held string. Never stored by hosts, never in a
/// manifest, never printed by `fetch`.
struct Capability([u8; 32]);

impl Capability {
    fn generate() -> Result<Self> {
        mini_crypto::random_32()
            .map(Capability)
            .map_err(|e| iofail(format!("no entropy: {e}")))
    }
    fn render(&self) -> String {
        format!("{CAP_PREFIX}{}", hex(&self.0))
    }
    fn parse(text: &str) -> Result<Self> {
        let body = text
            .trim()
            .strip_prefix(CAP_PREFIX)
            .ok_or_else(|| usage("capability is not a mnswarm-cap1 string"))?;
        let mut bytes = unhex32(body).ok_or_else(|| usage("capability is malformed"))?;
        let cap = Capability(bytes);
        bytes.zeroize();
        Ok(cap)
    }
    fn subkey(&self, info: &[u8]) -> Result<AeadKey> {
        KdfSuite::DEFAULT
            .derive_aead_key(None, &self.0, info, AeadSuite::DEFAULT)
            .map_err(|e| iofail(format!("key derivation: {e}")))
    }
    fn chunk_key(&self, index: u64, count: u64, total_len: u64) -> Result<AeadKey> {
        let mut info = Vec::with_capacity(40);
        info.extend_from_slice(b"MINI/SWARM1 chunk-key");
        info.extend_from_slice(&index.to_be_bytes());
        info.extend_from_slice(&count.to_be_bytes());
        info.extend_from_slice(&total_len.to_be_bytes());
        self.subkey(&info)
    }
    fn payload_tag_hasher(&self) -> Result<blake3::Hasher> {
        let mut key = KdfSuite::DEFAULT
            .derive_bytes(None, &self.0, b"MINI/SWARM1 payload-tag", 32)
            .map_err(|e| iofail(format!("key derivation: {e}")))?;
        let mut fixed = [0u8; 32];
        fixed.copy_from_slice(&key);
        key.zeroize();
        let hasher = blake3::Hasher::new_keyed(&fixed);
        fixed.zeroize();
        Ok(hasher)
    }
}

impl Drop for Capability {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Capability(redacted)")
    }
}

fn zero_nonce() -> Result<AeadNonce> {
    AeadNonce::from_bytes(&[0u8; 12]).map_err(|e| iofail(e.to_string()))
}

// ---------------------------------------------------------------- manifest

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupEntry {
    /// Total ciphertext bytes of the chunks in this group.
    ct_len: u64,
    /// Piece ids (hex BLAKE3), `data + parity` of them, in shard order.
    pieces: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    v: u32,
    data: u32,
    parity: u32,
    total_len: u64,
    chunks: u64,
    /// Keyed BLAKE3 of the whole plaintext, hex.
    tag: String,
    groups: Vec<GroupEntry>,
}

/// A manifest after every structural check, with ids parsed.
struct Checked {
    params: ErasureParams,
    total_len: u64,
    chunks: u64,
    tag: [u8; 32],
    groups: Vec<(u64, Vec<[u8; 32]>)>,
}

fn chunks_for(total_len: u64) -> u64 {
    total_len.div_ceil(PLAIN_CHUNK as u64).max(1)
}

/// Ciphertext length of chunk `index` of `chunks` for a payload of `total_len`.
fn chunk_ct_len(index: u64, chunks: u64, total_len: u64) -> u64 {
    if index + 1 < chunks {
        mini_media::CHUNK_SIZE as u64
    } else {
        total_len - (chunks - 1) * PLAIN_CHUNK as u64 + TAG_LEN as u64
    }
}

impl Manifest {
    fn check(&self, max_bytes: u64) -> Result<Checked> {
        let bad = |why: &str| usage(format!("manifest refused: {why}"));
        if self.v != 1 {
            return Err(bad("unknown version"));
        }
        let data = self.data as usize;
        let parity = self.parity as usize;
        if !(2..=MAX_DATA_SHARDS).contains(&data) || !(1..=MAX_PARITY_SHARDS).contains(&parity) {
            return Err(bad("erasure parameters outside the accepted range"));
        }
        let params = ErasureParams::new(data, parity).map_err(|_| bad("bad erasure parameters"))?;
        if self.total_len > max_bytes.min(HARD_MAX_BYTES) {
            return Err(bad("payload larger than the allowed limit"));
        }
        if self.chunks != chunks_for(self.total_len) {
            return Err(bad("chunk count does not match payload length"));
        }
        let expected_groups = self.chunks.div_ceil(data as u64);
        if self.groups.len() as u64 != expected_groups {
            return Err(bad("group count does not match chunk count"));
        }
        let tag = unhex32(&self.tag).ok_or_else(|| bad("malformed payload tag"))?;
        let mut groups = Vec::with_capacity(self.groups.len());
        for (g, entry) in self.groups.iter().enumerate() {
            let first = g as u64 * data as u64;
            let last = (first + data as u64).min(self.chunks);
            let expected: u64 = (first..last)
                .map(|i| chunk_ct_len(i, self.chunks, self.total_len))
                .sum();
            if entry.ct_len != expected {
                return Err(bad("group length does not match chunk layout"));
            }
            if entry.pieces.len() != params.total_shards() {
                return Err(bad("wrong number of pieces in a group"));
            }
            let mut ids = Vec::with_capacity(entry.pieces.len());
            for p in &entry.pieces {
                ids.push(unhex32(p).ok_or_else(|| bad("malformed piece id"))?);
            }
            groups.push((entry.ct_len, ids));
        }
        Ok(Checked {
            params,
            total_len: self.total_len,
            chunks: self.chunks,
            tag,
            groups,
        })
    }
}

fn seal_manifest(cap: &Capability, manifest: &Manifest) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(manifest).map_err(|e| iofail(e.to_string()))?;
    let blob = cap
        .subkey(b"MINI/SWARM1 manifest-key")?
        .encrypt(&zero_nonce()?, &json, AAD_MANIFEST)
        .map_err(|e| iofail(e.to_string()))?;
    if blob.len() > MAX_BLOB {
        return Err(usage(
            "the manifest would exceed the 1 MiB limit; publish a smaller file or use more data shards",
        ));
    }
    Ok(blob)
}

fn open_manifest(cap: &Capability, blob: &[u8]) -> Result<Manifest> {
    if blob.len() > MAX_BLOB {
        return Err(usage("manifest refused: larger than the 1 MiB limit"));
    }
    let json = cap
        .subkey(b"MINI/SWARM1 manifest-key")?
        .decrypt(&zero_nonce()?, blob, AAD_MANIFEST)
        .map_err(|_| {
            usage("the manifest did not authenticate: wrong capability, or a tampered manifest")
        })?;
    serde_json::from_slice(&json).map_err(|_| usage("manifest refused: not a swarm manifest"))
}

// --------------------------------------------------------------- placement

/// Placeholder holder identity for slot `i` of a publish. These are not
/// network identities; they only give `mini-replication-policy` distinct
/// holders to plan over.
fn holder_did(slot: usize) -> Result<Did> {
    let seed = |label: &str| {
        let mut h = blake3::Hasher::new();
        h.update(b"MINI/SWARM1 holder slot");
        h.update(label.as_bytes());
        h.update(&(slot as u64).to_be_bytes());
        *h.finalize().as_bytes()
    };
    Controller::incept_single_from_seeds(&seed("current"), &seed("next"))
        .map(|c| c.did())
        .map_err(|e| iofail(format!("holder identity: {e}")))
}

/// The enforced threshold: no holder may be assigned `data` or more pieces of
/// one group, because `data` pieces rebuild the group's ciphertext.
fn enforce_threshold(plan: &ReplicationPlan) -> Result<()> {
    let limit = plan.params.data_shards;
    let mut counts: Vec<(&Did, usize)> = Vec::new();
    for a in plan.assignments() {
        match counts.iter_mut().find(|(d, _)| **d == a.holder.0) {
            Some((_, n)) => *n += 1,
            None => counts.push((&a.holder.0, 1)),
        }
    }
    if counts.iter().any(|(_, n)| *n >= limit) {
        return Err(usage(
            "placement would give one host enough pieces to rebuild a group",
        ));
    }
    Ok(())
}

/// Host slot for each shard index of group `group` (hosts rotated by group so
/// load spreads): shard `s` goes to slot `(s + group) % hosts`.
fn place_group(params: ErasureParams, holders: &[Did], group: usize) -> Result<Vec<usize>> {
    let hosts = holders.len();
    let rotated: Vec<usize> = (0..hosts).map(|j| (j + group) % hosts).collect();
    let dids: Vec<Did> = rotated.iter().map(|&h| holders[h].clone()).collect();
    let plan = plan_placement(params, &dids).map_err(|e| usage(format!("placement: {e:?}")))?;
    enforce_threshold(&plan)?;
    (0..params.total_shards())
        .map(|s| {
            let holder = plan
                .holder_for(s)
                .ok_or_else(|| iofail("placement left a shard unassigned"))?;
            let pos = dids
                .iter()
                .position(|d| *d == holder.0)
                .ok_or_else(|| iofail("placement named an unknown holder"))?;
            Ok(rotated[pos])
        })
        .collect()
}

// ----------------------------------------------------------------- publish

struct PublishOptions {
    file: PathBuf,
    out: PathBuf,
    data: usize,
    parity: usize,
    hosts: usize,
}

struct Published {
    manifest_id: String,
    capability: String,
    host_dirs: Vec<PathBuf>,
    pieces: usize,
    groups: usize,
    total_len: u64,
    max_pieces_per_host_per_group: usize,
}

fn publish_file(opts: &PublishOptions) -> Result<Published> {
    let PublishOptions {
        file,
        out,
        data,
        parity,
        hosts,
    } = opts;
    let (data, parity, hosts) = (*data, *parity, *hosts);
    if !(2..=MAX_DATA_SHARDS).contains(&data) {
        return Err(usage(format!(
            "--data must be 2..={MAX_DATA_SHARDS}: with 1 a single piece rebuilds a group"
        )));
    }
    if !(1..=MAX_PARITY_SHARDS).contains(&parity) {
        return Err(usage(format!("--parity must be 1..={MAX_PARITY_SHARDS}")));
    }
    let params = ErasureParams::new(data, parity).map_err(|e| usage(e.to_string()))?;
    let n = params.total_shards();
    if hosts < n || hosts > MAX_HOSTS {
        return Err(usage(format!(
            "--hosts must be {n}..={MAX_HOSTS}: every piece of a group goes to its own host"
        )));
    }
    let meta = fs::symlink_metadata(file).map_err(iofail)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(usage("the input must be a regular, non-symlink file"));
    }
    let total_len = meta.len();
    if total_len > HARD_MAX_BYTES {
        return Err(usage("the input exceeds the 2 GiB limit"));
    }
    if out.exists() && fs::read_dir(out).map_err(iofail)?.next().is_some() {
        return Err(usage("--out must not exist or must be empty"));
    }
    let holders: Vec<Did> = (0..hosts).map(holder_did).collect::<Result<_>>()?;
    let host_dirs: Vec<PathBuf> = (1..=hosts).map(|i| out.join(format!("host-{i}"))).collect();
    for d in &host_dirs {
        fs::create_dir_all(d).map_err(iofail)?;
    }

    let cap = Capability::generate()?;
    let chunks = chunks_for(total_len);
    let group_count = chunks.div_ceil(data as u64) as usize;
    let mut hasher = cap.payload_tag_hasher()?;
    let nonce = zero_nonce()?;
    let mut input = File::open(file).map_err(iofail)?;
    let mut entries = Vec::with_capacity(group_count);
    let mut pieces = 0usize;
    let mut worst = 0usize;
    let mut buf = vec![0u8; PLAIN_CHUNK];
    for g in 0..group_count {
        let first = g as u64 * data as u64;
        let last = (first + data as u64).min(chunks);
        let mut group_ct: Vec<u8> = Vec::new();
        for idx in first..last {
            let want = if idx + 1 < chunks {
                PLAIN_CHUNK
            } else {
                (total_len - idx * PLAIN_CHUNK as u64) as usize
            };
            input.read_exact(&mut buf[..want]).map_err(|_| {
                usage("the input file changed while it was being read; publish again")
            })?;
            hasher.update(&buf[..want]);
            let sealed = cap
                .chunk_key(idx, chunks, total_len)?
                .encrypt(&nonce, &buf[..want], AAD_CHUNK)
                .map_err(|e| iofail(e.to_string()))?;
            group_ct.extend_from_slice(&sealed);
        }
        let encoded = mini_erasure::encode(&group_ct, params).map_err(|e| iofail(e.to_string()))?;
        let slots = place_group(params, &holders, g)?;
        let mut per_host = vec![0usize; hosts];
        let mut ids = Vec::with_capacity(n);
        for shard in &encoded.shards {
            let id = blake3::hash(&shard.bytes);
            let slot = slots[shard.index];
            per_host[slot] += 1;
            fs::write(host_dirs[slot].join(id.to_hex().as_str()), &shard.bytes).map_err(iofail)?;
            ids.push(id.to_hex().to_string());
            pieces += 1;
        }
        worst = worst.max(per_host.iter().copied().max().unwrap_or(0));
        entries.push(GroupEntry {
            ct_len: group_ct.len() as u64,
            pieces: ids,
        });
    }
    let mut probe = [0u8; 1];
    if input.read(&mut probe).map_err(iofail)? != 0 {
        return Err(usage(
            "the input file changed while it was being read; publish again",
        ));
    }
    buf.zeroize();

    let manifest = Manifest {
        v: 1,
        data: data as u32,
        parity: parity as u32,
        total_len,
        chunks,
        tag: hex(hasher.finalize().as_bytes()),
        groups: entries,
    };
    let blob = seal_manifest(&cap, &manifest)?;
    let manifest_id = blake3::hash(&blob).to_hex().to_string();
    for d in &host_dirs {
        fs::write(d.join(&manifest_id), &blob).map_err(iofail)?;
    }
    Ok(Published {
        manifest_id,
        capability: cap.render(),
        host_dirs,
        pieces,
        groups: group_count,
        total_len,
        max_pieces_per_host_per_group: worst,
    })
}

// -------------------------------------------------------------------- wire

enum Served {
    Missing,
    TooLarge,
    Found(Vec<u8>),
}

fn seal(chan: &mut Channel, plaintext: &[u8]) -> Result<Vec<u8>> {
    chan.seal(plaintext, AAD_WIRE).map_err(netfail)
}

fn open(chan: &mut Channel, frame: &[u8], max: usize) -> Result<Vec<u8>> {
    if frame.len() > max + 64 {
        return Err(netfail("frame exceeds limit"));
    }
    let plain = chan.open(frame, AAD_WIRE).map_err(netfail)?;
    if plain.len() > max {
        return Err(netfail("message exceeds limit"));
    }
    Ok(plain)
}

fn load_blob(dir: &Path, id: &[u8; 32], max_len: usize) -> Served {
    let path = dir.join(hex(id));
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Served::Missing;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Served::Missing;
    }
    if meta.len() as usize > MAX_BLOB.min(max_len) {
        return Served::TooLarge;
    }
    let Ok(bytes) = fs::read(&path) else {
        return Served::Missing;
    };
    // A host never serves rotted bytes under an id they do not hash to.
    if blake3::hash(&bytes).as_bytes() != id {
        return Served::Missing;
    }
    Served::Found(bytes)
}

fn serve_connection(dir: &Path, stream: TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(iofail)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(iofail)?;
    let mut bearer = TcpBearer::from_stream(stream).map_err(netfail)?;
    let hello = bearer.recv().map_err(netfail)?;
    let (mut chan, response) = Responder::respond_default(&hello).map_err(netfail)?;
    bearer.send(&response).map_err(netfail)?;
    let frame = bearer.recv().map_err(netfail)?;
    let request = open(&mut chan, &frame, 64)?;
    if request.len() != 37 || request[0] != 1 {
        return Err(netfail("malformed request"));
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&request[1..33]);
    let max_len = u32::from_be_bytes([request[33], request[34], request[35], request[36]]) as usize;
    let (status, body) = match load_blob(dir, &id, max_len) {
        Served::Found(bytes) => (0u8, bytes),
        Served::Missing => (1u8, Vec::new()),
        Served::TooLarge => (2u8, Vec::new()),
    };
    let mut header = vec![status];
    header.extend_from_slice(&(body.len() as u64).to_be_bytes());
    let sealed = seal(&mut chan, &header)?;
    bearer.send(&sealed).map_err(netfail)?;
    for part in body.chunks(FRAME) {
        let sealed = seal(&mut chan, part)?;
        bearer.send(&sealed).map_err(netfail)?;
    }
    Ok(())
}

/// Accept connections on `listener`, serving each from `dir` on its own
/// thread (at most [`MAX_HOST_CONNECTIONS`] at once). `repeat == 0` serves
/// until the process is stopped; otherwise it stops after that many accepted
/// connections.
fn host_loop(dir: &Path, listener: TcpListener, repeat: u32) -> Result<String> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    let mut accepted = 0u32;
    loop {
        let (stream, _) = listener.accept().map_err(|e| iofail(e.to_string()))?;
        if active.load(Ordering::SeqCst) >= MAX_HOST_CONNECTIONS {
            drop(stream);
            continue;
        }
        accepted += 1;
        active.fetch_add(1, Ordering::SeqCst);
        let dir = dir.to_path_buf();
        let counter = active.clone();
        handles.push(std::thread::spawn(move || {
            let result = serve_connection(&dir, stream);
            counter.fetch_sub(1, Ordering::SeqCst);
            result
        }));
        if repeat != 0 && accepted >= repeat {
            break;
        }
    }
    let mut failed = 0;
    for h in handles {
        if !matches!(h.join(), Ok(Ok(()))) {
            failed += 1;
        }
    }
    Ok(format!(
        "served {accepted} connection(s); {failed} did not complete"
    ))
}

// The reasons are kept for debugging but deliberately never printed or logged:
// they can carry a peer address.
#[derive(Debug)]
#[allow(dead_code)]
enum PieceError {
    /// The route could not be opened at all.
    Dial(String),
    /// The peer said it does not have it (or would not send it).
    Missing,
    /// The peer sent something wrong or misbehaved.
    Bad(String),
}

/// One request over one fresh connection. In anonymous mode the connection is
/// a new SOCKS5 CONNECT with its own random isolation token (`mini-anon`
/// generates a fresh one per dial), and there is no direct fallback.
fn request_blob(
    addr: &str,
    id: &[u8; 32],
    max_len: usize,
    allow_direct: bool,
    deadline: Instant,
) -> std::result::Result<Vec<u8>, PieceError> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| PieceError::Dial("operation deadline exhausted".into()))?;
    let stream =
        match crate::transport::anon_dial(addr).map_err(|e| PieceError::Dial(e.to_string()))? {
            Some(s) => s,
            None => {
                if crate::transport::is_anonymous() || !allow_direct {
                    // Never reached in anonymous mode; refuse rather than dial.
                    return Err(PieceError::Dial("direct dial refused".into()));
                }
                let sock: SocketAddr = addr
                    .parse()
                    .map_err(|_| PieceError::Dial("direct mode needs a numeric IP:port".into()))?;
                crate::transport::direct_connect(&sock, left.min(Duration::from_secs(10)))
                    .map_err(|e| PieceError::Dial(e.to_string()))?
            }
        };
    let io = left.min(IO_TIMEOUT);
    let bad = |e: &dyn std::fmt::Display| PieceError::Bad(e.to_string());
    stream.set_read_timeout(Some(io)).map_err(|e| bad(&e))?;
    stream.set_write_timeout(Some(io)).map_err(|e| bad(&e))?;
    let mut bearer = TcpBearer::from_stream(stream).map_err(|e| bad(&e))?;
    let (initiator, hello) = Initiator::start_default().map_err(|e| bad(&e))?;
    bearer.send(&hello).map_err(|e| bad(&e))?;
    let response = bearer.recv().map_err(|e| bad(&e))?;
    let mut chan = initiator.finish(&response).map_err(|e| bad(&e))?;
    let mut request = vec![1u8];
    request.extend_from_slice(id);
    request.extend_from_slice(&(max_len.min(MAX_BLOB) as u32).to_be_bytes());
    let sealed = chan.seal(&request, AAD_WIRE).map_err(|e| bad(&e))?;
    bearer.send(&sealed).map_err(|e| bad(&e))?;
    let frame = bearer.recv().map_err(|e| bad(&e))?;
    let header = open(&mut chan, &frame, 16).map_err(|e| bad(&e))?;
    if header.len() != 9 {
        return Err(PieceError::Bad("malformed header".into()));
    }
    match header[0] {
        0 => {}
        1 | 2 => return Err(PieceError::Missing),
        _ => return Err(PieceError::Bad("unknown status".into())),
    }
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&header[1..9]);
    let len = u64::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > max_len.min(MAX_BLOB) {
        return Err(PieceError::Bad("announced length outside the limit".into()));
    }
    let mut body = Vec::with_capacity(len);
    while body.len() < len {
        if Instant::now() >= deadline {
            return Err(PieceError::Bad("deadline exhausted".into()));
        }
        let frame = bearer.recv().map_err(|e| bad(&e))?;
        let part = open(&mut chan, &frame, FRAME).map_err(|e| bad(&e))?;
        if part.is_empty() || body.len() + part.len() > len {
            return Err(PieceError::Bad("invalid data frame length".into()));
        }
        body.extend_from_slice(&part);
    }
    if blake3::hash(&body).as_bytes() != id {
        return Err(PieceError::Bad("content id mismatch".into()));
    }
    Ok(body)
}

// ------------------------------------------------------------------- fetch

struct FetchOptions {
    manifest_id: [u8; 32],
    capability: Capability,
    peers: Vec<String>,
    out: PathBuf,
    max_bytes: u64,
    concurrency: usize,
    timeout: Duration,
    allow_direct: bool,
}

#[derive(Default, Debug)]
struct Stats {
    attempts: AtomicUsize,
    corrupt: AtomicUsize,
    withheld: AtomicUsize,
    dial_failures: AtomicUsize,
}

#[derive(Debug)]
struct Fetched {
    bytes: u64,
    groups: usize,
    pieces: usize,
    decoded_groups: usize,
    peers_used: usize,
    stats: Stats,
}

struct Ctx<'a> {
    opts: &'a FetchOptions,
    deadline: Instant,
    stats: Stats,
    dead: Vec<AtomicBool>,
    used: Mutex<HashSet<usize>>,
}

impl Ctx<'_> {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// One shard: ask the planned peer first (`(shard + group) % peers`, the
    /// same rotation `publish` placed it by), then the others in order.
    fn fetch_piece(
        &self,
        group: usize,
        shard: usize,
        id: &[u8; 32],
        want_len: usize,
    ) -> Option<Vec<u8>> {
        let peers = &self.opts.peers;
        for off in 0..peers.len() {
            if self.expired() {
                return None;
            }
            let p = (shard + group + off) % peers.len();
            if self.dead[p].load(Ordering::SeqCst) {
                continue;
            }
            self.stats.attempts.fetch_add(1, Ordering::SeqCst);
            match request_blob(
                &peers[p],
                id,
                want_len,
                self.opts.allow_direct,
                self.deadline,
            ) {
                Ok(bytes) if bytes.len() == want_len => {
                    self.used
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(p);
                    return Some(bytes);
                }
                Ok(_) => {
                    self.stats.corrupt.fetch_add(1, Ordering::SeqCst);
                }
                Err(PieceError::Missing) => {
                    self.stats.withheld.fetch_add(1, Ordering::SeqCst);
                }
                Err(PieceError::Bad(_)) => {
                    self.stats.corrupt.fetch_add(1, Ordering::SeqCst);
                }
                Err(PieceError::Dial(_)) => {
                    self.stats.dial_failures.fetch_add(1, Ordering::SeqCst);
                    self.dead[p].store(true, Ordering::SeqCst);
                }
            }
        }
        None
    }
}

struct PartialFile {
    path: PathBuf,
    keep: bool,
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn fetch_swarm(opts: &FetchOptions) -> Result<Fetched> {
    if opts.peers.is_empty() || opts.peers.len() > MAX_PEERS {
        return Err(usage(format!("give 1..={MAX_PEERS} --peer addresses")));
    }
    let distinct: HashSet<&String> = opts.peers.iter().collect();
    if distinct.len() != opts.peers.len() {
        return Err(usage("duplicate --peer: each peer must be listed once"));
    }
    if !crate::transport::is_anonymous() && !opts.allow_direct {
        return Err(usage(
            "refusing to fetch without --anon-socks: a direct fetch shows your address to every host (pass --allow-direct only for local tests)",
        ));
    }
    if opts.out.exists() {
        return Err(usage("--out already exists; refusing to overwrite"));
    }
    let ctx = Ctx {
        opts,
        deadline: Instant::now() + opts.timeout,
        stats: Stats::default(),
        dead: (0..opts.peers.len())
            .map(|_| AtomicBool::new(false))
            .collect(),
        used: Mutex::new(HashSet::new()),
    };

    // The manifest: a content-addressed, encrypted blob any peer may hold.
    let mut blob = None;
    for off in 0..opts.peers.len() {
        if ctx.expired() {
            break;
        }
        ctx.stats.attempts.fetch_add(1, Ordering::SeqCst);
        match request_blob(
            &opts.peers[off],
            &opts.manifest_id,
            MAX_BLOB,
            opts.allow_direct,
            ctx.deadline,
        ) {
            Ok(b) => {
                ctx.used
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(off);
                blob = Some(b);
                break;
            }
            Err(PieceError::Dial(_)) => {
                ctx.stats.dial_failures.fetch_add(1, Ordering::SeqCst);
            }
            Err(PieceError::Missing) => {
                ctx.stats.withheld.fetch_add(1, Ordering::SeqCst);
            }
            Err(PieceError::Bad(_)) => {
                ctx.stats.corrupt.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
    let blob = blob.ok_or_else(|| netfail("no peer returned the manifest"))?;
    let manifest = open_manifest(&opts.capability, &blob)?.check(opts.max_bytes)?;

    let parent = opts
        .out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = opts
        .out
        .file_name()
        .ok_or_else(|| usage("--out needs a file name"))?
        .to_string_lossy()
        .to_string();
    let mut nonce_bytes = [0u8; 4];
    nonce_bytes.copy_from_slice(&mini_crypto::random_32().map_err(|e| iofail(e.to_string()))?[..4]);
    let partial_path = parent.join(format!(".{name}.swarm-partial-{}", hex(&nonce_bytes)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&partial_path).map_err(iofail)?;
    let mut partial = PartialFile {
        path: partial_path,
        keep: false,
    };

    let k = manifest.params.data_shards;
    let n = manifest.params.total_shards();
    let nonce = zero_nonce()?;
    let mut hasher = opts.capability.payload_tag_hasher()?;
    let mut pieces = 0usize;
    let mut decoded = 0usize;
    let mut written = 0u64;
    for (g, (ct_len, ids)) in manifest.groups.iter().enumerate() {
        let shard_len = (*ct_len as usize).div_ceil(k);
        let slots: Mutex<Vec<Option<Shard>>> = Mutex::new(vec![None; n]);
        let next = AtomicUsize::new(0);
        let got = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..opts.concurrency.min(k) {
                s.spawn(|| loop {
                    if got.load(Ordering::SeqCst) >= k || ctx.expired() {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= n {
                        break;
                    }
                    if let Some(bytes) = ctx.fetch_piece(g, i, &ids[i], shard_len) {
                        slots.lock().unwrap_or_else(|e| e.into_inner())[i] =
                            Some(Shard { index: i, bytes });
                        got.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        let slots = slots.into_inner().unwrap_or_else(|e| e.into_inner());
        let have = slots.iter().flatten().count();
        if have < k {
            return Err(netfail(format!(
                "group {g}: only {have} verified pieces of the {k} needed (the rest were missing, corrupt or unreachable)"
            )));
        }
        pieces += have;
        if slots[..k].iter().any(Option::is_none) {
            decoded += 1;
        }
        let ct = mini_erasure::reconstruct(manifest.params, &slots, *ct_len as usize)
            .map_err(|e| netfail(format!("group {g}: erasure decoding failed: {e}")))?;
        drop(slots);
        let first = g as u64 * k as u64;
        let last = (first + k as u64).min(manifest.chunks);
        let mut pos = 0usize;
        for idx in first..last {
            let len = chunk_ct_len(idx, manifest.chunks, manifest.total_len) as usize;
            let plain = opts
                .capability
                .chunk_key(idx, manifest.chunks, manifest.total_len)?
                .decrypt(&nonce, &ct[pos..pos + len], AAD_CHUNK)
                .map_err(|_| {
                    netfail(format!(
                        "chunk {idx} failed authentication: wrong capability or tampered data; nothing was written to the output"
                    ))
                })?;
            pos += len;
            hasher.update(&plain);
            file.write_all(&plain).map_err(iofail)?;
            written += plain.len() as u64;
        }
    }
    if written != manifest.total_len {
        return Err(netfail("decrypted length does not match the manifest"));
    }
    // blake3::Hash equality is constant time.
    if blake3::Hash::from(manifest.tag) != hasher.finalize() {
        return Err(netfail(
            "whole-payload check failed: the manifest's digest does not match the decrypted data; nothing was written to the output",
        ));
    }
    file.sync_all().map_err(iofail)?;
    drop(file);
    fs::rename(&partial.path, &opts.out).map_err(iofail)?;
    partial.keep = true;
    let peers_used = ctx.used.lock().unwrap_or_else(|e| e.into_inner()).len();
    Ok(Fetched {
        bytes: written,
        groups: manifest.groups.len(),
        pieces,
        decoded_groups: decoded,
        peers_used,
        stats: ctx.stats,
    })
}

// --------------------------------------------------------------- dispatch

struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, key: &str) -> Result<Option<String>> {
        let Some(i) = self.0.iter().position(|a| a == key) else {
            return Ok(None);
        };
        if i + 1 >= self.0.len() {
            return Err(usage(format!("{key} needs a value")));
        }
        self.0.remove(i);
        Ok(Some(self.0.remove(i)))
    }
    fn multi(&mut self, key: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        while let Some(v) = self.flag(key)? {
            out.push(v);
        }
        Ok(out)
    }
    fn switch(&mut self, key: &str) -> bool {
        match self.0.iter().position(|a| a == key) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }
    fn number<T: std::str::FromStr>(&mut self, key: &str) -> Result<Option<T>> {
        self.flag(key)?
            .map(|v| v.parse().map_err(|_| usage(format!("bad {key}"))))
            .transpose()
    }
    fn finish(self) -> Result<Vec<String>> {
        if let Some(a) = self.0.iter().find(|a| a.starts_with("--")) {
            return Err(usage(format!("unknown option {a}")));
        }
        Ok(self.0)
    }
}

pub fn dispatch(args: Vec<String>, json: bool) -> Result<String> {
    let mut args = Args(args);
    if args.0.is_empty() {
        return Err(usage("needs a command: publish | host | fetch"));
    }
    let verb = args.0.remove(0);
    match verb.as_str() {
        "publish" => cmd_publish(args, json),
        "host" => cmd_host(args, json),
        "fetch" => cmd_fetch(args, json),
        other => Err(usage(format!("unknown command {other:?}"))),
    }
}

fn cmd_publish(mut args: Args, json: bool) -> Result<String> {
    let out = args
        .flag("--out")?
        .ok_or_else(|| usage("publish needs --out DIR"))?;
    let data = args.number::<usize>("--data")?.unwrap_or(3);
    let parity = args.number::<usize>("--parity")?.unwrap_or(2);
    let hosts = args.number::<usize>("--hosts")?.unwrap_or(data + parity);
    let rest = args.finish()?;
    let [file] = rest.as_slice() else {
        return Err(usage("publish needs exactly one FILE"));
    };
    let done = publish_file(&PublishOptions {
        file: PathBuf::from(file),
        out: PathBuf::from(out),
        data,
        parity,
        hosts,
    })?;
    let dirs: Vec<String> = done
        .host_dirs
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    let human = format!(
        "published {} bytes as {} piece(s) in {} group(s) for {} host(s) ({data}-of-{} per group)\nmanifest id: {}\ncapability:  {}\nGive the capability only to the intended reader, over a different channel from the manifest id. It is the only thing that can decrypt; hosts never need it.\nHost directories (give each to a different host; serve with `mini swarm host --dir DIR`):\n  {}\nAt most {} piece(s) of any group sit on one host; {data} rebuild a group.\nNot anonymous by itself, not audited; see D-0720.",
        done.total_len,
        done.pieces,
        done.groups,
        done.host_dirs.len(),
        data + parity,
        done.manifest_id,
        done.capability,
        dirs.join("\n  "),
        done.max_pieces_per_host_per_group,
    );
    Ok(CommandResult::new(human)
        .field("manifest_id", JsonValue::str(done.manifest_id))
        .field("capability", JsonValue::str(done.capability))
        .field("bytes", JsonValue::num(done.total_len))
        .field("pieces", JsonValue::num(done.pieces as u64))
        .field("groups", JsonValue::num(done.groups as u64))
        .field("data_shards", JsonValue::num(data as u64))
        .field("parity_shards", JsonValue::num(parity as u64))
        .field("hosts", JsonValue::num(done.host_dirs.len() as u64))
        .field(
            "max_pieces_per_host_per_group",
            JsonValue::num(done.max_pieces_per_host_per_group as u64),
        )
        .field("host_dirs", JsonValue::strs(dirs))
        .render(json, "swarm.publish"))
}

fn cmd_host(mut args: Args, json: bool) -> Result<String> {
    let dir = PathBuf::from(
        args.flag("--dir")?
            .ok_or_else(|| usage("host needs --dir DIR"))?,
    );
    let onion = args.switch("--onion");
    let control = args.flag("--tor-control")?;
    let cookie = args.flag("--tor-cookie")?;
    let onion_port = args.number::<u16>("--onion-port")?;
    let addr = args.flag("--addr")?;
    let repeat = args.number::<u32>("--repeat")?.unwrap_or(0);
    if !args.finish()?.is_empty() {
        return Err(usage("unexpected argument"));
    }
    let meta = fs::symlink_metadata(&dir).map_err(iofail)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(usage("--dir must be a real directory"));
    }
    let summary = if onion {
        if addr.is_some() {
            return Err(usage(
                "--onion serves on its own loopback listener; do not pass --addr",
            ));
        }
        let control = control
            .ok_or_else(|| usage("--onion needs --tor-control 127.0.0.1:PORT"))?
            .parse::<SocketAddr>()
            .map_err(|_| usage("--tor-control must be a numeric loopback address"))?;
        let options = crate::sync::OnionOptions {
            control,
            cookie: cookie.map(PathBuf::from),
            virtual_port: onion_port.filter(|p| *p != 0).unwrap_or(4455),
        };
        crate::sync::with_onion_listener(&options, |l| host_loop(&dir, l, repeat))?
    } else {
        if control.is_some() || cookie.is_some() || onion_port.is_some() {
            return Err(usage(
                "--tor-control, --tor-cookie and --onion-port need --onion",
            ));
        }
        let addr = addr.ok_or_else(|| usage("host needs --addr (or --onion)"))?;
        let listener = crate::transport::bind(&addr)?;
        host_loop(&dir, listener, repeat)?
    };
    Ok(CommandResult::new(summary.clone())
        .field("summary", JsonValue::str(summary))
        .render(json, "swarm.host"))
}

fn read_capability(args: &mut Args) -> Result<Capability> {
    let inline = args.flag("--capability")?;
    let path = args.flag("--capability-file")?;
    let text = match (inline, path) {
        (Some(_), Some(_)) => return Err(usage("give --capability or --capability-file, not both")),
        (Some(t), None) => t,
        (None, Some(p)) => {
            let meta = fs::symlink_metadata(&p).map_err(iofail)?;
            if !meta.is_file() || meta.len() > 512 {
                return Err(usage("--capability-file must be a small regular file"));
            }
            fs::read_to_string(&p).map_err(iofail)?
        }
        (None, None) => std::env::var(ENV_CAPABILITY)
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                usage(format!(
                    "fetch needs --capability-file FILE (preferred), --capability, or {ENV_CAPABILITY}"
                ))
            })?,
    };
    Capability::parse(&text)
}

fn cmd_fetch(mut args: Args, json: bool) -> Result<String> {
    let capability = read_capability(&mut args)?;
    let manifest = args
        .flag("--manifest")?
        .ok_or_else(|| usage("fetch needs --manifest ID"))?;
    let manifest_id = unhex32(&manifest)
        .ok_or_else(|| usage("--manifest must be 64 lowercase hex characters"))?;
    let peers = args.multi("--peer")?;
    let out = args
        .flag("--out")?
        .ok_or_else(|| usage("fetch needs --out FILE"))?;
    let max_bytes = args
        .number::<u64>("--max-bytes")?
        .unwrap_or(DEFAULT_MAX_BYTES);
    let concurrency = args.number::<usize>("--concurrency")?.unwrap_or(4);
    let timeout = args.number::<u64>("--timeout-secs")?.unwrap_or(900);
    let allow_direct = args.switch("--allow-direct");
    if !args.finish()?.is_empty() {
        return Err(usage("unexpected argument"));
    }
    if !(1..=8).contains(&concurrency) {
        return Err(usage("--concurrency must be 1..=8"));
    }
    if !(1..=7200).contains(&timeout) {
        return Err(usage("--timeout-secs must be 1..=7200"));
    }
    if max_bytes == 0 || max_bytes > HARD_MAX_BYTES {
        return Err(usage("--max-bytes must be 1..=2147483648"));
    }
    let anonymous = crate::transport::is_anonymous();
    let done = fetch_swarm(&FetchOptions {
        manifest_id,
        capability,
        peers,
        out: PathBuf::from(&out),
        max_bytes,
        concurrency,
        timeout: Duration::from_secs(timeout),
        allow_direct,
    })?;
    let route = if anonymous {
        "each piece over its own SOCKS5 connection with its own isolation token"
    } else {
        "DIRECT connections (no proxy): every host saw your address"
    };
    let human = format!(
        "fetched {} bytes to {out}\n{} piece(s) in {} group(s) from {} peer(s); {} group(s) needed erasure decoding\nrejected: {} corrupt, {} missing, {} unreachable; {} request(s) in all\nroute: {route}\nWhole-payload check passed. Not an anonymity guarantee; see D-0720.",
        done.bytes,
        done.pieces,
        done.groups,
        done.peers_used,
        done.decoded_groups,
        done.stats.corrupt.load(Ordering::SeqCst),
        done.stats.withheld.load(Ordering::SeqCst),
        done.stats.dial_failures.load(Ordering::SeqCst),
        done.stats.attempts.load(Ordering::SeqCst),
    );
    Ok(CommandResult::new(human)
        .field("bytes", JsonValue::num(done.bytes))
        .field("out", JsonValue::str(out))
        .field("groups", JsonValue::num(done.groups as u64))
        .field("pieces", JsonValue::num(done.pieces as u64))
        .field("peers_used", JsonValue::num(done.peers_used as u64))
        .field("decoded_groups", JsonValue::num(done.decoded_groups as u64))
        .field(
            "corrupt_rejected",
            JsonValue::num(done.stats.corrupt.load(Ordering::SeqCst) as u64),
        )
        .field(
            "missing",
            JsonValue::num(done.stats.withheld.load(Ordering::SeqCst) as u64),
        )
        .field(
            "unreachable",
            JsonValue::num(done.stats.dial_failures.load(Ordering::SeqCst) as u64),
        )
        .field(
            "requests",
            JsonValue::num(done.stats.attempts.load(Ordering::SeqCst) as u64),
        )
        .field("anonymous_route", JsonValue::Bool(anonymous))
        .render(json, "swarm.fetch"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn chunk_lengths_add_up() {
        for total in [
            0u64,
            1,
            PLAIN_CHUNK as u64,
            PLAIN_CHUNK as u64 + 1,
            5_000_000,
        ] {
            let chunks = chunks_for(total);
            let sum: u64 = (0..chunks).map(|i| chunk_ct_len(i, chunks, total)).sum();
            assert_eq!(sum, total + chunks * TAG_LEN as u64, "total {total}");
        }
    }

    #[test]
    fn chunk_subkeys_differ_by_index_count_and_length() {
        let cap = Capability([7u8; 32]);
        let key = |i, c, t| cap.chunk_key(i, c, t).unwrap().to_key_bytes();
        let base = key(0, 3, 100);
        assert_ne!(base, key(1, 3, 100));
        assert_ne!(base, key(0, 4, 100));
        assert_ne!(base, key(0, 3, 101));
        assert_eq!(base, key(0, 3, 100));
    }

    #[test]
    fn capability_round_trips_and_rejects_junk() {
        let cap = Capability::generate().unwrap();
        let text = cap.render();
        assert_eq!(Capability::parse(&text).unwrap().0, cap.0);
        assert_eq!(format!("{cap:?}"), "Capability(redacted)");
        for bad in [
            "",
            "mnswarm-cap1-zz",
            "other-prefix-00",
            &text[..text.len() - 1],
        ] {
            assert!(Capability::parse(bad).is_err(), "{bad}");
        }
        let upper = text.to_uppercase().replace("MNSWARM-CAP1-", CAP_PREFIX);
        assert!(Capability::parse(&upper).is_err());
    }

    #[test]
    fn placement_never_gives_a_host_data_pieces_of_a_group() {
        for (data, parity, hosts) in [(2usize, 1usize, 3usize), (3, 2, 5), (3, 2, 9), (4, 4, 8)] {
            let params = ErasureParams::new(data, parity).unwrap();
            let holders: Vec<Did> = (0..hosts).map(|i| holder_did(i).unwrap()).collect();
            let mut totals = vec![0usize; hosts];
            for g in 0..hosts * 2 {
                let slots = place_group(params, &holders, g).unwrap();
                assert_eq!(slots.len(), data + parity);
                let mut per = vec![0usize; hosts];
                for s in slots {
                    per[s] += 1;
                    totals[s] += 1;
                }
                assert!(
                    per.iter().all(|c| *c < data),
                    "{data}+{parity}/{hosts} g{g}"
                );
            }
            // Rotation spreads the load: no host is starved.
            assert!(totals.iter().all(|t| *t > 0));
        }
        // Too few hosts for one piece each is refused, never doubled up.
        let params = ErasureParams::new(3, 2).unwrap();
        let holders: Vec<Did> = (0..4).map(|i| holder_did(i).unwrap()).collect();
        assert!(place_group(params, &holders, 0).is_err());
    }

    #[test]
    fn manifest_checks_refuse_inconsistent_layouts() {
        let good = Manifest {
            v: 1,
            data: 2,
            parity: 1,
            total_len: 10,
            chunks: 1,
            tag: hex(&[0u8; 32]),
            groups: vec![GroupEntry {
                ct_len: 10 + TAG_LEN as u64,
                pieces: vec![hex(&[1u8; 32]), hex(&[2u8; 32]), hex(&[3u8; 32])],
            }],
        };
        assert!(good.check(1 << 20).is_ok());
        assert!(good.check(5).is_err(), "over the reader's byte limit");
        let mut m = good.clone();
        m.data = 1;
        assert!(m.check(1 << 20).is_err(), "k = 1 is plain replication");
        let mut m = good.clone();
        m.data = 200;
        assert!(
            m.check(1 << 20).is_err(),
            "too many shards for memory bound"
        );
        let mut m = good.clone();
        m.chunks = 2;
        assert!(m.check(1 << 20).is_err());
        let mut m = good.clone();
        m.groups[0].ct_len += 1;
        assert!(m.check(1 << 20).is_err());
        let mut m = good.clone();
        m.groups[0].pieces.pop();
        assert!(m.check(1 << 20).is_err());
        let mut m = good.clone();
        m.groups[0].pieces[0] = "XYZ".into();
        assert!(m.check(1 << 20).is_err());
        let mut m = good;
        m.v = 2;
        assert!(m.check(1 << 20).is_err());
    }

    #[test]
    fn manifest_blob_has_no_key_and_needs_the_capability() {
        let dir = tmp();
        let input = dir.path().join("in.bin");
        fs::write(&input, b"hello swarm").unwrap();
        let p = publish_file(&PublishOptions {
            file: input,
            out: dir.path().join("out"),
            data: 2,
            parity: 1,
            hosts: 3,
        })
        .unwrap();
        let cap = Capability::parse(&p.capability).unwrap();
        let blob = fs::read(p.host_dirs[0].join(&p.manifest_id)).unwrap();
        assert_eq!(blake3::hash(&blob).to_hex().as_str(), p.manifest_id);
        assert!(open_manifest(&cap, &blob).is_ok());
        let other = Capability::generate().unwrap();
        assert!(open_manifest(&other, &blob).is_err());
        // Neither the key bytes nor their hex appear in any stored file.
        for d in &p.host_dirs {
            for e in fs::read_dir(d).unwrap() {
                let bytes = fs::read(e.unwrap().path()).unwrap();
                assert!(!bytes.windows(32).any(|w| w == cap.0));
                let text = hex(&cap.0);
                assert!(!bytes.windows(64).any(|w| w == text.as_bytes()));
            }
        }
    }

    fn host(dir: &Path) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dir = dir.to_path_buf();
        std::thread::spawn(move || {
            let _ = host_loop(&dir, listener, 0);
        });
        addr
    }

    fn fetch_opts(p: &Published, peers: Vec<String>, out: PathBuf, cap: &str) -> FetchOptions {
        FetchOptions {
            manifest_id: unhex32(&p.manifest_id).unwrap(),
            capability: Capability::parse(cap).unwrap(),
            peers,
            out,
            max_bytes: DEFAULT_MAX_BYTES,
            concurrency: 3,
            timeout: Duration::from_secs(30),
            allow_direct: true,
        }
    }

    #[test]
    fn in_process_round_trip_survives_a_lost_host_and_rejects_bad_manifests() {
        let dir = tmp();
        let input = dir.path().join("in.bin");
        // Three groups' worth at 2-of-3, plus a short tail.
        let mut data = vec![0u8; PLAIN_CHUNK * 5 + 123];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 31 % 251) as u8;
        }
        fs::write(&input, &data).unwrap();
        let p = publish_file(&PublishOptions {
            file: input,
            out: dir.path().join("out"),
            data: 2,
            parity: 1,
            hosts: 3,
        })
        .unwrap();
        assert!(p.max_pieces_per_host_per_group < 2);
        assert_eq!(p.groups, 3);
        let addrs: Vec<String> = p.host_dirs.iter().map(|d| host(d)).collect();

        // All hosts up.
        let out = dir.path().join("a.bin");
        let done = fetch_swarm(&fetch_opts(&p, addrs.clone(), out.clone(), &p.capability)).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        assert_eq!(done.bytes, data.len() as u64);

        // One host withholding everything: decode around it.
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let peers = vec![addrs[0].clone(), addrs[1].clone(), dead.clone()];
        let out = dir.path().join("b.bin");
        let done = fetch_swarm(&fetch_opts(&p, peers, out.clone(), &p.capability)).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        assert!(done.stats.dial_failures.load(Ordering::SeqCst) >= 1);

        // Two hosts gone: below k, a clean error, and no output file.
        let out = dir.path().join("c.bin");
        let peers = vec![addrs[0].clone(), dead.clone()];
        let err = fetch_swarm(&fetch_opts(&p, peers, out.clone(), &p.capability)).unwrap_err();
        assert!(err.to_string().contains("verified pieces"), "{err}");
        assert!(!out.exists());

        // Wrong capability: authentication failure, no output.
        let wrong = Capability::generate().unwrap().render();
        let out = dir.path().join("d.bin");
        let err = fetch_swarm(&fetch_opts(&p, addrs.clone(), out.clone(), &wrong)).unwrap_err();
        assert!(err.to_string().contains("did not authenticate"), "{err}");
        assert!(!out.exists());

        // A manifest with a lying whole-payload tag (authentically encrypted
        // by the publisher) is refused after decryption and nothing appears.
        let cap = Capability::parse(&p.capability).unwrap();
        let blob = fs::read(p.host_dirs[0].join(&p.manifest_id)).unwrap();
        let mut lying = open_manifest(&cap, &blob).unwrap();
        lying.tag = hex(&[9u8; 32]);
        let lying_blob = seal_manifest(&cap, &lying).unwrap();
        let lying_id = blake3::hash(&lying_blob).to_hex().to_string();
        for d in &p.host_dirs {
            fs::write(d.join(&lying_id), &lying_blob).unwrap();
        }
        let mut opts = fetch_opts(&p, addrs.clone(), dir.path().join("e.bin"), &p.capability);
        opts.manifest_id = unhex32(&lying_id).unwrap();
        let err = fetch_swarm(&opts).unwrap_err();
        assert!(
            err.to_string().contains("whole-payload check failed"),
            "{err}"
        );
        assert!(!dir.path().join("e.bin").exists());
        // No stray partial file is left behind either.
        let stray = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("swarm-partial"));
        assert!(!stray);

        // The reader's byte limit refuses an over-limit manifest.
        let mut small = fetch_opts(&p, addrs, dir.path().join("f.bin"), &p.capability);
        small.max_bytes = 1000;
        let err = fetch_swarm(&small).unwrap_err();
        assert!(
            err.to_string().contains("larger than the allowed limit"),
            "{err}"
        );
    }

    #[test]
    fn empty_and_tiny_files_round_trip() {
        let dir = tmp();
        for (i, content) in [Vec::new(), vec![42u8]].into_iter().enumerate() {
            let input = dir.path().join(format!("in{i}"));
            fs::write(&input, &content).unwrap();
            let p = publish_file(&PublishOptions {
                file: input,
                out: dir.path().join(format!("out{i}")),
                data: 2,
                parity: 2,
                hosts: 4,
            })
            .unwrap();
            let addrs: Vec<String> = p.host_dirs.iter().map(|d| host(d)).collect();
            let out = dir.path().join(format!("res{i}"));
            fetch_swarm(&fetch_opts(&p, addrs, out.clone(), &p.capability)).unwrap();
            assert_eq!(fs::read(&out).unwrap(), content);
        }
    }

    #[test]
    fn publish_refuses_unsafe_parameters() {
        let dir = tmp();
        let input = dir.path().join("in");
        fs::write(&input, b"x").unwrap();
        let mk = |data, parity, hosts, out: &str| PublishOptions {
            file: input.clone(),
            out: dir.path().join(out),
            data,
            parity,
            hosts,
        };
        assert!(publish_file(&mk(1, 2, 3, "a")).is_err(), "k = 1");
        assert!(
            publish_file(&mk(3, 2, 4, "b")).is_err(),
            "fewer hosts than pieces"
        );
        assert!(publish_file(&mk(3, 0, 5, "c")).is_err(), "no parity");
        assert!(publish_file(&mk(2, 1, 3, "d")).is_ok());
        assert!(
            publish_file(&mk(2, 1, 3, "d")).is_err(),
            "non-empty out dir"
        );
    }
}
