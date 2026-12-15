//! `mini search` -- the first real vertical slice over MiniSearch's
//! previously library-only crates (`mini-lexical-index`, `mini-query`,
//! `mini-ranker`, `mini-search-federation`, `mini-search-federation-net`),
//! fed by material the existing `mini intake` path already produced
//! (docs/BETA_INTEGRATION_AUDIT.md section 5, backlog item 16).
//!
//! What it does:
//!
//! - `search index`: build a lexical index over locally intaken
//!   text/Markdown, persist it durably (`mini-durable`) under
//!   `<home>/search/index.v1`.
//! - `search query`: parse (`mini-query`) -> lexical index -> rank
//!   (`mini-ranker`) with a per-signal explanation, entirely locally.
//! - `search query --peer ADDR --peer-sees-query`: additionally ask ONE
//!   named peer over real TCP (`mini-search-federation-net`'s F6 anonymous
//!   path) and merge its answer through `mini-search-federation`'s F3
//!   merge, tagged as an unverified remote claim.
//! - `search serve`: answer exactly one such peer query per invocation.
//! - `search status` / `search verify`: inspect / re-derive the index.
//!
//! **What it is not.** Intake material is local, unreviewed-by-default
//! text with no signature at ingest time; being searchable says nothing
//! about it being true. Documents get a synthetic locator
//! `https://intake.local/<intake id hex>` because the ranker's identity
//! type is a web URL; no web fetch happens and nothing is crawled. There
//! is no link signal (every document has zero inbound links), no
//! personalization, no PIR: a federated peer sees the query text in full.
//! No daemon, no peer discovery, one peer per invocation. Remote results
//! are the peer's own unverified claims over data this process cannot see.
//!
//! **Integrity.** The persisted file carries a BLAKE3 checksum (accidental
//! corruption) but a checksum is not authentication: anyone able to write
//! the file can recompute it. So every local hit is additionally
//! re-verified against the intake store before it is shown: the source
//! bytes must still match the envelope's digest, and the entry
//! (title/snippet/time/type) must equal what is re-derived from those
//! bytes. A mismatch fails the query closed rather than displaying
//! poisoned text. `search verify` re-derives the whole index.
//!
//! **Privacy.** Local queries never touch the network. A query is sent to
//! a peer only when `--peer` is given together with the explicit
//! `--peer-sees-query` acknowledgement, to that one peer only. `search
//! serve` publishes only `Accepted` intake material and requires
//! `--accept-anonymous-queries`; it serves from a fresh in-memory
//! re-derivation, never from the persisted file.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mini_bearer::{Bearer, Initiator, Responder, TcpBearer};
use mini_crypto::{HashAlgorithm, Multihash};
use mini_intake::{derive_intake_id, load_envelope, read_verified_source_bytes};
use mini_intake_types::{IntakeEnvelope, IntakeId, MediaType, ReviewState};
use mini_lexical_index::{Field, IndexBuilder, IndexSegment};
use mini_query::{parse_query, DocumentContext, DocumentContextTable};
use mini_ranker::{Corpus, DocumentMeta};
use mini_search_federation::{federate_query, FederatedResult, FederationSource, ResultOrigin};
use mini_search_federation_net::{
    merge_remote_results, remote_query, serve_query, MAX_QUERY_RESULTS, MAX_QUERY_TEXT_BYTES,
};
use mini_store::FsBackend;
use mini_web_types::{
    CanonicalUrl, CrawlObservationId, IndexSegmentId, NormalizedHost, ProviderPseudonym,
    RankingProfile, RankingProfileId, Scheme, UrlId, WebMediaType,
};

use crate::error::{CliError, Result};
use crate::json::{CommandResult, JsonValue};

const MAGIC: &[u8] = b"MININET-SEARCH-INDEX\x01";
/// Hard ceiling on the persisted index file read back into memory.
const MAX_INDEX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The write-side size limit. Tests may lower it through
/// `MINI_SEARCH_TEST_MAX_INDEX_BYTES` (debug builds only); it can only lower
/// the limit, never raise it past what loading accepts.
fn max_index_file_bytes() -> u64 {
    #[cfg(debug_assertions)]
    if let Some(v) = std::env::var("MINI_SEARCH_TEST_MAX_INDEX_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return v.min(MAX_INDEX_FILE_BYTES);
    }
    MAX_INDEX_FILE_BYTES
}
/// At most this many documents are indexed; more is refused, not truncated.
pub(crate) const MAX_DOCUMENTS: usize = 4096;
/// Per-document ceiling on source bytes tokenized; the rest is not indexed
/// (and the entry says so).
const MAX_INDEXED_BYTES: usize = 256 * 1024;
/// A candidate envelope blob larger than this is never an envelope.
const MAX_ENVELOPE_PROBE_BYTES: u64 = 256 * 1024;
const MAX_TITLE_CHARS: usize = 120;
const MAX_SNIPPET_CHARS: usize = 240;
pub(crate) const DEFAULT_RESULTS: u32 = 10;
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_IO_TIMEOUT: Duration = Duration::from_secs(30);
const LOCATOR_HOST: &str = "intake.local";

fn serr(message: impl std::fmt::Display) -> CliError {
    CliError::Search(message.to_string())
}

fn derr(error: impl std::fmt::Debug) -> CliError {
    CliError::Search(format!("{error:?}"))
}

// ---------------------------------------------------------------- entries

/// What the index remembers about one intaken document beyond its postings.
/// Everything here is re-derivable from the intake store (see
/// [`derive_document`]); it is a cache, never an authority.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    intake_id: IntakeId,
    source_digest: Multihash,
    title: String,
    snippet: String,
    observed_at_ms: u64,
    media_tag: u8,
    truncated: bool,
}

struct Derived {
    entry: Entry,
    title_text: String,
    body_text: String,
}

fn indexable(state: ReviewState) -> bool {
    matches!(
        state,
        ReviewState::Unreviewed | ReviewState::UnderReview | ReviewState::Accepted
    )
}

fn media_tag(media: &MediaType) -> u8 {
    match media {
        MediaType::TextPlain => 1,
        MediaType::Markdown => 2,
        MediaType::Json => 3,
        MediaType::Pdf => 6,
        MediaType::Html => 7,
        _ => 255,
    }
}

fn web_media(tag: u8) -> WebMediaType {
    match tag {
        1 => WebMediaType::TextPlain,
        2 => WebMediaType::Markdown,
        3 => WebMediaType::Json,
        6 => WebMediaType::Pdf,
        7 => WebMediaType::Html,
        _ => WebMediaType::Other("other".to_string()),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn locator(intake_id: &IntakeId) -> Result<CanonicalUrl> {
    let host = NormalizedHost::new(LOCATOR_HOST).map_err(derr)?;
    CanonicalUrl::new(
        Scheme::Https,
        host,
        None,
        format!("/{}", hex(&intake_id.to_bytes())),
        None,
    )
    .map_err(derr)
}

fn url_id(url: &CanonicalUrl) -> UrlId {
    UrlId(Multihash::of(
        HashAlgorithm::Blake3,
        url.canonical_string().as_bytes(),
    ))
}

fn observation_id(source_digest: &Multihash) -> CrawlObservationId {
    let mut input = b"mini-cli/search/intake-observation/v1".to_vec();
    input.extend_from_slice(&source_digest.to_bytes());
    CrawlObservationId(Multihash::of(HashAlgorithm::Blake3, &input))
}

fn local_provider() -> ProviderPseudonym {
    ProviderPseudonym(Multihash::of(
        HashAlgorithm::Blake3,
        b"mini-cli/search/local-provider/v1",
    ))
}

fn peer_provider(addr: &str) -> ProviderPseudonym {
    let mut input = b"mini-cli/search/peer-label/v1".to_vec();
    input.extend_from_slice(addr.as_bytes());
    ProviderPseudonym(Multihash::of(HashAlgorithm::Blake3, &input))
}

fn profile() -> RankingProfile {
    RankingProfile::public_default(RankingProfileId(Multihash::of(
        HashAlgorithm::Blake3,
        b"mini-cli/search/public-default-profile/v1",
    )))
}

/// Deterministically derive a document's index entry and indexed text from
/// an envelope and its (already digest-verified) source bytes.
fn derive_document(envelope: &IntakeEnvelope, bytes: &[u8]) -> Result<Derived> {
    let text = std::str::from_utf8(bytes).map_err(|_| serr("intake source is not UTF-8"))?;
    let (body, truncated) = if text.len() > MAX_INDEXED_BYTES {
        let mut end = MAX_INDEXED_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        (&text[..end], true)
    } else {
        (text, false)
    };
    let title = match &envelope.source.declared_name {
        Some(name) if !name.trim().is_empty() => {
            truncate_chars(&collapse_ws(name), MAX_TITLE_CHARS)
        }
        _ => {
            let first = body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            let first = first.trim_start_matches('#');
            let first = collapse_ws(first);
            if first.is_empty() {
                "(untitled)".to_string()
            } else {
                truncate_chars(&first, MAX_TITLE_CHARS)
            }
        }
    };
    let snippet = truncate_chars(&collapse_ws(body), MAX_SNIPPET_CHARS);
    Ok(Derived {
        entry: Entry {
            intake_id: envelope.intake_id.clone(),
            source_digest: envelope.source.digest.clone(),
            title: title.clone(),
            snippet,
            observed_at_ms: envelope.source.received_at_ms,
            media_tag: media_tag(&envelope.source.media_type),
            truncated,
        },
        title_text: title,
        body_text: body.to_string(),
    })
}

// ------------------------------------------------------------ in-memory

struct Built {
    segment: IndexSegment,
    entries: Vec<Entry>,
}

impl Built {
    fn segment_id(&self) -> IndexSegmentId {
        self.segment.segment_id()
    }

    fn tables(&self) -> Result<(Corpus, DocumentContextTable)> {
        let mut corpus = Corpus::new();
        let mut contexts = DocumentContextTable::new();
        for e in &self.entries {
            let url = locator(&e.intake_id)?;
            let id = url_id(&url);
            corpus.insert(
                &id,
                DocumentMeta {
                    url,
                    title: e.title.clone(),
                    snippet: e.snippet.clone(),
                    observed_at_ms: e.observed_at_ms,
                    inbound_links: 0,
                    content_digest: e.source_digest.clone(),
                    availability: mini_web_types::AvailabilityState::Available,
                },
            );
            contexts.insert(
                &id,
                DocumentContext {
                    language: None,
                    media_type: Some(web_media(e.media_tag)),
                    source_observation: observation_id(&e.source_digest),
                },
            );
        }
        Ok((corpus, contexts))
    }
}

fn build_from_derived(docs: Vec<Derived>) -> Result<Built> {
    if docs.len() > MAX_DOCUMENTS {
        return Err(serr(format!(
            "refusing to index more than {MAX_DOCUMENTS} documents"
        )));
    }
    // IndexBuilder::build() orders documents by URL-ID bytes and
    // decode_index() requires entries to match that order positionally.
    let mut keyed = Vec::with_capacity(docs.len());
    for d in docs {
        let id = url_id(&locator(&d.entry.intake_id)?);
        keyed.push((id.0.to_bytes(), d));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let docs: Vec<Derived> = keyed.into_iter().map(|(_, d)| d).collect();
    let mut builder = IndexBuilder::new();
    let mut entries = Vec::with_capacity(docs.len());
    for d in docs {
        let id = url_id(&locator(&d.entry.intake_id)?);
        builder.add_document(
            id,
            &[(Field::Title, &d.title_text), (Field::Body, &d.body_text)],
        );
        entries.push(d.entry);
    }
    Ok(Built {
        segment: builder.build(),
        entries,
    })
}

// -------------------------------------------------------------- intake IO

fn intake_backend(home: &Path) -> Result<FsBackend> {
    FsBackend::open(&home.join("intake")).map_err(|e| CliError::Store(e.to_string()))
}

fn intake_key(id: &IntakeId) -> Result<String> {
    mini_crypto::encoding::encode(mini_crypto::encoding::BASE58BTC, &id.0.to_bytes()).map_err(serr)
}

/// Every well-formed envelope in the intake backend. A blob is accepted as
/// an envelope only if it parses, its id is derived from its own source
/// digest, and its file name is exactly the key for that id.
fn scan_envelopes(home: &Path) -> Result<Vec<IntakeEnvelope>> {
    let blobs = home.join("intake").join("blobs");
    let mut out = Vec::new();
    let Ok(shards) = fs::read_dir(&blobs) else {
        return Ok(out);
    };
    for shard in shards {
        let shard = shard.map_err(|e| CliError::Io(e.to_string()))?;
        let Ok(files) = fs::read_dir(shard.path()) else {
            continue;
        };
        for file in files {
            let file = file.map_err(|e| CliError::Io(e.to_string()))?;
            let meta = file.metadata().map_err(|e| CliError::Io(e.to_string()))?;
            if !meta.is_file() || meta.len() > MAX_ENVELOPE_PROBE_BYTES {
                continue;
            }
            let bytes = fs::read(file.path()).map_err(|e| CliError::Io(e.to_string()))?;
            let Ok(envelope) = IntakeEnvelope::from_bytes(&bytes) else {
                continue;
            };
            if derive_intake_id(&envelope.source.digest) != envelope.intake_id {
                continue;
            }
            if intake_key(&envelope.intake_id)? != file.file_name().to_string_lossy() {
                continue;
            }
            out.push(envelope);
            if out.len() > MAX_DOCUMENTS * 4 {
                return Err(serr("intake store holds too many envelopes to scan"));
            }
        }
    }
    Ok(out)
}

fn decode_id(hex_id: &str) -> Result<IntakeId> {
    let bytes = crate::identity::hex_decode(hex_id)?;
    IntakeId::from_bytes(&bytes)
        .map_err(|e| CliError::Usage(format!("bad intake id {hex_id:?}: {e}")))
}

/// Re-derive documents from the intake store for `envelopes`, verifying
/// each one's source bytes against its envelope. Returns the derived docs
/// and how many were skipped for review state or unreadable source.
fn derive_all(
    backend: &FsBackend,
    envelopes: Vec<IntakeEnvelope>,
    keep: impl Fn(ReviewState) -> bool,
) -> Result<(Vec<Derived>, usize, usize)> {
    let mut docs = Vec::new();
    let mut skipped_state = 0;
    let mut skipped_unreadable = 0;
    for envelope in envelopes {
        if !keep(envelope.review_state()) {
            skipped_state += 1;
            continue;
        }
        let Ok(bytes) = read_verified_source_bytes(backend, &envelope) else {
            skipped_unreadable += 1;
            continue;
        };
        match derive_document(&envelope, &bytes) {
            Ok(d) => docs.push(d),
            Err(_) => skipped_unreadable += 1,
        }
    }
    Ok((docs, skipped_state, skipped_unreadable))
}

// -------------------------------------------------------------- persistence

struct W(Vec<u8>);
impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
}

struct R<'a>(&'a [u8]);
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return None;
        }
        self.take(n)
    }
    fn string(&mut self, max: usize) -> Option<String> {
        String::from_utf8(self.bytes(max)?.to_vec()).ok()
    }
}

fn index_dir(home: &Path) -> PathBuf {
    home.join("search")
}

fn index_path(home: &Path) -> PathBuf {
    index_dir(home).join("index.v1")
}

fn encode_index(built: &Built) -> Vec<u8> {
    let mut body = W(Vec::new());
    body.bytes(&built.segment.to_bytes());
    body.u32(built.entries.len() as u32);
    for e in &built.entries {
        body.bytes(&e.intake_id.to_bytes());
        body.bytes(&e.source_digest.to_bytes());
        body.bytes(e.title.as_bytes());
        body.bytes(e.snippet.as_bytes());
        body.u64(e.observed_at_ms);
        body.u8(e.media_tag);
        body.u8(u8::from(e.truncated));
    }
    let body = body.0;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(blake3::hash(&body).as_bytes());
    out.extend_from_slice(&body);
    out
}

fn corrupt(why: &str) -> CliError {
    serr(format!(
        "persisted search index is corrupt ({why}); rebuild it with `mini search index`"
    ))
}

fn decode_index(bytes: &[u8]) -> Result<Built> {
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| corrupt("bad header"))?;
    if rest.len() < 32 {
        return Err(corrupt("truncated"));
    }
    let (sum, body) = rest.split_at(32);
    if blake3::hash(body).as_bytes() != sum {
        return Err(corrupt("checksum mismatch"));
    }
    let mut r = R(body);
    let bad = || corrupt("malformed body");
    let seg_bytes = r.bytes(MAX_INDEX_FILE_BYTES as usize).ok_or_else(bad)?;
    let segment = IndexSegment::from_bytes(seg_bytes).map_err(|e| corrupt(&e.to_string()))?;
    let n = r.u32().ok_or_else(bad)? as usize;
    if n > MAX_DOCUMENTS {
        return Err(corrupt("too many entries"));
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let intake_id = IntakeId::from_bytes(r.bytes(256).ok_or_else(bad)?)
            .map_err(|_| corrupt("bad intake id"))?;
        let source_digest = Multihash::from_bytes(r.bytes(256).ok_or_else(bad)?)
            .map_err(|_| corrupt("bad digest"))?;
        let title = r.string(4 * MAX_TITLE_CHARS).ok_or_else(bad)?;
        let snippet = r.string(4 * MAX_SNIPPET_CHARS).ok_or_else(bad)?;
        let observed_at_ms = r.u64().ok_or_else(bad)?;
        let media_tag = r.u8().ok_or_else(bad)?;
        let truncated = r.u8().ok_or_else(bad)? != 0;
        entries.push(Entry {
            intake_id,
            source_digest,
            title,
            snippet,
            observed_at_ms,
            media_tag,
            truncated,
        });
    }
    if !r.0.is_empty() {
        return Err(corrupt("trailing bytes"));
    }
    // Entries must be exactly the segment's documents, in the same order.
    if segment.document_count() != entries.len() {
        return Err(corrupt("entry/segment document mismatch"));
    }
    for (e, doc) in entries.iter().zip(segment.documents()) {
        let id = url_id(&locator(&e.intake_id)?);
        if id != *doc {
            return Err(corrupt("entry/segment document mismatch"));
        }
    }
    Ok(Built { segment, entries })
}

fn load_index(home: &Path) -> Result<Built> {
    let path = index_path(home);
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(serr("no search index yet; run `mini search index` first"))
        }
        Err(e) => return Err(CliError::Io(e.to_string())),
    };
    if meta.len() > MAX_INDEX_FILE_BYTES {
        return Err(corrupt("file exceeds size limit"));
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_INDEX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| CliError::Io(e.to_string()))?;
    if bytes.len() as u64 > MAX_INDEX_FILE_BYTES {
        return Err(corrupt("file exceeds size limit"));
    }
    decode_index(&bytes)
}

// ----------------------------------------------------------------- commands

/// `mini search index [--intake ID ...]` -- rebuild the index from intake
/// material (all of it when no ids are given).
pub fn cmd_index(home: &Path, ids: &[String]) -> Result<CommandResult> {
    mini_durable::create_dir_all(&index_dir(home)).map_err(|e| CliError::Io(e.to_string()))?;
    let _lock = mini_durable::lock_exclusive(&index_dir(home).join("search.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    let backend = intake_backend(home)?;
    let envelopes = if ids.is_empty() {
        scan_envelopes(home)?
    } else {
        let mut v = Vec::new();
        for id_hex in ids {
            let id = decode_id(id_hex)?;
            let envelope = load_envelope(&backend, &id)
                .map_err(|e| CliError::Intake(e.to_string()))?
                .ok_or_else(|| CliError::Usage(format!("no intake envelope for id {id_hex}")))?;
            v.push(envelope);
        }
        v
    };
    let (docs, skipped_state, skipped_unreadable) = derive_all(&backend, envelopes, indexable)?;
    let truncated = docs.iter().filter(|d| d.entry.truncated).count();
    let built = build_from_derived(docs)?;
    let encoded = encode_index(&built);
    if encoded.len() as u64 > max_index_file_bytes() {
        return Err(serr(format!(
            "encoded index is {} bytes, over the {} byte load limit; the previous index (if any) \
             was kept. Index fewer or smaller documents with `--intake ID`",
            encoded.len(),
            max_index_file_bytes()
        )));
    }
    mini_durable::atomic_replace(&index_path(home), &encoded)
        .map_err(|e| CliError::Io(e.to_string()))?;
    let seg = hex(&built.segment_id().0.to_bytes());
    let human = format!(
        "indexed {} documents ({} terms); segment {seg}; skipped {skipped_state} by review state \
         (rejected/quarantined/superseded), {skipped_unreadable} with unreadable or tampered source; \
         {truncated} truncated at {MAX_INDEXED_BYTES} bytes",
        built.segment.document_count(),
        built.segment.term_count(),
    );
    Ok(CommandResult::new(human)
        .field(
            "documents",
            JsonValue::num(built.segment.document_count() as u64),
        )
        .field("terms", JsonValue::num(built.segment.term_count() as u64))
        .field("segment_id", JsonValue::str(seg))
        .field("skipped_review_state", JsonValue::num(skipped_state as u64))
        .field(
            "skipped_unreadable",
            JsonValue::num(skipped_unreadable as u64),
        )
        .field("truncated", JsonValue::num(truncated as u64)))
}

/// `mini search status`
pub fn cmd_status(home: &Path) -> Result<CommandResult> {
    let built = load_index(home)?;
    let seg = hex(&built.segment_id().0.to_bytes());
    Ok(CommandResult::new(format!(
        "index ok: {} documents, {} terms, segment {seg} (checksum-verified only; \
         run `mini search verify` to re-derive from intake)",
        built.segment.document_count(),
        built.segment.term_count()
    ))
    .field(
        "documents",
        JsonValue::num(built.segment.document_count() as u64),
    )
    .field("terms", JsonValue::num(built.segment.term_count() as u64))
    .field("segment_id", JsonValue::str(seg)))
}

/// `mini search verify` -- re-derive the index from the intake store for
/// exactly the documents it claims to hold and require byte equality.
pub fn cmd_verify(home: &Path) -> Result<CommandResult> {
    let built = load_index(home)?;
    let backend = intake_backend(home)?;
    let mut envelopes = Vec::new();
    for e in &built.entries {
        let envelope = load_envelope(&backend, &e.intake_id)
            .map_err(|er| CliError::Intake(er.to_string()))?
            .ok_or_else(|| {
                serr(format!(
                    "index names intake {} which is not in the store",
                    hex(&e.intake_id.to_bytes())
                ))
            })?;
        envelopes.push(envelope);
    }
    let (docs, _, unreadable) = derive_all(&backend, envelopes, |_| true)?;
    if unreadable != 0 {
        return Err(serr(format!(
            "{unreadable} indexed documents have unreadable or tampered intake source"
        )));
    }
    let fresh = build_from_derived(docs)?;
    if encode_index(&fresh) != encode_index(&built) {
        return Err(serr(
            "persisted index does not match a fresh derivation from intake (poisoned or stale); \
             rebuild it with `mini search index`",
        ));
    }
    Ok(CommandResult::new(format!(
        "verified: index of {} documents equals a fresh derivation from intake",
        built.entries.len()
    ))
    .field("documents", JsonValue::num(built.entries.len() as u64))
    .field("verified", JsonValue::Bool(true)))
}

/// Validate and normalize a raw query string before it is parsed or sent.
fn validate_query(raw: &str) -> Result<&str> {
    let q = raw.trim();
    if q.is_empty() {
        return Err(serr("query is empty"));
    }
    if q.len() > MAX_QUERY_TEXT_BYTES {
        return Err(serr(format!(
            "query is {} bytes; the limit is {MAX_QUERY_TEXT_BYTES}",
            q.len()
        )));
    }
    if q.chars().any(|c| c.is_control()) {
        return Err(serr("query contains control characters"));
    }
    let parsed = parse_query(q);
    if parsed.terms.is_empty() {
        return Err(serr("query has no searchable terms"));
    }
    Ok(q)
}

/// Strip terminal control characters from text that may come from a file or
/// a remote peer before it is printed.
fn display_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

struct PeerOutcome {
    addr: String,
    result: std::result::Result<usize, String>,
}

pub struct QueryOptions<'a> {
    pub query: &'a str,
    pub max_results: u32,
    pub now_ms: u64,
    pub peer: Option<&'a str>,
}

/// Dial exactly one peer (bounded timeouts), CH1 handshake, one bounded
/// query. The peer sees `query` in full.
fn ask_peer(
    addr: &str,
    query: &str,
    max_results: u32,
) -> std::result::Result<Vec<mini_search_federation_net::WireResult>, String> {
    let mut bearer = if let Some(stream) =
        crate::transport::anon_dial(addr).map_err(|e| e.to_string())?
    {
        stream
            .set_read_timeout(Some(PEER_IO_TIMEOUT))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(PEER_IO_TIMEOUT))
            .map_err(|e| e.to_string())?;
        TcpBearer::from_stream(stream).map_err(|e| e.to_string())?
    } else if let Ok(sock) = addr.parse::<SocketAddr>() {
        let stream = crate::transport::direct_connect(&sock, PEER_CONNECT_TIMEOUT)
            .map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(PEER_IO_TIMEOUT))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(PEER_IO_TIMEOUT))
            .map_err(|e| e.to_string())?;
        TcpBearer::from_stream(stream).map_err(|e| e.to_string())?
    } else {
        return Err("peer must be a numeric host:port address (no DNS is performed)".to_string());
    };
    let (init, hello) = Initiator::start_default().map_err(|e| e.to_string())?;
    bearer.send(&hello).map_err(|e| e.to_string())?;
    let response =
        crate::admission_gate::client_response(&mut bearer, &hello).map_err(|e| e.to_string())?;
    let mut chan = init.finish(&response).map_err(|e| e.to_string())?;
    remote_query(&mut bearer, &mut chan, query, &profile(), max_results).map_err(|e| e.to_string())
}

/// `mini search query <text> [--max N] [--now-ms MS] [--peer ADDR --peer-sees-query --peer-unauthenticated]`
pub fn cmd_query(home: &Path, opts: &QueryOptions<'_>) -> Result<CommandResult> {
    let q = validate_query(opts.query)?;
    if opts.max_results == 0 || opts.max_results > MAX_QUERY_RESULTS {
        return Err(CliError::Usage(format!(
            "--max must be between 1 and {MAX_QUERY_RESULTS}"
        )));
    }
    let built = load_index(home)?;
    let (corpus, contexts) = built.tables()?;
    let segment_id = built.segment_id();
    let profile = profile();
    let source = FederationSource {
        provider: local_provider(),
        index: &built.segment,
        corpus: &corpus,
        contexts: &contexts,
        index_segment: segment_id.clone(),
    };
    let parsed = parse_query(q);
    let mut merged = federate_query(
        std::slice::from_ref(&source),
        &profile,
        &parsed,
        opts.now_ms,
        // Rank every document, then apply the limit after suppression so
        // ineligible hits cannot crowd eligible ones out.
        built.entries.len().max(1),
    )
    .map_err(serr)?;

    // Re-verify every local hit against the intake store before anything
    // is displayed or merged with remote claims.
    let backend = intake_backend(home)?;
    let by_url: HashMap<String, &Entry> = built
        .entries
        .iter()
        .map(|e| Ok((locator(&e.intake_id)?.canonical_string(), e)))
        .collect::<Result<_>>()?;
    let mut review: HashMap<String, ReviewState> = HashMap::new();
    let mut suppressed = 0usize;
    let mut verified = Vec::with_capacity(merged.len());
    for r in merged.drain(..) {
        let key = r.result().result.url.canonical_string();
        let entry = by_url
            .get(&key)
            .ok_or_else(|| serr("ranked result is not an index entry"))?;
        let envelope = load_envelope(&backend, &entry.intake_id)
            .map_err(|e| CliError::Intake(e.to_string()))?
            .ok_or_else(|| poisoned(entry, "intake envelope is missing"))?;
        let bytes = read_verified_source_bytes(&backend, &envelope)
            .map_err(|_| poisoned(entry, "intake source no longer matches its digest"))?;
        let fresh = derive_document(&envelope, &bytes)?;
        if fresh.entry != **entry {
            return Err(poisoned(
                entry,
                "index entry differs from what the intake source derives",
            ));
        }
        if !indexable(envelope.review_state()) {
            suppressed += 1;
            continue;
        }
        review.insert(key, envelope.review_state());
        verified.push(r);
    }
    verified.truncate(opts.max_results as usize);
    merged = verified;

    let mut peer_outcome = None;
    if let Some(addr) = opts.peer {
        let remote_max = opts.max_results;
        let outcome = match ask_peer(addr, q, remote_max) {
            Ok(wire) => {
                let count = wire.len();
                match merge_remote_results(
                    merged.clone(),
                    wire,
                    peer_provider(addr),
                    opts.max_results as usize,
                ) {
                    Ok(m) => {
                        merged = m;
                        Ok(count)
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e),
        };
        peer_outcome = Some(PeerOutcome {
            addr: addr.to_string(),
            result: outcome,
        });
    }

    render_results(
        q,
        &built,
        &merged,
        &review,
        suppressed,
        peer_outcome.as_ref(),
    )
}

fn poisoned(entry: &Entry, why: &str) -> CliError {
    serr(format!(
        "index entry for intake {} failed verification: {why}; refusing to display it. \
         Run `mini search verify`, then `mini search index` to rebuild",
        hex(&entry.intake_id.to_bytes())
    ))
}

fn render_results(
    query: &str,
    built: &Built,
    results: &[FederatedResult],
    review: &HashMap<String, ReviewState>,
    suppressed: usize,
    peer: Option<&PeerOutcome>,
) -> Result<CommandResult> {
    let mut human = format!(
        "query {:?}: {} result(s) over {} indexed documents (local material is unreviewed \
         unless marked; remote results are unverified peer claims)\n",
        display_safe(query),
        results.len(),
        built.entries.len()
    );
    let mut json_results = Vec::new();
    for (i, r) in results.iter().enumerate() {
        let p = r.result();
        let sr = &p.result;
        let url = sr.url.canonical_string();
        let origin = match r.origin() {
            ResultOrigin::LocallyComputed => "local",
            ResultOrigin::RemoteAsserted => "remote-unverified",
        };
        let state = review
            .get(&url)
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| "n/a".to_string());
        let x = &sr.explanation;
        human.push_str(&format!(
            "{}. [{}bps] {} -- {}\n   {}\n   origin={origin} review_state={state} url={}\n   explanation: lexical={} phrase={} link={} freshness={} originality={} diversity={}\n",
            i + 1,
            sr.relevance_score_bps.value(),
            display_safe(&sr.title),
            display_safe(&sr.snippet),
            display_safe(&hex(&p.index_segment.0.to_bytes())[..16]),
            display_safe(&url),
            x.lexical_bps.value(),
            x.phrase_bps.value(),
            x.link_bps.value(),
            x.freshness_bps.value(),
            x.originality_bps.value(),
            x.diversity_bps.value(),
        ));
        json_results.push(JsonValue::Object(vec![
            ("rank".to_string(), JsonValue::num(i as u64 + 1)),
            (
                "score_bps".to_string(),
                JsonValue::num(u64::from(sr.relevance_score_bps.value())),
            ),
            ("title".to_string(), JsonValue::str(sr.title.clone())),
            ("snippet".to_string(), JsonValue::str(sr.snippet.clone())),
            ("url".to_string(), JsonValue::str(url)),
            ("origin".to_string(), JsonValue::str(origin)),
            ("review_state".to_string(), JsonValue::str(state)),
            (
                "index_segment".to_string(),
                JsonValue::str(hex(&p.index_segment.0.to_bytes())),
            ),
            (
                "explanation".to_string(),
                JsonValue::Object(vec![
                    (
                        "lexical_bps".to_string(),
                        JsonValue::num(u64::from(x.lexical_bps.value())),
                    ),
                    (
                        "phrase_bps".to_string(),
                        JsonValue::num(u64::from(x.phrase_bps.value())),
                    ),
                    (
                        "link_bps".to_string(),
                        JsonValue::num(u64::from(x.link_bps.value())),
                    ),
                    (
                        "freshness_bps".to_string(),
                        JsonValue::num(u64::from(x.freshness_bps.value())),
                    ),
                    (
                        "originality_bps".to_string(),
                        JsonValue::num(u64::from(x.originality_bps.value())),
                    ),
                    (
                        "diversity_bps".to_string(),
                        JsonValue::num(u64::from(x.diversity_bps.value())),
                    ),
                ]),
            ),
        ]));
    }
    if suppressed > 0 {
        human.push_str(&format!(
            "note: {suppressed} hit(s) suppressed because intake review state changed since indexing\n"
        ));
    }
    let peer_json = match peer {
        None => JsonValue::Null,
        Some(p) => {
            match &p.result {
                Ok(n) => human.push_str(&format!(
                    "peer {}: ok, {n} remote result(s) merged as unverified claims; the peer saw your query text\n",
                    display_safe(&p.addr)
                )),
                Err(e) => human.push_str(&format!(
                    "peer {}: FAILED ({}); showing local results only; the peer may still have seen your query text\n",
                    display_safe(&p.addr),
                    display_safe(e)
                )),
            }
            JsonValue::Object(vec![
                ("addr".to_string(), JsonValue::str(p.addr.clone())),
                ("ok".to_string(), JsonValue::Bool(p.result.is_ok())),
                (
                    "remote_results".to_string(),
                    JsonValue::num(*p.result.as_ref().unwrap_or(&0) as u64),
                ),
                (
                    "error".to_string(),
                    JsonValue::opt_str(p.result.as_ref().err().cloned()),
                ),
                ("peer_saw_query".to_string(), JsonValue::Bool(true)),
            ])
        }
    };
    Ok(CommandResult::new(human.trim_end().to_string())
        .field("query", JsonValue::str(query))
        .field(
            "indexed_documents",
            JsonValue::num(built.entries.len() as u64),
        )
        .field("suppressed_stale", JsonValue::num(suppressed as u64))
        .field("results", JsonValue::Array(json_results))
        .field("peer", peer_json))
}

/// `mini search serve --addr HOST:PORT --accept-anonymous-queries [--now-ms MS]`
///
/// Answers exactly one anonymous peer query, then exits. Serves only
/// `Accepted` intake material, freshly re-derived and verified from the
/// intake store (never the persisted index file).
pub fn cmd_serve(home: &Path, addr: &str, now_ms: u64) -> Result<CommandResult> {
    let backend = intake_backend(home)?;
    let (docs, _, _) = derive_all(&backend, scan_envelopes(home)?, |s| {
        s == ReviewState::Accepted
    })?;
    let built = build_from_derived(docs)?;
    let (corpus, contexts) = built.tables()?;
    let listener = crate::transport::bind(addr)?;
    let admission = crate::admission_gate::new_meter();
    let (stream, peer) = listener.accept().map_err(|e| CliError::Io(e.to_string()))?;
    stream
        .set_read_timeout(Some(PEER_IO_TIMEOUT))
        .map_err(|e| CliError::Io(e.to_string()))?;
    stream
        .set_write_timeout(Some(PEER_IO_TIMEOUT))
        .map_err(|e| CliError::Io(e.to_string()))?;
    let mut bearer = TcpBearer::from_stream(stream).map_err(serr)?;
    let hello = bearer.recv().map_err(serr)?;
    crate::admission_gate::Gate::new(admission, peer.ip()).check(&mut bearer, &hello)?;
    let (mut chan, response) = Responder::respond_default(&hello).map_err(serr)?;
    bearer.send(&response).map_err(serr)?;
    serve_query(
        &mut bearer,
        &mut chan,
        &built.segment,
        &corpus,
        &contexts,
        built.segment_id(),
        now_ms,
    )
    .map_err(serr)?;
    Ok(CommandResult::new(format!(
        "served one anonymous query from {peer} over {} accepted document(s); the query text was not logged",
        built.entries.len()
    ))
    .field("served_documents", JsonValue::num(built.entries.len() as u64)))
}
