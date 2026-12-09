//! Wallet state and every command. Claims move as files only (no transport).

use std::fs;
use std::path::{Path, PathBuf};

use did_mini::{Capabilities, Controller, Kel};
use mini_crypto::hash::blake3_256;
use mini_crypto::random_32;
use mini_fee_policy::{FeeRegistry, FeeTable, ScheduledPolicy};
use mini_payment_intent::{
    prepared_from_v3, FileAnchor, IntentError, IntentId, IntentJournal, JournalKey, PaymentIntent,
    Stage,
};
use mini_private_payment::{
    build_v3_with_fees, scan_one_v3, verify_v3_with_fees, InMemoryOutputSet, PaymentPurpose,
    PaymentRequestV3, PrivatePaymentClaimV3, PrivatePaymentError, RecipientV3, RegistryFees,
    SpendableOutputV3, VerifiedPrivateClaimV3, MAX_CLAIM_V3_BYTES, MAX_INPUTS_V3, MAX_OUTPUTS_V3,
    RING_SIZE_V3,
};
use mini_value::{pedersen_commitment_v2, random_scalar_bytes, StealthKeypair};
use serde_json::{json, Value};

use crate::{
    hex, hex32, no_more, now_ms, require_flag, take_flag, unhex, Out, Result, WalletError,
};

const FILE_MAGIC: &str = "mini-v3-wallet/v1";
/// Default network: a fixed, clearly-labelled local test network.
const DEFAULT_NETWORK_LABEL: &[u8] = b"mininet/v3-wallet/local-testnet/v1";
const ASSET_LABEL: &[u8] = b"mininet/v3-wallet/asset/test-mini/v1";
const INVOICE_LABEL: &[u8] = b"mininet/v3-wallet/invoice/v1";
const NOTE_LABEL: &[u8] = b"mininet/v3-wallet/note-id/v1";
const ADDRESS_PREFIX: &str = "mnv3t";
const DEFAULT_EXPIRY_MS: u64 = 24 * 60 * 60 * 1000;
const BLOCKS_PER_EPOCH: u64 = 100;
const GRACE_EPOCHS: u64 = 2;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Uncalibrated built-in fee table. The numbers are deliberately different
/// from the legacy placeholder (`quote_fee_micro`) so a claim priced by the
/// placeholder is visibly refused by the registry.
pub(crate) const FEE_TABLE: FeeTable = FeeTable {
    base_micro: 800,
    per_input_micro: 150,
    per_output_micro: 75,
    max_inputs: MAX_INPUTS_V3 as u8,
    max_outputs: MAX_OUTPUTS_V3 as u8,
};

pub(crate) fn default_registry(network: [u8; 32]) -> Result<FeeRegistry> {
    FeeRegistry::new(
        network,
        BLOCKS_PER_EPOCH,
        GRACE_EPOCHS,
        vec![ScheduledPolicy {
            activation_epoch: 0,
            table: FEE_TABLE,
        }],
    )
    .map_err(|e| WalletError::new("fee_registry", format!("fee registry: {e}")))
}

pub(crate) struct Wallet {
    pub dir: PathBuf,
    pub network: [u8; 32],
    seeds: [[u8; 32]; 4],
    journal_key: [u8; 32],
    pub spend_public: [u8; 32],
    view_secret: [u8; 32],
    pub view_public: [u8; 32],
    pub registry: FeeRegistry,
}

fn key32(map: &[(String, String)], name: &str) -> Result<[u8; 32]> {
    let value = map
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| corrupt(&format!("missing {name}")))?;
    hex32(value, name).map_err(|_| corrupt(&format!("bad {name}")))
}

fn corrupt(what: &str) -> WalletError {
    WalletError::new(
        "corrupt_wallet",
        format!("wallet file is not valid ({what}); refusing to continue"),
    )
}

pub(crate) fn read_small(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(WalletError::io(e)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(WalletError::io)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(corrupt("file exceeds size limit"));
    }
    Ok(Some(bytes))
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    mini_durable::atomic_replace(path, bytes).map_err(WalletError::io)
}

impl Wallet {
    fn dir_of(home: &Path) -> PathBuf {
        home.join("v3-wallet")
    }

    fn init(home: &Path, network: [u8; 32]) -> Result<Self> {
        let dir = Self::dir_of(home);
        mini_durable::create_dir_all(&dir).map_err(WalletError::io)?;
        let path = dir.join("wallet.v1");
        if path.exists() {
            return Err(WalletError::new(
                "already_initialized",
                "this home already has a V3 wallet (see `status`)",
            ));
        }
        let rnd = || random_32().map_err(|e| WalletError::new("entropy", format!("entropy: {e}")));
        let pair = StealthKeypair::generate()
            .map_err(|e| WalletError::new("keygen", format!("stealth keygen: {e}")))?;
        let text = format!(
            "{FILE_MAGIC}\nnetwork={}\nseed0={}\nseed1={}\nseed2={}\nseed3={}\njournal={}\nspend_secret={}\nspend_public={}\nview_secret={}\nview_public={}\n",
            hex(&network),
            hex(&rnd()?),
            hex(&rnd()?),
            hex(&rnd()?),
            hex(&rnd()?),
            hex(&rnd()?),
            hex(&pair.spend_secret_bytes()),
            hex(&pair.spend_public_bytes()),
            hex(&pair.view_secret_bytes()),
            hex(&pair.view_public_bytes()),
        );
        let registry = default_registry(network)?;
        write_atomic(&dir.join("fee-registry.bin"), &registry.encode())?;
        write_atomic(&path, text.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Self::load(home)
    }

    pub(crate) fn load(home: &Path) -> Result<Self> {
        let dir = Self::dir_of(home);
        let bytes = read_small(&dir.join("wallet.v1"))?.ok_or_else(|| {
            WalletError::new(
                "not_initialized",
                "no V3 wallet in this home -- run `v3 init` first",
            )
        })?;
        let text = String::from_utf8(bytes).map_err(|_| corrupt("not utf-8"))?;
        let mut lines = text.lines();
        if lines.next() != Some(FILE_MAGIC) {
            return Err(corrupt("bad magic"));
        }
        let map: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let network = key32(&map, "network")?;
        let registry_bytes = read_small(&dir.join("fee-registry.bin"))?
            .ok_or_else(|| corrupt("fee registry missing"))?;
        let registry = FeeRegistry::decode(&registry_bytes)
            .map_err(|e| WalletError::new("fee_registry", format!("fee registry: {e}")))?;
        if registry.network_id() != &network {
            return Err(corrupt("fee registry belongs to another network"));
        }
        Ok(Self {
            dir,
            network,
            seeds: [
                key32(&map, "seed0")?,
                key32(&map, "seed1")?,
                key32(&map, "seed2")?,
                key32(&map, "seed3")?,
            ],
            journal_key: key32(&map, "journal")?,
            spend_public: key32(&map, "spend_public")?,
            view_secret: key32(&map, "view_secret")?,
            view_public: key32(&map, "view_public")?,
            registry,
        })
    }

    /// Root and device controllers, derived deterministically from the seeds.
    pub(crate) fn identity(&self) -> Result<(Controller, Controller)> {
        let err =
            |e: did_mini::IdentityError| WalletError::new("identity", format!("identity: {e}"));
        let mut human =
            Controller::incept_single_from_seeds(&self.seeds[0], &self.seeds[1]).map_err(err)?;
        let device = Controller::incept_device_single_from_seeds(
            &human.did(),
            &self.seeds[2],
            &self.seeds[3],
        )
        .map_err(err)?;
        human
            .delegate_device(&device.did(), Capabilities::primary())
            .map_err(err)?;
        Ok((human, device))
    }

    pub(crate) fn address(&self) -> String {
        format!(
            "{ADDRESS_PREFIX}:{}:{}:{}",
            hex(&self.network),
            hex(&self.spend_public),
            hex(&self.view_public)
        )
    }

    fn journal(&self) -> Result<IntentJournal<FileAnchor>> {
        IntentJournal::open(
            &self.dir.join("journal"),
            JournalKey::from_bytes(&self.journal_key).map_err(intent_err)?,
            FileAnchor::new(self.dir.join("journal.anchor")),
        )
        .map_err(intent_err)
    }

    fn claim_dir(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Strictly decoded, canonically re-encoded claim id; `None` otherwise.
    pub(crate) fn canonical_claim_id(bytes: &[u8]) -> Option<[u8; 32]> {
        if bytes.len() > MAX_CLAIM_V3_BYTES {
            return None;
        }
        let claim = PrivatePaymentClaimV3::decode(bytes).ok()?;
        (claim.encode() == bytes).then(|| claim.claim_id())
    }

    /// Keep canonical claim bytes as `<claim_id>.claim` in `outbox` or `inbox`.
    /// The id covers every byte, so an existing file can only be identical.
    pub(crate) fn store_claim(&self, name: &str, bytes: &[u8]) -> Result<[u8; 32]> {
        let id = Self::canonical_claim_id(bytes).ok_or_else(|| {
            WalletError::new(
                "claim_malformed",
                "not a canonically encoded V3 claim (or over the size limit)",
            )
        })?;
        let dir = self.claim_dir(name);
        mini_durable::create_dir_all(&dir).map_err(WalletError::io)?;
        let path = dir.join(format!("{}.claim", hex(&id)));
        if read_small(&path)?.is_none() {
            write_atomic(&path, bytes)?;
        }
        Ok(id)
    }

    pub(crate) fn get_claim(&self, name: &str, id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let path = self.claim_dir(name).join(format!("{}.claim", hex(id)));
        match read_small(&path)? {
            None => Ok(None),
            Some(bytes) if Self::canonical_claim_id(&bytes) == Some(*id) => Ok(Some(bytes)),
            Some(_) => Err(corrupt("stored claim does not match its name")),
        }
    }

    /// Ids of every stored claim, ascending.
    pub(crate) fn claim_ids(&self, name: &str) -> Result<Vec<[u8; 32]>> {
        let mut ids = Vec::new();
        if let Ok(entries) = fs::read_dir(self.claim_dir(name)) {
            for entry in entries.flatten().take(10_000) {
                let file = entry.file_name().to_string_lossy().into_owned();
                if let Some(id) = file
                    .strip_suffix(".claim")
                    .and_then(|h| hex32(h, "claim").ok())
                {
                    ids.push(id);
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub(crate) fn trusted_dir(&self) -> PathBuf {
        self.dir.join("trusted")
    }

    fn ledger(&self) -> Result<InMemoryOutputSet> {
        let mut set = InMemoryOutputSet::new();
        let text = read_small(&self.dir.join("ledger.txt"))?.unwrap_or_default();
        for line in String::from_utf8_lossy(&text).lines() {
            let (key, commitment) = line.split_once(' ').ok_or_else(|| corrupt("ledger"))?;
            set.push(
                unhex(key).ok_or_else(|| corrupt("ledger key"))?,
                unhex(commitment).ok_or_else(|| corrupt("ledger commitment"))?,
            );
        }
        Ok(set)
    }

    fn append_ledger(&self, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        use mini_private_payment::OutputSet;
        let mut text = String::new();
        let existing = self.ledger()?;
        for i in 0..existing.len() {
            text.push_str(&format!(
                "{} {}\n",
                hex(&existing.key_at(i).unwrap_or_default()),
                hex(&existing.commitment_at(i).unwrap_or_default())
            ));
        }
        for (key, commitment) in entries {
            text.push_str(&format!("{} {}\n", hex(key), hex(commitment)));
        }
        write_atomic(&self.dir.join("ledger.txt"), text.as_bytes())
    }

    fn notes(&self) -> Result<Vec<Note>> {
        let text = read_small(&self.dir.join("notes.txt"))?.unwrap_or_default();
        String::from_utf8_lossy(&text)
            .lines()
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                if f.len() != 4 {
                    return Err(corrupt("notes"));
                }
                Ok(Note {
                    set_index: f[0].parse().map_err(|_| corrupt("note index"))?,
                    one_time_secret: hex32(f[1], "note secret").map_err(|_| corrupt("note"))?,
                    value: f[2].parse().map_err(|_| corrupt("note value"))?,
                    blinding: hex32(f[3], "note blinding").map_err(|_| corrupt("note"))?,
                })
            })
            .collect()
    }

    fn append_note(&self, note: &Note) -> Result<()> {
        let mut text =
            String::from_utf8_lossy(&read_small(&self.dir.join("notes.txt"))?.unwrap_or_default())
                .into_owned();
        text.push_str(&format!(
            "{} {} {} {}\n",
            note.set_index,
            hex(&note.one_time_secret),
            note.value,
            hex(&note.blinding)
        ));
        write_atomic(&self.dir.join("notes.txt"), text.as_bytes())
    }

    fn intent_ids(&self) -> Result<Vec<IntentId>> {
        let text = read_small(&self.dir.join("intents.idx"))?.unwrap_or_default();
        Ok(String::from_utf8_lossy(&text)
            .lines()
            .filter_map(IntentId::from_hex)
            .collect())
    }

    fn index_intent(&self, id: &IntentId) -> Result<()> {
        if self.intent_ids()?.contains(id) {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(
            &read_small(&self.dir.join("intents.idx"))?.unwrap_or_default(),
        )
        .into_owned();
        text.push_str(&format!("{}\n", id.to_hex()));
        write_atomic(&self.dir.join("intents.idx"), text.as_bytes())
    }

    fn received(&self) -> Result<Vec<Received>> {
        let text = read_small(&self.dir.join("received.txt"))?.unwrap_or_default();
        String::from_utf8_lossy(&text)
            .lines()
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                if f.len() != 4 {
                    return Err(corrupt("received"));
                }
                Ok(Received {
                    claim_id: hex32(f[0], "claim id").map_err(|_| corrupt("received"))?,
                    output_index: f[1].parse().map_err(|_| corrupt("received"))?,
                    amount: f[2].parse().map_err(|_| corrupt("received"))?,
                    purpose: unhex(f[3]).ok_or_else(|| corrupt("received"))?,
                })
            })
            .collect()
    }

    fn save_received(&self, all: &[Received]) -> Result<()> {
        let text: String = all
            .iter()
            .map(|r| {
                format!(
                    "{} {} {} {}\n",
                    hex(&r.claim_id),
                    r.output_index,
                    r.amount,
                    hex(&r.purpose)
                )
            })
            .collect();
        write_atomic(&self.dir.join("received.txt"), text.as_bytes())
    }

    /// Verify claim bytes against this wallet's network and registry at `epoch`.
    pub(crate) fn verify_claim_bytes(
        &self,
        bytes: &[u8],
        epoch: u64,
    ) -> Result<VerifiedPrivateClaimV3> {
        let claim = PrivatePaymentClaimV3::decode(bytes).map_err(|e| {
            WalletError::new("claim_malformed", format!("claim does not decode: {e}"))
        })?;
        verify_v3_with_fees(
            &claim,
            &self.network,
            &RegistryFees {
                registry: &self.registry,
                epoch,
            },
        )
        .map_err(claim_err)
    }
}

struct Note {
    set_index: usize,
    one_time_secret: [u8; 32],
    value: u64,
    blinding: [u8; 32],
}

struct Received {
    claim_id: [u8; 32],
    output_index: usize,
    amount: u64,
    purpose: Vec<u8>,
}

fn note_id(secret: &[u8; 32], index: usize) -> [u8; 32] {
    let mut buf = NOTE_LABEL.to_vec();
    buf.extend_from_slice(secret);
    buf.extend_from_slice(&(index as u64).to_be_bytes());
    blake3_256(&buf)
}

fn intent_err(error: IntentError) -> WalletError {
    let code = match error {
        IntentError::InvoiceConflict => "invoice_conflict",
        IntentError::RolledBack { .. }
        | IntentError::StateLost
        | IntentError::AnchorBehind { .. } => "journal_rollback",
        IntentError::Unsealable => "journal_unsealable",
        IntentError::NoteReserved => "note_reserved",
        IntentError::FeeAboveCap => "fee_above_cap",
        IntentError::Expired => "intent_expired",
        IntentError::IllegalTransition { .. } => "illegal_transition",
        IntentError::UnknownIntent => "unknown_intent",
        IntentError::Locked => "journal_locked",
        _ => "journal",
    };
    WalletError::new(code, format!("payment journal: {error}"))
}

fn claim_err(error: PrivatePaymentError) -> WalletError {
    let code = match error {
        PrivatePaymentError::NetworkMismatch => "wrong_network",
        PrivatePaymentError::FeePolicyRejected => "fee_policy_rejected",
        _ => "claim_invalid",
    };
    WalletError::new(code, format!("claim refused: {error}"))
}

pub(crate) struct Address {
    pub network: [u8; 32],
    pub spend_public: [u8; 32],
    pub view_public: [u8; 32],
}

fn parse_address(text: &str) -> Result<Address> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 4 || parts[0] != ADDRESS_PREFIX {
        return Err(WalletError::usage(format!(
            "address must look like {ADDRESS_PREFIX}:<network>:<spend>:<view> (64 hex each)"
        )));
    }
    Ok(Address {
        network: hex32(parts[1], "address network")?,
        spend_public: hex32(parts[2], "address spend key")?,
        view_public: hex32(parts[3], "address view key")?,
    })
}

fn parse_u64(text: &str, flag: &str) -> Result<u64> {
    text.parse()
        .map_err(|_| WalletError::usage(format!("{flag} must be a whole number")))
}

fn intent_arg(args: &mut Vec<String>, context: &str) -> Result<IntentId> {
    let text = require_flag(args, "--intent", context)?;
    IntentId::from_hex(&text)
        .ok_or_else(|| WalletError::usage("--intent must be 64 hex characters"))
}

fn epoch_arg(args: &mut Vec<String>) -> Result<u64> {
    take_flag(args, "--epoch")?
        .map(|v| parse_u64(&v, "--epoch"))
        .transpose()
        .map(|v| v.unwrap_or(0))
}

/// Cache a command's result under an operation id: repeating the same command
/// with the same id returns the recorded result instead of acting again; the
/// same id with different parameters is refused.
fn with_op(
    w: &Wallet,
    op_id: Option<String>,
    fingerprint: String,
    f: impl FnOnce() -> Result<Out>,
) -> Result<Out> {
    let Some(op_id) = op_id else { return f() };
    if op_id.is_empty() || op_id.len() > 128 {
        return Err(WalletError::usage("--op-id must be 1..=128 characters"));
    }
    let dir = w.dir.join("ops");
    mini_durable::create_dir_all(&dir).map_err(WalletError::io)?;
    let path = dir.join(format!("{}.json", hex(&blake3_256(op_id.as_bytes()))));
    if let Some(bytes) = read_small(&path)? {
        let stored: Value =
            serde_json::from_slice(&bytes).map_err(|_| corrupt("operation record"))?;
        if stored["fingerprint"].as_str() != Some(fingerprint.as_str()) {
            return Err(WalletError::new(
                "op_id_reused",
                "this operation id was already used for a different command or different parameters",
            ));
        }
        let mut out = Out {
            human: format!(
                "{}\n(replayed: this operation id already completed; nothing was repeated)",
                stored["human"].as_str().unwrap_or_default()
            ),
            fields: stored["fields"].as_object().cloned().unwrap_or_default(),
        };
        out.fields.insert("replayed".into(), Value::Bool(true));
        return Ok(out);
    }
    let mut out = f()?;
    out.fields.insert("replayed".into(), Value::Bool(false));
    let record = json!({"fingerprint": fingerprint, "human": out.human, "fields": out.fields});
    write_atomic(&path, record.to_string().as_bytes())?;
    Ok(out)
}

pub(crate) fn dispatch(home: &Path, mut args: Vec<String>) -> Result<Out> {
    if args.is_empty() {
        return Err(WalletError::usage(
            "commands: init | status | address | fees | fund | balance | intent create|approve|show|list | history | claim build|export|verify|inspect | submit | identity show|export-kel|trust-kel | receive import|scan|list",
        ));
    }
    let noun = args.remove(0);
    if noun == "init" {
        let network = match take_flag(&mut args, "--network")? {
            Some(v) => hex32(&v, "--network")?,
            None => blake3_256(DEFAULT_NETWORK_LABEL),
        };
        no_more(args, "init")?;
        let w = Wallet::init(home, network)?;
        return Ok(Out::new(format!(
            "initialized a V3 test wallet\nnetwork: {}\naddress: {}\nsecrets are stored UNENCRYPTED in this home; do not put real value here",
            hex(&w.network),
            w.address()
        ))
        .with("network", hex(&w.network))
        .with("address", w.address()));
    }
    let w = Wallet::load(home)?;
    // One command at a time per wallet.
    let _lock =
        mini_durable::lock_exclusive(&w.dir.join("WALLET.LOCK")).map_err(WalletError::io)?;
    match noun.as_str() {
        "status" => status(&w, args),
        "address" => {
            no_more(args, "address")?;
            Ok(Out::new(w.address()).with("address", w.address()))
        }
        "fees" => fees(&w, args),
        "fund" => fund(&w, args),
        "balance" => balance(&w, args),
        "history" => history(&w, args),
        "intent" => {
            let sub = sub(&mut args, "intent")?;
            match sub.as_str() {
                "create" => intent_create(&w, args),
                "approve" => intent_approve(&w, args),
                "show" => intent_show(&w, args),
                "list" => history(&w, args),
                other => Err(WalletError::usage(format!(
                    "unknown intent command {other:?}"
                ))),
            }
        }
        "claim" => {
            let sub = sub(&mut args, "claim")?;
            match sub.as_str() {
                "build" => claim_build(&w, args),
                "export" => claim_export(&w, args),
                "verify" => claim_verify(&w, args),
                "inspect" => claim_inspect(&w, args),
                other => Err(WalletError::usage(format!(
                    "unknown claim command {other:?}"
                ))),
            }
        }
        "submit" => submit(&w, args),
        "identity" => {
            let sub = sub(&mut args, "identity")?;
            match sub.as_str() {
                "show" => identity_show(&w, args),
                "export-kel" => identity_export(&w, args),
                "trust-kel" => identity_trust(&w, args),
                other => Err(WalletError::usage(format!(
                    "unknown identity command {other:?}"
                ))),
            }
        }
        "receive" => {
            let sub = sub(&mut args, "receive")?;
            match sub.as_str() {
                "import" => receive_import(&w, args),
                "scan" => receive_scan(&w, args),
                "list" => receive_list(&w, args),
                other => Err(WalletError::usage(format!(
                    "unknown receive command {other:?}"
                ))),
            }
        }
        other => Err(WalletError::usage(format!("unknown command {other:?}"))),
    }
}

fn sub(args: &mut Vec<String>, noun: &str) -> Result<String> {
    if args.is_empty() {
        return Err(WalletError::usage(format!("`{noun}` needs a subcommand")));
    }
    Ok(args.remove(0))
}

fn status(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "status")?;
    let journal = w.journal()?;
    let (policy, _) = w.registry.active_policy(0);
    let notes = w.notes()?.len();
    Ok(Out::new(format!(
        "network: {}\naddress: {}\nfee registry digest: {}\nintents: {}\nunresolved with a claim: {}\ntest notes: {notes}\n\
         limits: simulated ledger, no chain, no finality oracle -- intents stay Submitted; fee registry cannot run on a live network yet",
        hex(&w.network),
        w.address(),
        hex(&w.registry.digest()),
        journal.len(),
        journal.unresolved().len(),
    ))
    .with("network", hex(&w.network))
    .with("address", w.address())
    .with("fee_registry_digest", hex(&w.registry.digest()))
    .with("fee_policy_id", hex(&policy))
    .with("intents", journal.len() as u64)
    .with("unresolved", journal.unresolved().len() as u64)
    .with("test_notes", notes as u64)
    .with("simulated_ledger", true)
    .with("live_network", false))
}

fn fees(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let epoch = epoch_arg(&mut args)?;
    let inputs = take_flag(&mut args, "--inputs")?
        .map(|v| parse_u64(&v, "--inputs"))
        .transpose()?
        .unwrap_or(1) as usize;
    let outputs = take_flag(&mut args, "--outputs")?
        .map(|v| parse_u64(&v, "--outputs"))
        .transpose()?
        .unwrap_or(1) as usize;
    no_more(args, "fees")?;
    let (policy, table) = w.registry.active_policy(epoch);
    let fee = w
        .registry
        .fee_micro(&policy, epoch, inputs, outputs)
        .map_err(|e| {
            WalletError::new("fee_shape", format!("fee registry refuses that shape: {e}"))
        })?;
    Ok(Out::new(format!(
        "epoch {epoch}: policy {}\nfee for {inputs} input(s) and {outputs} output(s): {fee} micro\n\
         table: base {} + {} per input + {} per output (max {} inputs, {} outputs)\n\
         UNCALIBRATED built-in table; derived from the local registry, not from any live network",
        hex(&policy),
        table.base_micro,
        table.per_input_micro,
        table.per_output_micro,
        table.max_inputs,
        table.max_outputs
    ))
    .with("epoch", epoch)
    .with("fee_policy_id", hex(&policy))
    .with("inputs", inputs as u64)
    .with("outputs", outputs as u64)
    .with("fee_micro", fee)
    .with("base_micro", table.base_micro)
    .with("per_input_micro", table.per_input_micro)
    .with("per_output_micro", table.per_output_micro)
    .with("registry_digest", hex(&w.registry.digest()))
    .with("calibrated", false)
    .with("live_network", false))
}

fn fund(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let op_id = take_flag(&mut args, "--op-id")?;
    let amount = parse_u64(&require_flag(&mut args, "--amount", "fund")?, "--amount")?;
    no_more(args, "fund")?;
    if amount == 0 {
        return Err(WalletError::usage("fund: --amount must be positive"));
    }
    with_op(w, op_id, format!("fund:{amount}"), || {
        let keygen = |e: mini_value::ValueError| WalletError::new("keygen", format!("keygen: {e}"));
        let decoy = || -> Result<(Vec<u8>, Vec<u8>)> {
            let key = StealthKeypair::generate().map_err(keygen)?;
            let blinding = random_scalar_bytes().map_err(keygen)?;
            let commitment = pedersen_commitment_v2(1_000, &blinding)
                .ok_or_else(|| WalletError::new("keygen", "commitment failed"))?;
            Ok((key.spend_public_bytes().to_vec(), commitment.to_vec()))
        };
        let base = w.ledger()?.len_hint();
        let mut entries = Vec::new();
        // A decoy population every ring draws from, created once.
        if base == 0 {
            for _ in 0..RING_SIZE_V3 * 4 {
                entries.push(decoy()?);
            }
        }
        let key = StealthKeypair::generate().map_err(keygen)?;
        let blinding = random_scalar_bytes().map_err(keygen)?;
        let commitment = pedersen_commitment_v2(amount, &blinding)
            .ok_or_else(|| WalletError::new("keygen", "commitment failed"))?;
        let set_index = base + entries.len();
        entries.push((key.spend_public_bytes().to_vec(), commitment.to_vec()));
        for _ in 0..4 {
            entries.push(decoy()?);
        }
        w.append_ledger(&entries)?;
        let note = Note {
            set_index,
            one_time_secret: key.spend_secret_bytes(),
            value: amount,
            blinding,
        };
        w.append_note(&note)?;
        Ok(Out::new(format!(
            "minted one TEST note of {amount} micro into the simulated local output set\nnote id: {}\nThis is not money and exists on no network.",
            hex(&note_id(&note.one_time_secret, set_index))
        ))
        .with("amount_micro", amount)
        .with("note_id", hex(&note_id(&note.one_time_secret, set_index)))
        .with("simulated_ledger", true))
    })
}

trait LenHint {
    fn len_hint(&self) -> usize;
}
impl LenHint for InMemoryOutputSet {
    fn len_hint(&self) -> usize {
        use mini_private_payment::OutputSet;
        self.len()
    }
}

fn balance(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "balance")?;
    let journal = w.journal()?;
    let mut free = 0u64;
    let mut reserved = 0u64;
    for note in w.notes()? {
        if journal
            .note_reserved_by(&note_id(&note.one_time_secret, note.set_index))
            .is_some()
        {
            reserved += note.value;
        } else {
            free += note.value;
        }
    }
    let received: u64 = w.received()?.iter().map(|r| r.amount).sum();
    Ok(Out::new(format!(
        "unreserved test notes: {free} micro\nreserved by an in-flight or settled intent: {reserved} micro\n\
         recognised incoming (not re-spendable in this slice): {received} micro"
    ))
    .with("unreserved_micro", free)
    .with("reserved_micro", reserved)
    .with("received_micro", received)
    .with("simulated_ledger", true))
}

fn intent_create(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let op_id = take_flag(&mut args, "--op-id")?;
    let to_text = require_flag(&mut args, "--to", "intent create")?;
    let amount = parse_u64(
        &require_flag(&mut args, "--amount", "intent create")?,
        "--amount",
    )?;
    let invoice = require_flag(&mut args, "--invoice", "intent create")?;
    let (policy, _) = w.registry.active_policy(0);
    let default_fee = w.registry.fee_micro(&policy, 0, 1, 1).unwrap_or(0);
    let max_fee = take_flag(&mut args, "--max-fee")?
        .map(|v| parse_u64(&v, "--max-fee"))
        .transpose()?
        .unwrap_or(default_fee);
    let expiry = take_flag(&mut args, "--expiry-ms")?
        .map(|v| parse_u64(&v, "--expiry-ms"))
        .transpose()?
        .unwrap_or_else(|| now_ms() + DEFAULT_EXPIRY_MS);
    no_more(args, "intent create")?;
    let to = parse_address(&to_text)?;
    if to.network != w.network {
        return Err(WalletError::new(
            "wrong_network",
            "the recipient address is for a different network than this wallet",
        ));
    }
    let fingerprint = format!("intent-create:{to_text}:{amount}:{invoice}:{max_fee}:{expiry}");
    with_op(w, op_id, fingerprint, || {
        let mut buf = INVOICE_LABEL.to_vec();
        buf.extend_from_slice(invoice.as_bytes());
        let intent = PaymentIntent {
            chain_context: w.network,
            asset_id: blake3_256(ASSET_LABEL),
            invoice_id: blake3_256(&buf),
            recipient_descriptor: to_text.clone().into_bytes(),
            amount_atoms: amount,
            maximum_fee_atoms: max_fee,
            expiry_ms: expiry,
            encrypted_description: Vec::new(),
        };
        let mut journal = w.journal()?;
        let id = intent.id().map_err(intent_err)?;
        let existed = journal.get(&id).is_some();
        let id = journal.create(intent).map_err(intent_err)?;
        w.index_intent(&id)?;
        let stage = journal.get(&id).map(|r| r.stage().name()).unwrap_or("?");
        Ok(Out::new(format!(
            "{} intent {}\nstage: {stage}\namount {amount} micro, fee cap {max_fee} micro\nThe same invoice can never produce a second payment.",
            if existed { "existing" } else { "recorded" },
            id.to_hex()
        ))
        .with("intent_id", id.to_hex())
        .with("stage", stage)
        .with("already_existed", existed)
        .with("amount_micro", amount)
        .with("max_fee_micro", max_fee))
    })
}

fn intent_approve(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let op_id = take_flag(&mut args, "--op-id")?;
    let id = intent_arg(&mut args, "intent approve")?;
    no_more(args, "intent approve")?;
    with_op(w, op_id, format!("intent-approve:{}", id.to_hex()), || {
        let mut journal = w.journal()?;
        let stage = journal
            .get(&id)
            .ok_or_else(|| intent_err(IntentError::UnknownIntent))?
            .stage();
        if stage == Stage::Draft {
            journal.approve(&id, now_ms()).map_err(intent_err)?;
        }
        let now = journal.get(&id).map(|r| r.stage().name()).unwrap_or("?");
        Ok(Out::new(format!("intent {} is {now}", id.to_hex()))
            .with("intent_id", id.to_hex())
            .with("stage", now))
    })
}

fn describe(id: &IntentId, record: &mini_payment_intent::PaymentRecord) -> Out {
    let intent = record.intent();
    let mut out = Out::new(format!(
        "intent {}\nstage: {}\namount {} micro, fee cap {} micro, expiry {} ms",
        id.to_hex(),
        record.stage().name(),
        intent.amount_atoms,
        intent.maximum_fee_atoms,
        intent.expiry_ms
    ))
    .with("intent_id", id.to_hex())
    .with("stage", record.stage().name())
    .with("amount_micro", intent.amount_atoms)
    .with("max_fee_micro", intent.maximum_fee_atoms)
    .with("expiry_ms", intent.expiry_ms)
    .with("terminal", record.stage().is_terminal());
    if let Some(claim) = record.prepared() {
        out.human.push_str(&format!(
            "\nclaim: {}\nfee: {} micro (registry-derived)",
            hex(&claim.claim_id),
            claim.fee_atoms
        ));
        out = out
            .with("claim_id", hex(&claim.claim_id))
            .with("fee_micro", claim.fee_atoms);
    }
    if let Some(evidence) = record.resolution_evidence() {
        out = out.with("resolution_evidence", hex(evidence));
    }
    out
}

fn intent_show(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let id = intent_arg(&mut args, "intent show")?;
    no_more(args, "intent show")?;
    let journal = w.journal()?;
    let record = journal
        .get(&id)
        .ok_or_else(|| intent_err(IntentError::UnknownIntent))?;
    Ok(describe(&id, record))
}

fn history(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "history")?;
    let journal = w.journal()?;
    let mut lines = Vec::new();
    let mut rows = Vec::new();
    for id in w.intent_ids()? {
        if let Some(record) = journal.get(&id) {
            lines.push(format!(
                "{}  {:<9}  {} micro",
                id.to_hex(),
                record.stage().name(),
                record.intent().amount_atoms
            ));
            rows.push(json!({
                "intent_id": id.to_hex(),
                "stage": record.stage().name(),
                "amount_micro": record.intent().amount_atoms,
                "claim_id": record.prepared().map(|c| hex(&c.claim_id)),
            }));
        }
    }
    Ok(Out::new(if lines.is_empty() {
        "no payment intents".to_string()
    } else {
        lines.join("\n")
    })
    .with("intents", Value::Array(rows)))
}

fn claim_build(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let op_id = take_flag(&mut args, "--op-id")?;
    let id = intent_arg(&mut args, "claim build")?;
    let epoch = epoch_arg(&mut args)?;
    no_more(args, "claim build")?;
    with_op(
        w,
        op_id,
        format!("claim-build:{}:{epoch}", id.to_hex()),
        || {
            let mut journal = w.journal()?;
            let record = journal
                .get(&id)
                .ok_or_else(|| intent_err(IntentError::UnknownIntent))?
                .clone();
            // A repeat returns the exact claim already fixed; it never builds a
            // second payment for the same intent.
            if let Some(claim) = record.prepared() {
                return Ok(Out::new(format!(
                    "claim {} was already prepared for this intent ({}); returning it unchanged",
                    hex(&claim.claim_id),
                    record.stage().name()
                ))
                .with("intent_id", id.to_hex())
                .with("claim_id", hex(&claim.claim_id))
                .with("fee_micro", claim.fee_atoms)
                .with("stage", record.stage().name())
                .with("already_prepared", true));
            }
            if record.stage() != Stage::Approved {
                return Err(WalletError::new(
                    "illegal_transition",
                    format!(
                        "intent is {}; only an Approved intent can build a claim",
                        record.stage().name()
                    ),
                ));
            }
            let intent = record.intent().clone();
            if now_ms() >= intent.expiry_ms {
                journal
                    .expire_unprepared(&id, now_ms())
                    .map_err(intent_err)?;
                return Err(intent_err(IntentError::Expired));
            }
            let to = parse_address(&String::from_utf8_lossy(&intent.recipient_descriptor))?;
            if to.network != w.network || intent.chain_context != w.network {
                return Err(WalletError::new(
                    "wrong_network",
                    "intent is for a different network",
                ));
            }
            let (policy, _) = w.registry.active_policy(epoch);
            let fee = w
                .registry
                .fee_micro(&policy, epoch, 1, 1)
                .map_err(|e| WalletError::new("fee_shape", format!("fee registry: {e}")))?;
            if fee > intent.maximum_fee_atoms {
                return Err(WalletError::new(
                "fee_above_cap",
                format!(
                    "insufficient fee budget: the registry fee is {fee} micro but this intent authorized at most {} micro",
                    intent.maximum_fee_atoms
                ),
            ));
            }
            let need = intent.amount_atoms + fee;
            let note = w
            .notes()?
            .into_iter()
            .find(|n| {
                n.value == need
                    && journal
                        .note_reserved_by(&note_id(&n.one_time_secret, n.set_index))
                        .is_none()
            })
            .ok_or_else(|| {
                WalletError::new(
                    "no_funding_note",
                    format!(
                        "no unreserved test note of exactly {need} micro (amount + fee); this slice has no change output -- `fund --amount {need}`"
                    ),
                )
            })?;
            let fees = RegistryFees {
                registry: &w.registry,
                epoch,
            };
            let (claim, _) = build_v3_with_fees(
                &PaymentRequestV3 {
                    network_id: w.network,
                    fee_policy_id: policy,
                    spends: vec![SpendableOutputV3 {
                        set_index: note.set_index,
                        one_time_secret: note.one_time_secret,
                        value_micro: note.value,
                        blinding: note.blinding,
                    }],
                    recipients: vec![RecipientV3 {
                        spend_public: to.spend_public.to_vec(),
                        view_public: to.view_public.to_vec(),
                        amount_micro: intent.amount_atoms,
                        // The invoice id travels inside the encrypted memo; only
                        // the recipient's view key reads it.
                        purpose: PaymentPurpose::new(intent.invoice_id.to_vec()),
                    }],
                },
                &w.ledger()?,
                &fees,
            )
            .map_err(claim_err)?;
            let verified = verify_v3_with_fees(&claim, &w.network, &fees).map_err(claim_err)?;
            let mut prepared = prepared_from_v3(
                &intent,
                &verified,
                vec![note_id(&note.one_time_secret, note.set_index)],
            )
            .map_err(intent_err)?;
            // `prepared_from_v3` still quotes the legacy placeholder fee; record
            // the registry fee the claim actually balanced to.
            prepared.fee_atoms = fee;
            let claim_id = prepared.claim_id;
            journal.prepare(&id, prepared).map_err(intent_err)?;
            Ok(Out::new(format!(
            "built and verified claim {}\nfee {fee} micro from the local registry (policy {})\nThe exact bytes and the funding note are now journaled; nothing has been sent.",
            hex(&claim_id),
            hex(&policy)
        ))
        .with("intent_id", id.to_hex())
        .with("claim_id", hex(&claim_id))
        .with("fee_micro", fee)
        .with("fee_policy_id", hex(&policy))
        .with("stage", "Prepared")
        .with("already_prepared", false))
        },
    )
}

fn claim_export(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let id = intent_arg(&mut args, "claim export")?;
    let out_path = PathBuf::from(require_flag(&mut args, "--out", "claim export")?);
    no_more(args, "claim export")?;
    let journal = w.journal()?;
    let claim = journal
        .get(&id)
        .ok_or_else(|| intent_err(IntentError::UnknownIntent))?
        .prepared()
        .ok_or_else(|| WalletError::new("no_claim", "this intent has no prepared claim"))?;
    write_atomic(&out_path, &claim.claim_bytes)?;
    Ok(Out::new(format!(
        "wrote claim {} ({} bytes) to {}",
        hex(&claim.claim_id),
        claim.claim_bytes.len(),
        out_path.display()
    ))
    .with("claim_id", hex(&claim.claim_id))
    .with("bytes", claim.claim_bytes.len() as u64))
}

fn claim_verify(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let epoch = epoch_arg(&mut args)?;
    let file = take_flag(&mut args, "--file")?;
    let claim_id = take_flag(&mut args, "--claim-id")?;
    no_more(args, "claim verify")?;
    let bytes = match (file, claim_id) {
        (Some(path), None) => read_small(Path::new(&path))?
            .ok_or_else(|| WalletError::usage("claim file does not exist"))?,
        (None, Some(id)) => {
            let id = hex32(&id, "--claim-id")?;
            let mut found = None;
            for pool in ["outbox", "inbox"] {
                if let Some(bytes) = w.get_claim(pool, &id)? {
                    found = Some(bytes);
                    break;
                }
            }
            found.ok_or_else(|| {
                WalletError::new("unknown_claim", "no such claim in the outbox or inbox")
            })?
        }
        _ => {
            return Err(WalletError::usage(
                "claim verify needs exactly one of --file or --claim-id",
            ))
        }
    };
    let verified = w.verify_claim_bytes(&bytes, epoch)?;
    let claim = verified.claim();
    let (policy, _) = w.registry.active_policy(epoch);
    Ok(Out::new(format!(
        "claim {} verifies on network {} at epoch {epoch}\n{} input(s), {} output(s); fee policy {} accepted by the local registry\n\
         Verification here is structural + cryptographic (ring signatures, range proofs, balance incl. registry fee); ring membership is NOT checked against any chain",
        hex(verified.claim_id()),
        hex(&w.network),
        claim.inputs.len(),
        claim.outputs.len(),
        hex(&claim.fee_policy_id),
    ))
    .with("claim_id", hex(verified.claim_id()))
    .with("inputs", claim.inputs.len() as u64)
    .with("outputs", claim.outputs.len() as u64)
    .with("fee_policy_id", hex(&claim.fee_policy_id))
    .with("registry_policy_id", hex(&policy))
    .with("epoch", epoch)
    .with("chain_membership_checked", false))
}

/// `claim inspect --file F`: verify a claim file and report, WITHOUT storing
/// anything, what a service provider needs to accept it as payment: the
/// network, the key images (the replay-protection key), and which outputs
/// this wallet's view key recognises, with their amounts. Added for paid
/// seeding (R3): `mini` cannot link the value stack, so it spawns this.
fn claim_inspect(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let epoch = epoch_arg(&mut args)?;
    let file = require_flag(&mut args, "--file", "claim inspect")?;
    no_more(args, "claim inspect")?;
    let bytes = read_small(Path::new(&file))?
        .ok_or_else(|| WalletError::usage("claim file does not exist"))?;
    if Wallet::canonical_claim_id(&bytes).is_none() {
        return Err(WalletError::new(
            "claim_malformed",
            "not a canonically encoded V3 claim (or over the size limit)",
        ));
    }
    let verified = w.verify_claim_bytes(&bytes, epoch)?;
    let mut key_images: Vec<String> = verified.key_images().map(hex).collect();
    key_images.sort();
    let (payments, unreadable) = match scan_one_v3(&w.view_secret, &w.spend_public, &verified) {
        Ok(found) => (found, false),
        Err(_) => (Vec::new(), true),
    };
    let rows: Vec<Value> = payments
        .iter()
        .map(|p| {
            json!({
                "output_index": p.output_index,
                "amount_micro": p.note.amount_micro,
                "invoice_id": hex(&p.note.purpose.reference),
            })
        })
        .collect();
    let total: u64 = payments.iter().map(|p| p.note.amount_micro).sum();
    Ok(Out::new(format!(
        "claim {} verifies on network {}; {} key image(s); {} output(s) recognised for this wallet ({total} micro)\n\
         Nothing was stored. Ring membership is NOT checked against any chain.",
        hex(verified.claim_id()),
        hex(&w.network),
        key_images.len(),
        rows.len(),
    ))
    .with("claim_id", hex(verified.claim_id()))
    .with("network", hex(&w.network))
    .with("address", w.address())
    .with(
        "key_images",
        Value::Array(key_images.into_iter().map(Value::String).collect()),
    )
    .with("payments", Value::Array(rows))
    .with("total_micro", total)
    .with("unreadable_to_me", unreadable)
    .with("chain_membership_checked", false))
}

fn submit(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let op_id = take_flag(&mut args, "--op-id")?;
    let id = intent_arg(&mut args, "submit")?;
    no_more(args, "submit")?;
    with_op(w, op_id, format!("submit:{}", id.to_hex()), || {
        let mut journal = w.journal()?;
        let record = journal
            .get(&id)
            .ok_or_else(|| intent_err(IntentError::UnknownIntent))?;
        let stage = record.stage();
        let claim = record
            .prepared()
            .ok_or_else(|| WalletError::new("no_claim", "build a claim first (`claim build`)"))?
            .clone();
        if !matches!(stage, Stage::Prepared | Stage::Submitted | Stage::Pending) {
            return Err(WalletError::new(
                "illegal_transition",
                format!("intent is {}; nothing to submit", stage.name()),
            ));
        }
        // Publish the exact journaled bytes first; the journal only moves once
        // they are durable, so a crash re-publishes the same claim.
        w.store_claim("outbox", &claim.claim_bytes)?;
        if stage == Stage::Prepared {
            journal.mark_submitted(&id).map_err(intent_err)?;
        }
        Ok(Out::new(format!(
            "claim {} is in the outbox; the intent is Submitted\nHand the claim file to the recipient (`claim export`); nothing is sent by this wallet. The intent stays Submitted: no finality oracle exists in this slice.",
            hex(&claim.claim_id)
        ))
        .with("intent_id", id.to_hex())
        .with("claim_id", hex(&claim.claim_id))
        .with("stage", "Submitted"))
    })
}

fn identity_show(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "identity show")?;
    let (human, device) = w.identity()?;
    Ok(Out::new(format!(
        "transport identity (separate from the `mini` identity)\nroot: {}\ndevice: {}",
        human.did().as_str(),
        device.did().as_str()
    ))
    .with("root_did", human.did().as_str())
    .with("device_did", device.did().as_str()))
}

fn put_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn identity_export(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "identity export-kel")?;
    let (human, device) = w.identity()?;
    let mut bundle = Vec::new();
    put_len(&mut bundle, &human.kel().to_bytes());
    put_len(&mut bundle, &device.kel().to_bytes());
    Ok(Out::new(hex(&bundle))
        .with("root_did", human.did().as_str())
        .with("bundle", hex(&bundle)))
}

fn identity_trust(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    if args.len() != 1 {
        return Err(WalletError::usage("identity trust-kel <bundle-hex>"));
    }
    let bundle = unhex(&args.remove(0)).ok_or_else(|| WalletError::usage("bundle must be hex"))?;
    let take = |cursor: &mut &[u8]| -> Result<Vec<u8>> {
        if cursor.len() < 4 {
            return Err(WalletError::usage("bundle is truncated"));
        }
        let len = u32::from_be_bytes(cursor[..4].try_into().expect("4 bytes")) as usize;
        if cursor.len() < 4 + len || len > 1024 * 1024 {
            return Err(WalletError::usage("bundle is truncated or oversized"));
        }
        let part = cursor[4..4 + len].to_vec();
        *cursor = &cursor[4 + len..];
        Ok(part)
    };
    let mut cursor = bundle.as_slice();
    let root = Kel::from_bytes(&take(&mut cursor)?)
        .map_err(|e| WalletError::new("identity", format!("root log: {e}")))?;
    let device = Kel::from_bytes(&take(&mut cursor)?)
        .map_err(|e| WalletError::new("identity", format!("device log: {e}")))?;
    if !cursor.is_empty() {
        return Err(WalletError::usage("bundle has trailing bytes"));
    }
    root.verify()
        .and_then(|_| device.verify())
        .map_err(|e| WalletError::new("identity", format!("log does not verify: {e}")))?;
    did_mini::verify_delegation(&root, &device).map_err(|e| {
        WalletError::new(
            "identity",
            format!("device is not delegated by the root: {e}"),
        )
    })?;
    let (own, _) = w.identity()?;
    if root.did() == own.did() {
        return Err(WalletError::usage(
            "that bundle is this wallet's own identity",
        ));
    }
    let dir = w.trusted_dir();
    mini_durable::create_dir_all(&dir).map_err(WalletError::io)?;
    for kel in [&root, &device] {
        let path = dir.join(format!(
            "{}.kel",
            hex(&blake3_256(kel.did().as_str().as_bytes()))
        ));
        let bytes = kel.to_bytes();
        match read_small(&path)? {
            Some(existing) if existing != bytes => {
                return Err(WalletError::new(
                    "identity",
                    "a different log for that identity is already trusted; rotation handling is not built",
                ))
            }
            Some(_) => {}
            None => write_atomic(&path, &bytes)?,
        }
    }
    Ok(Out::new(format!(
        "now recording {} as a trusted identity (no transport uses it in this slice)",
        root.did().as_str()
    ))
    .with("peer_did", root.did().as_str()))
}

fn receive_scan(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let epoch = epoch_arg(&mut args)?;
    no_more(args, "receive scan")?;
    let mut known = w.received()?;
    let (mut added, mut unverifiable, mut unreadable) = (0u64, 0u64, 0u64);
    for id in w.claim_ids("inbox")? {
        let Some(bytes) = w.get_claim("inbox", &id)? else {
            continue;
        };
        let Ok(verified) = w.verify_claim_bytes(&bytes, epoch) else {
            unverifiable += 1;
            continue;
        };
        match scan_one_v3(&w.view_secret, &w.spend_public, &verified) {
            Ok(found) => {
                for payment in found {
                    let entry = Received {
                        claim_id: id,
                        output_index: payment.output_index,
                        amount: payment.note.amount_micro,
                        purpose: payment.note.purpose.reference.clone(),
                    };
                    if !known
                        .iter()
                        .any(|k| k.claim_id == id && k.output_index == entry.output_index)
                    {
                        known.push(entry);
                        added += 1;
                    }
                }
            }
            Err(_) => unreadable += 1,
        }
    }
    w.save_received(&known)?;
    let total: u64 = known.iter().map(|r| r.amount).sum();
    Ok(Out::new(format!(
        "{added} new payment(s) recognised for this wallet's view key; {} recognised in total ({total} micro)\n{unverifiable} claim(s) in the inbox did not verify; {unreadable} addressed here but unreadable\n\
         Recognised incoming notes are not re-spendable in this slice (no ledger import).",
        known.len()
    ))
    .with("new", added)
    .with("recognised", known.len() as u64)
    .with("total_micro", total)
    .with("unverifiable", unverifiable)
    .with("unreadable", unreadable))
}

fn receive_list(w: &Wallet, args: Vec<String>) -> Result<Out> {
    no_more(args, "receive list")?;
    let known = w.received()?;
    let rows: Vec<Value> = known
        .iter()
        .map(|r| {
            json!({
                "claim_id": hex(&r.claim_id),
                "output_index": r.output_index,
                "amount_micro": r.amount,
                "invoice_id": hex(&r.purpose),
            })
        })
        .collect();
    let human = if known.is_empty() {
        "no recognised incoming payments".to_string()
    } else {
        known
            .iter()
            .map(|r| {
                format!(
                    "{}  #{}  {} micro",
                    hex(&r.claim_id),
                    r.output_index,
                    r.amount
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(Out::new(human).with("payments", Value::Array(rows)))
}

fn receive_import(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let epoch = epoch_arg(&mut args)?;
    let file = require_flag(&mut args, "--file", "receive import")?;
    no_more(args, "receive import")?;
    let bytes = read_small(Path::new(&file))?
        .ok_or_else(|| WalletError::usage("claim file does not exist"))?;
    // Same verification a local build gets; an unverifiable claim never lands
    // in the inbox.
    w.verify_claim_bytes(&bytes, epoch)?;
    let id = w.store_claim("inbox", &bytes)?;
    Ok(Out::new(format!(
        "claim {} verified and stored in the inbox; run `receive scan` to look for payments to this wallet\n\
         Verification does not check ring membership against any chain.",
        hex(&id)
    ))
    .with("claim_id", hex(&id)))
}
