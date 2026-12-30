//! Paid storage on other people's devices, with nobody online to check it.
//!
//! **Maturity: experimental prototype, unaudited, test credit only
//! (D-0795, D-0037/D-0047).** Nothing in the tree calls this module; it moves
//! no money and is not wired to any ledger or to `mini-storage`.
//!
//! A file is cut into shards (`mini-erasure`) and each shard is leased to one
//! device. Every day public randomness picks one small block of the shard. The
//! holder hashes that block with the lease and the day. If the result is low
//! enough the holder has won a prize and publishes the block with its proof.
//! The odds are set so that the average income is the rent.
//!
//! So a device that keeps everything earns the full rent, one that secretly
//! dropped half earns half, and one that keeps nothing earns nothing. The owner
//! can be offline for months. The idea of a lottery that only a real holder can
//! play is from Permacoin (Miller, Juels, Shi, Parno and Katz, 2014). **This
//! variant of it is ours and has had no outside review.**
//!
//! A lease is opened on the ledger with its own escrow before its first day, so
//! an owner cannot promise one purse to many holders and no bond is needed. The
//! price is one ledger entry per lease, and a public count of leases.
//!
//! What this cannot do:
//! - prove that two shards sit in two different homes. One stored copy earns on
//!   every lease of the same shard, whoever the holders claim to be;
//! - stop a holder that fetches the one block from other holders on demand;
//! - make a holder hand the file back (that is paid separately, by the tick);
//! - notice that a shard is compressible. Encrypt before cutting: a holder of a
//!   shard full of zeros can delete it and still win every draw;
//! - survive bad randomness. Whoever makes the daily beacon must be unable to
//!   choose it or know it early. Nothing in this repository provides one.

use crate::ticks::{hash, lottery_reserve, Hash};
use mini_crypto::keys::{Signature, SigningKey, VerifyingKey};
use mini_crypto::SignatureSuite;
use std::collections::{BTreeMap, BTreeSet};

/// Small, so a winning claim is small.
pub const BLOCK_BYTES: usize = 1024;
/// Days a holder has to hand in a win.
pub const CLAIM_DAYS: u32 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShelfError {
    BadLease,
    BadSignature,
    /// The day is outside the lease, in the future, or too long ago.
    BadDay,
    /// The block is not the one asked for, or not part of the shard.
    BadBlock,
    NotAWin,
    AlreadyPaid,
    /// The lease is not open on this ledger, or its escrow has run out.
    Empty,
    /// The lease is not the deal this holder agreed to.
    BadDeal,
    WrongNetwork,
}
impl std::fmt::Display for ShelfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "storage lease refused: {self:?}")
    }
}
impl std::error::Error for ShelfError {}
type Result<T> = std::result::Result<T, ShelfError>;

fn leaf(i: u32, block: &[u8]) -> Hash {
    hash("mininet/shelf-leaf/v1", &[&i.to_be_bytes(), block])
}
fn node(a: &Hash, b: &Hash) -> Hash {
    hash("mininet/shelf-node/v1", &[a, b])
}

/// The block count is part of the root. Without that, an owner could sign a
/// true tree with a false count, and the holder would lose every draw that asks
/// for a block that does not exist.
fn seal(blocks: u32, top: &Hash) -> Hash {
    hash("mininet/shelf-root/v1", &[&blocks.to_be_bytes(), top])
}

/// A shard as its holder keeps it. The tree doubles the last node of an odd
/// row. That is safe here: every leaf hashes its own position, and the root
/// commits to the block count.
pub struct Shard {
    blocks: Vec<Vec<u8>>,
    rows: Vec<Vec<Hash>>,
}
impl Shard {
    pub fn new(data: &[u8]) -> Option<Self> {
        if data.is_empty() || u32::try_from(data.len().div_ceil(BLOCK_BYTES)).is_err() {
            return None;
        }
        let blocks: Vec<Vec<u8>> = data.chunks(BLOCK_BYTES).map(<[u8]>::to_vec).collect();
        let mut rows = vec![blocks
            .iter()
            .enumerate()
            .map(|(i, b)| leaf(i as u32, b))
            .collect::<Vec<_>>()];
        while rows[rows.len() - 1].len() > 1 {
            let last = &rows[rows.len() - 1];
            let up = last
                .chunks(2)
                .map(|p| node(&p[0], p.last().expect("one or two")))
                .collect();
            rows.push(up);
        }
        Some(Self { blocks, rows })
    }
    pub fn root(&self) -> Hash {
        seal(self.blocks(), &self.rows[self.rows.len() - 1][0])
    }
    pub fn blocks(&self) -> u32 {
        self.blocks.len() as u32
    }
    fn path(&self, mut i: usize) -> Vec<Hash> {
        let mut out = Vec::new();
        for row in &self.rows[..self.rows.len() - 1] {
            out.push(*row.get(i ^ 1).unwrap_or(&row[i]));
            i /= 2;
        }
        out
    }
}
fn root_from(mut i: u32, blocks: u32, block: &[u8], path: &[Hash]) -> Option<Hash> {
    let mut width = blocks;
    let mut h = leaf(i, block);
    for side in path {
        if width <= 1 {
            return None;
        }
        h = if i.is_multiple_of(2) {
            node(&h, side)
        } else {
            node(side, &h)
        };
        i /= 2;
        width = width.div_ceil(2);
    }
    (width == 1).then(|| seal(blocks, &h))
}

/// One shard, one holder, one price. It names no person and no file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The one network this may be claimed on.
    pub network: Hash,
    pub purse: Hash,
    pub shard_root: Hash,
    pub blocks: u32,
    pub holder_payout: Hash,
    /// Where the unspent escrow returns when the lease is over.
    pub owner_refund: Hash,
    pub first_day: u32,
    pub days: u32,
    pub rent_per_day: u64,
    pub prize: u64,
}
impl Lease {
    pub fn id(&self) -> Hash {
        hash(
            "mininet/shelf-lease/v1",
            &[
                &self.network,
                &self.purse,
                &self.shard_root,
                &self.blocks.to_be_bytes(),
                &self.holder_payout,
                &self.owner_refund,
                &self.first_day.to_be_bytes(),
                &self.days.to_be_bytes(),
                &self.rent_per_day.to_be_bytes(),
                &self.prize.to_be_bytes(),
            ],
        )
    }
    fn check(&self) -> Result<()> {
        let ok = self.blocks > 0
            && self.days > 0
            && self
                .first_day
                .checked_add(self.days)
                .and_then(|end| end.checked_add(CLAIM_DAYS))
                .is_some()
            && self.rent_per_day > 0
            && self.rent_per_day <= self.prize;
        if ok {
            Ok(())
        } else {
            Err(ShelfError::BadLease)
        }
    }
    /// What opening this lease locks up.
    pub fn escrow(&self) -> Option<u64> {
        lottery_reserve(self.rent_per_day, self.days, self.prize)
    }
    fn covers(&self, day: u32) -> bool {
        day >= self.first_day && day < self.first_day + self.days
    }
    fn asked_block(&self, id: &Hash, day: u32, beacon: &Hash) -> u32 {
        let h = hash("mininet/shelf-ask/v1", &[id, &day.to_be_bytes(), beacon]);
        let r = u64::from_be_bytes(h[..8].try_into().expect("8 bytes"));
        ((r as u128 * self.blocks as u128) >> 64) as u32
    }
    fn wins(&self, id: &Hash, day: u32, beacon: &Hash, block: &[u8]) -> bool {
        let h = hash(
            "mininet/shelf-draw/v1",
            &[id, &day.to_be_bytes(), beacon, block],
        );
        let draw = u64::from_be_bytes(h[..8].try_into().expect("8 bytes"));
        (draw as u128) * (self.prize as u128) < (self.rent_per_day as u128) << 64
    }
}

#[derive(Clone)]
pub struct SignedLease {
    pub lease: Lease,
    pub key: VerifyingKey,
    pub signature: Signature,
}
/// The only thing the owner signs here. Ed25519 only: `SigningKey::sign` panics
/// on any other suite, so refuse it first.
pub fn sign_lease(key: &SigningKey, lease: Lease) -> Result<SignedLease> {
    lease.check()?;
    if key.suite() != SignatureSuite::Ed25519
        || crate::ticks::purse_id(&key.verifying_key()) != lease.purse
    {
        return Err(ShelfError::BadSignature);
    }
    let signature = key.sign(&lease.id());
    Ok(SignedLease {
        lease,
        key: key.verifying_key(),
        signature,
    })
}
impl SignedLease {
    pub fn verify(&self) -> Result<Hash> {
        self.lease.check()?;
        let id = self.lease.id();
        if self.key.suite() != SignatureSuite::Ed25519
            || crate::ticks::purse_id(&self.key) != self.lease.purse
        {
            return Err(ShelfError::BadSignature);
        }
        self.key
            .verify_strict(&id, &self.signature)
            .map_err(|_| ShelfError::BadSignature)?;
        Ok(id)
    }
    /// What a holder checks before it stores anything. It cannot see the ledger:
    /// also check [`ShelfBook::is_open`].
    pub fn accept(&self, shard: &Shard, network: &Hash, ask: u64, payout: &Hash) -> Result<Hash> {
        let id = self.verify()?;
        let l = &self.lease;
        if l.network != *network {
            return Err(ShelfError::WrongNetwork);
        }
        let ok = l.shard_root == shard.root()
            && l.blocks == shard.blocks()
            && l.rent_per_day >= ask
            && l.holder_payout == *payout;
        if ok {
            Ok(id)
        } else {
            Err(ShelfError::BadDeal)
        }
    }
    /// The holder's whole daily job. `None` on most days.
    pub fn play(&self, shard: &Shard, day: u32, beacon: &Hash) -> Option<Win> {
        let id = self.lease.id();
        if !self.lease.covers(day) {
            return None;
        }
        let i = self.lease.asked_block(&id, day, beacon) as usize;
        let block = shard.blocks.get(i)?;
        self.lease.wins(&id, day, beacon, block).then(|| Win {
            signed: self.clone(),
            day,
            block: block.clone(),
            path: shard.path(i),
        })
    }
}

#[derive(Clone)]
pub struct Win {
    pub signed: SignedLease,
    pub day: u32,
    pub block: Vec<u8>,
    pub path: Vec<Hash>,
}
impl Win {
    pub fn verify(&self, beacon: &Hash) -> Result<Hash> {
        let id = self.signed.verify()?;
        let l = &self.signed.lease;
        if !l.covers(self.day) {
            return Err(ShelfError::BadDay);
        }
        let i = l.asked_block(&id, self.day, beacon);
        if self.block.len() > BLOCK_BYTES
            || root_from(i, l.blocks, &self.block, &self.path) != Some(l.shard_root)
        {
            return Err(ShelfError::BadBlock);
        }
        if l.wins(&id, self.day, beacon, &self.block) {
            Ok(id)
        } else {
            Err(ShelfError::NotAWin)
        }
    }
}

#[derive(Debug, Clone)]
struct OpenLease {
    escrow: u64,
    /// Last day on which a win may still be handed in.
    last_claim: u32,
    refund: Hash,
    done: BTreeSet<u32>,
}

/// Model of what the ledger enforces: real randomness, one prize per lease per
/// day, and only from that lease's own escrow. Not a ledger (M2, M3). `today`
/// is the ledger's own day and must never run backwards.
pub struct ShelfBook {
    network: Hash,
    beacons: BTreeMap<u32, Hash>,
    leases: BTreeMap<Hash, OpenLease>,
    paid: BTreeMap<Hash, u128>,
}
impl ShelfBook {
    pub fn new(network: Hash) -> Self {
        Self {
            network,
            beacons: BTreeMap::new(),
            leases: BTreeMap::new(),
            paid: BTreeMap::new(),
        }
    }
    /// Record a day's randomness. It can never be replaced.
    pub fn publish_beacon(&mut self, day: u32, beacon: Hash) -> Result<()> {
        if self.beacons.contains_key(&day) {
            return Err(ShelfError::BadDay);
        }
        self.beacons.insert(day, beacon);
        Ok(())
    }
    /// Open a lease and return the escrow it locks. It must be opened before its
    /// first day, and before the beacon of that or any later day: anyone who knows a day's beacon while still choosing the terms
    /// can pick terms that win, or that lose.
    pub fn open(&mut self, signed: &SignedLease, today: u32) -> Result<u64> {
        let id = signed.verify()?;
        let l = &signed.lease;
        if l.network != self.network {
            return Err(ShelfError::WrongNetwork);
        }
        let known = self.beacons.range(l.first_day..).next().is_some();
        if today >= l.first_day || known {
            return Err(ShelfError::BadDay);
        }
        if self.leases.contains_key(&id) {
            return Err(ShelfError::BadLease);
        }
        let escrow = l.escrow().ok_or(ShelfError::BadLease)?;
        self.leases.insert(
            id,
            OpenLease {
                escrow,
                last_claim: l.first_day + (l.days - 1) + CLAIM_DAYS,
                refund: l.owner_refund,
                done: BTreeSet::new(),
            },
        );
        Ok(escrow)
    }
    pub fn is_open(&self, id: &Hash) -> bool {
        self.leases.contains_key(id)
    }
    /// Escrow still held for a lease.
    pub fn escrow(&self, id: &Hash) -> Option<u64> {
        self.leases.get(id).map(|l| l.escrow)
    }
    pub fn paid(&self, to: &Hash) -> u128 {
        self.paid.get(to).copied().unwrap_or(0)
    }
    pub fn redeem(&mut self, win: &Win, today: u32) -> Result<u64> {
        if win.day > today || today - win.day > CLAIM_DAYS {
            return Err(ShelfError::BadDay);
        }
        let beacon = self.beacons.get(&win.day).ok_or(ShelfError::BadDay)?;
        // Leases are keyed by the hash of every term, network included, so an
        // open one here is this exact lease on this network.
        let open = self
            .leases
            .get_mut(&win.signed.lease.id())
            .ok_or(ShelfError::Empty)?;
        if open.done.contains(&win.day) {
            return Err(ShelfError::AlreadyPaid);
        }
        win.verify(beacon)?;
        let l = &win.signed.lease;
        open.escrow = open.escrow.checked_sub(l.prize).ok_or(ShelfError::Empty)?;
        open.done.insert(win.day);
        *self.paid.entry(l.holder_payout).or_default() += u128::from(l.prize);
        Ok(l.prize)
    }
    /// Return what is left once no win can be handed in any more. The lease id
    /// cannot come back, because its first day is long past.
    pub fn close(&mut self, id: &Hash, today: u32) -> Result<u64> {
        let l = self.leases.get(id).ok_or(ShelfError::Empty)?;
        if today <= l.last_claim {
            return Err(ShelfError::BadDay);
        }
        let (rest, refund) = (l.escrow, l.refund);
        self.leases.remove(id);
        *self.paid.entry(refund).or_default() += u128::from(rest);
        Ok(rest)
    }
}

/// Smallest number of shards so that at least `need` are online with the wanted
/// chance, when each home is online a share `up` of the time on its own.
///
/// **Planning arithmetic only.** It uses floating point and must never decide a
/// payout. Real homes in one town fail together, so treat it as a lower bound.
pub fn shards_needed(need: u32, up: f64, wanted: f64) -> Option<u32> {
    if !(up > 0.0 && up <= 1.0 && (0.0..=1.0).contains(&wanted)) {
        return None;
    }
    if up == 1.0 {
        return Some(need);
    }
    (need..=4000).find(|&n| {
        // Logarithms, because (1 - up)^n is far below the smallest f64 for a
        // large file and would silently round to "never fails".
        let mut ln_p = f64::from(n) * (1.0 - up).ln();
        let mut below = 0.0;
        for i in 0..need {
            below += ln_p.exp();
            ln_p += (f64::from(n - i) / f64::from(i + 1) * up / (1.0 - up)).ln();
        }
        1.0 - below >= wanted
    })
}

#[cfg(test)]
#[path = "shelf_tests.rs"]
mod tests;
