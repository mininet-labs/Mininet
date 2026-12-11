//! Passphrase sealing of the identity seed files at rest (D-0778).
//!
//! **What this is.** `human.seed` and `device.seed` hold 64 raw secret bytes
//! (`current || next`). [`seal`] wraps those bytes under a key stretched from
//! an operator passphrase with Argon2id (the `argon2` crate, the same
//! reviewed dependency and the same 256 MiB, 3 pass, 1 lane profile as
//! `mini-custody`'s share store) and the existing `mini-crypto`
//! ChaCha20-Poly1305. Nothing here is a new construction: it is the standard
//! "password -> KDF -> AEAD" composition. `mini-custody` is deliberately not
//! linked.
//!
//! **Format** (`MSEEDv1`, 128 bytes): `magic(8) | m_kib(4) | t(4) | p(4) |
//! salt(16) | nonce(12) | AEAD(seed pair, 64) + tag(16)`. The associated data
//! is `magic | m | t | p | role`, so a sealed human seed can never be opened
//! as a device seed, and the cost parameters cannot be lowered without
//! failing authentication. On read, parameters outside a fixed window are
//! refused before any hashing, so a tampered header cannot pick a cheap KDF
//! or an unbounded one.
//!
//! **Passphrase input.** Never on the command line and never in an
//! environment *value*: `--passphrase-file PATH` (or the path in
//! `MININET_PASSPHRASE_FILE`), where `-` reads one line from standard input.
//! A file must be owner-only. The passphrase is cached for the life of the
//! process and zeroized on drop of the cache entry.
//!
//! **Honest limits.** This protects a seed file that is copied, backed up or
//! stolen while the process is not running. It does not protect against
//! malware that runs as the same user while the identity is loaded, a
//! passphrase file stored next to the seed, a weak passphrase, or a memory
//! dump of a running `mini` process. Only the two identity seed files are
//! covered; the other secret files in a `--home` (witness key, swarm, resident
//! and BETA wallet material) remain plaintext owner-only files. Unaudited.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use mini_crypto::{AeadKey, AeadNonce, AeadSuite};
use zeroize::{Zeroize, Zeroizing};

use crate::CliError;

pub const MAGIC: &[u8; 8] = b"MSEEDv1\0";
pub const SEALED_LEN: usize = 8 + 12 + 16 + 12 + 64 + 16;
const SALT_LEN: usize = 16;

/// Argon2id cost parameters carried in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// The production profile: 256 MiB, 3 passes, 1 lane (as `mini-custody`).
pub const PRODUCTION: KdfParams = KdfParams {
    m_kib: 256 * 1024,
    t: 3,
    p: 1,
};

#[cfg(not(test))]
const MIN_M_KIB: u32 = 64 * 1024;
#[cfg(test)]
const MIN_M_KIB: u32 = 8;
#[cfg(not(test))]
const MIN_T: u32 = 2;
#[cfg(test)]
const MIN_T: u32 = 1;
const MAX_M_KIB: u32 = 1024 * 1024;
const MAX_T: u32 = 10;
const MAX_P: u32 = 4;

fn params_ok(p: KdfParams) -> bool {
    p.m_kib >= MIN_M_KIB
        && p.m_kib <= MAX_M_KIB
        && p.t >= MIN_T
        && p.t <= MAX_T
        && p.p >= 1
        && p.p <= MAX_P
}

fn derive(passphrase: &[u8], salt: &[u8; SALT_LEN], p: KdfParams) -> Result<AeadKey, CliError> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32))
        .map_err(|_| CliError::Identity("invalid seed-encryption parameters".into()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    let r = argon.hash_password_into(passphrase, salt, &mut key);
    let out = match r {
        Ok(()) => AeadKey::from_suite_bytes(AeadSuite::ChaCha20Poly1305, &key)
            .map_err(|_| CliError::Identity("seed-encryption key failure".into())),
        Err(_) => Err(CliError::Identity(
            "seed-encryption key derivation failed".into(),
        )),
    };
    key.zeroize();
    out
}

fn aad(role: &str, p: KdfParams) -> Vec<u8> {
    let mut a = Vec::with_capacity(8 + 12 + role.len());
    a.extend_from_slice(MAGIC);
    a.extend_from_slice(&p.m_kib.to_be_bytes());
    a.extend_from_slice(&p.t.to_be_bytes());
    a.extend_from_slice(&p.p.to_be_bytes());
    a.extend_from_slice(role.as_bytes());
    a
}

/// Seal a 64-byte seed pair for `role` ("human" or "device").
pub fn seal(
    role: &str,
    seeds: &[u8; 64],
    passphrase: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>, CliError> {
    if !params_ok(params) {
        return Err(CliError::Identity(
            "seed-encryption parameters out of range".into(),
        ));
    }
    let salt: [u8; SALT_LEN] = mini_crypto::random_32()
        .map_err(|_| CliError::Identity("no entropy for seed encryption".into()))?[..SALT_LEN]
        .try_into()
        .expect("16 <= 32");
    let key = derive(passphrase, &salt, params)?;
    let nonce =
        AeadNonce::generate().map_err(|_| CliError::Identity("no entropy for nonce".into()))?;
    let ct = key
        .encrypt(&nonce, seeds, &aad(role, params))
        .map_err(|_| CliError::Identity("seed encryption failed".into()))?;
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&params.m_kib.to_be_bytes());
    out.extend_from_slice(&params.t.to_be_bytes());
    out.extend_from_slice(&params.p.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce.to_bytes());
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), SEALED_LEN);
    Ok(out)
}

pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.len() == SEALED_LEN && &bytes[..8] == MAGIC
}

/// Open a sealed seed pair. A wrong passphrase, a swapped role and any
/// tampering all fail the same way.
pub fn open(role: &str, bytes: &[u8], passphrase: &[u8]) -> Result<Zeroizing<[u8; 64]>, CliError> {
    let bad = || CliError::Identity("wrong passphrase, or the seed file was altered".into());
    if !is_sealed(bytes) {
        return Err(CliError::CorruptSeedFile);
    }
    let word = |i: usize| u32::from_be_bytes(bytes[i..i + 4].try_into().expect("4 bytes"));
    let params = KdfParams {
        m_kib: word(8),
        t: word(12),
        p: word(16),
    };
    if !params_ok(params) {
        return Err(CliError::Identity(
            "seed file declares out-of-range encryption parameters".into(),
        ));
    }
    let salt: [u8; SALT_LEN] = bytes[20..36].try_into().expect("16 bytes");
    let nonce = AeadNonce::from_bytes(&bytes[36..48]).map_err(|_| CliError::CorruptSeedFile)?;
    let key = derive(passphrase, &salt, params)?;
    let plain = key
        .decrypt(&nonce, &bytes[48..], &aad(role, params))
        .map_err(|_| bad())?;
    let plain = Zeroizing::new(plain);
    if plain.len() != 64 {
        return Err(bad());
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&plain);
    Ok(out)
}

// ---- passphrase source -----------------------------------------------------

#[derive(Debug, Clone)]
enum Source {
    Stdin,
    File(PathBuf),
}

static SOURCE: Mutex<Option<Source>> = Mutex::new(None);
static CACHE: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);

/// Set the passphrase source for this process from `--passphrase-file`, else
/// `MININET_PASSPHRASE_FILE`, else none. Resets any cached passphrase.
pub fn configure(flag: Option<String>) {
    let chosen = flag
        .or_else(|| std::env::var("MININET_PASSPHRASE_FILE").ok())
        .filter(|s| !s.is_empty());
    let source = chosen.map(|s| {
        if s == "-" {
            Source::Stdin
        } else {
            Source::File(PathBuf::from(s))
        }
    });
    *SOURCE.lock().unwrap_or_else(|e| e.into_inner()) = source;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|e| CliError::Io(e.to_string()))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(CliError::Identity(
            "passphrase file must be a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(CliError::Identity(
                "passphrase file must be owner-only".into(),
            ));
        }
    }
    if meta.len() > 4096 {
        return Err(CliError::Identity("passphrase file is too large".into()));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(bytes)
}

fn read_passphrase_stdin() -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    while line.len() <= 4096 {
        match lock.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => line.push(byte[0]),
            Err(e) => return Err(CliError::Io(e.to_string())),
        }
    }
    Ok(line)
}

fn trim(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(CliError::Identity("the passphrase is empty".into()));
    }
    Ok(bytes)
}

/// The configured passphrase, read once per process.
pub fn passphrase() -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(cached) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return Ok(cached.clone());
    }
    let source = SOURCE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| {
            CliError::Identity(
                "the identity seed is encrypted: supply --passphrase-file PATH (or - for stdin, or MININET_PASSPHRASE_FILE)"
                    .into(),
            )
        })?;
    let raw = match source {
        Source::Stdin => read_passphrase_stdin()?,
        Source::File(p) => read_passphrase_file(&p)?,
    };
    let pass = trim(raw)?;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(pass.clone());
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };

    fn seeds() -> [u8; 64] {
        let mut s = [0u8; 64];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        s
    }

    #[test]
    fn round_trips_and_has_the_documented_size() {
        let sealed = seal("human", &seeds(), b"correct horse", FAST).unwrap();
        assert_eq!(sealed.len(), SEALED_LEN);
        assert!(is_sealed(&sealed));
        assert_eq!(*open("human", &sealed, b"correct horse").unwrap(), seeds());
    }

    #[test]
    fn wrong_passphrase_and_wrong_role_fail() {
        let sealed = seal("human", &seeds(), b"pw", FAST).unwrap();
        assert!(open("human", &sealed, b"other").is_err());
        assert!(open("device", &sealed, b"pw").is_err());
    }

    #[test]
    fn every_byte_flip_is_detected() {
        let sealed = seal("human", &seeds(), b"pw", FAST).unwrap();
        for i in 0..sealed.len() {
            let mut t = sealed.clone();
            t[i] ^= 0x01;
            assert!(open("human", &t, b"pw").is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn ciphertext_does_not_contain_the_seed_and_salts_differ() {
        let a = seal("human", &seeds(), b"pw", FAST).unwrap();
        let b = seal("human", &seeds(), b"pw", FAST).unwrap();
        assert_ne!(a, b);
        assert!(!a.windows(16).any(|w| w == &seeds()[..16]));
    }

    #[test]
    fn out_of_range_parameters_are_refused_before_hashing() {
        let mut sealed = seal("human", &seeds(), b"pw", FAST).unwrap();
        sealed[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(open("human", &sealed, b"pw").is_err());
        assert!(seal(
            "human",
            &seeds(),
            b"pw",
            KdfParams {
                m_kib: 8,
                t: 99,
                p: 1
            }
        )
        .is_err());
    }

    #[test]
    fn wrong_length_is_not_sealed() {
        assert!(!is_sealed(&[0u8; 64]));
        assert!(open("human", &[0u8; 64], b"pw").is_err());
    }
}
