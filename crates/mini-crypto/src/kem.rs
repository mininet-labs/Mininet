//! ML-KEM-768 (FIPS 203) key encapsulation, composed from the externally
//! maintained `fips203` crate (the same author and the same `rand_core 0.6`,
//! `sha3 0.10` and `zeroize` dependency set as the `fips204` crate this tree
//! already uses for ML-DSA-65, so the dependency graph gains one crate and no
//! duplicate versions). This module implements none of ML-KEM's lattice math.
//!
//! It exists to give `mini-bearer`'s hybrid handshake (CH2, D-0775) a typed,
//! length-checked surface: serialized sizes are fixed (encapsulation key 1184
//! bytes, ciphertext 1088 bytes, shared secret 32 bytes), decapsulation uses
//! FIPS 203's implicit rejection, and the shared secret is zeroized on drop.
//!
//! **Not an anonymity or an audit claim.** `fips203` is not audited here; the
//! hybrid construction that uses this module only needs the KEM to be secure
//! *in addition to* X25519, and is documented where it is used.

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};

/// Serialized ML-KEM-768 encapsulation (public) key length.
pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;
/// Serialized ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;
/// ML-KEM shared secret length.
pub const ML_KEM_768_SS_LEN: usize = 32;

/// An ML-KEM-768 encapsulation key (public), as the bytes sent on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768EncapsKey(Box<[u8; ML_KEM_768_EK_LEN]>);

impl core::fmt::Debug for MlKem768EncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768EncapsKey(..)")
    }
}

impl MlKem768EncapsKey {
    /// Parse and **validate** an encapsulation key (FIPS 203 section 7.2 input
    /// checks): wrong length or a non-canonical key is rejected.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; ML_KEM_768_EK_LEN] =
            bytes.try_into().map_err(|_| CryptoError::BadLength {
                expected: ML_KEM_768_EK_LEN,
                got: bytes.len(),
            })?;
        ml_kem_768::EncapsKey::try_from_bytes(array).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(MlKem768EncapsKey(Box::new(array)))
    }

    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.0
    }

    /// Encapsulate to this key with OS entropy: returns the ciphertext to send
    /// and the shared secret.
    pub fn encapsulate(&self) -> Result<(MlKem768Ciphertext, MlKem768SharedSecret)> {
        let key = ml_kem_768::EncapsKey::try_from_bytes(*self.0)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let (secret, ciphertext) = key
            .try_encaps_with_rng(&mut rand_core::OsRng)
            .map_err(|_| CryptoError::Entropy)?;
        Ok((
            MlKem768Ciphertext(Box::new(ciphertext.into_bytes())),
            MlKem768SharedSecret(secret.into_bytes()),
        ))
    }

    /// Deterministic encapsulation from a 32-byte message, for known-answer
    /// tests only. Never call this with anything but test input.
    #[doc(hidden)]
    pub fn encapsulate_from_seed_for_testing(
        &self,
        seed: &[u8; 32],
    ) -> Result<(MlKem768Ciphertext, MlKem768SharedSecret)> {
        let key = ml_kem_768::EncapsKey::try_from_bytes(*self.0)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let (secret, ciphertext) = key.encaps_from_seed(seed);
        Ok((
            MlKem768Ciphertext(Box::new(ciphertext.into_bytes())),
            MlKem768SharedSecret(secret.into_bytes()),
        ))
    }
}

/// An ML-KEM-768 ciphertext, as the bytes sent on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768Ciphertext(Box<[u8; ML_KEM_768_CT_LEN]>);

impl core::fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768Ciphertext(..)")
    }
}

impl MlKem768Ciphertext {
    /// Parse a ciphertext; only the length is checkable before decapsulation
    /// (FIPS 203 decapsulation never fails on content: a bad ciphertext yields
    /// an unrelated secret by implicit rejection).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; ML_KEM_768_CT_LEN] =
            bytes.try_into().map_err(|_| CryptoError::BadLength {
                expected: ML_KEM_768_CT_LEN,
                got: bytes.len(),
            })?;
        Ok(MlKem768Ciphertext(Box::new(array)))
    }

    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_CT_LEN] {
        &self.0
    }
}

/// An ML-KEM-768 decapsulation (secret) key. Zeroized on drop.
pub struct MlKem768DecapsKey(Box<ml_kem_768::DecapsKey>);

impl core::fmt::Debug for MlKem768DecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768DecapsKey(..)")
    }
}

impl MlKem768DecapsKey {
    /// Generate a fresh keypair with OS entropy.
    pub fn generate() -> Result<(MlKem768EncapsKey, Self)> {
        let (ek, dk) = ml_kem_768::KG::try_keygen_with_rng(&mut rand_core::OsRng)
            .map_err(|_| CryptoError::Entropy)?;
        Ok((
            MlKem768EncapsKey(Box::new(ek.into_bytes())),
            MlKem768DecapsKey(Box::new(dk)),
        ))
    }

    /// Deterministic key generation from FIPS 203's `d` and `z` seeds, for
    /// known-answer tests only.
    /// Rebuild a key pair from its two FIPS 203 key-generation seeds `d` and
    /// `z`: the compact form to persist (a decapsulation key is derived from
    /// them, never stored expanded). Keep the seeds exactly as secret as the
    /// key itself.
    pub fn from_seed(d: [u8; 32], z: [u8; 32]) -> (MlKem768EncapsKey, Self) {
        Self::generate_from_seed_for_testing(d, z)
    }

    #[doc(hidden)]
    pub fn generate_from_seed_for_testing(d: [u8; 32], z: [u8; 32]) -> (MlKem768EncapsKey, Self) {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        (
            MlKem768EncapsKey(Box::new(ek.into_bytes())),
            MlKem768DecapsKey(Box::new(dk)),
        )
    }

    /// Decapsulate. A well-formed but wrong ciphertext does not error: FIPS 203's
    /// implicit rejection returns a pseudorandom secret unrelated to the
    /// sender's, so the two sides simply derive different keys.
    pub fn decapsulate(&self, ciphertext: &MlKem768Ciphertext) -> Result<MlKem768SharedSecret> {
        let ct = ml_kem_768::CipherText::try_from_bytes(*ciphertext.0)
            .map_err(|_| CryptoError::BadEncoding)?;
        let secret = self
            .0
            .try_decaps(&ct)
            .map_err(|_| CryptoError::BadEncoding)?;
        Ok(MlKem768SharedSecret(secret.into_bytes()))
    }
}

/// A 32-byte ML-KEM shared secret. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem768SharedSecret([u8; ML_KEM_768_SS_LEN]);

impl core::fmt::Debug for MlKem768SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768SharedSecret(..)")
    }
}

impl MlKem768SharedSecret {
    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_SS_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips_203_for_ml_kem_768() {
        assert_eq!(ML_KEM_768_EK_LEN, 1184);
        assert_eq!(ML_KEM_768_CT_LEN, 1088);
        assert_eq!(ML_KEM_768_SS_LEN, 32);
    }

    #[test]
    fn a_round_trip_agrees_and_fresh_encapsulations_differ() {
        let (ek, dk) = MlKem768DecapsKey::generate().unwrap();
        let (ct1, ss1) = ek.encapsulate().unwrap();
        let (ct2, ss2) = ek.encapsulate().unwrap();
        assert_eq!(dk.decapsulate(&ct1).unwrap().as_bytes(), ss1.as_bytes());
        assert_eq!(dk.decapsulate(&ct2).unwrap().as_bytes(), ss2.as_bytes());
        assert_ne!(ct1.as_bytes(), ct2.as_bytes());
        assert_ne!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn a_tampered_ciphertext_yields_an_unrelated_secret_by_implicit_rejection() {
        let (ek, dk) = MlKem768DecapsKey::generate().unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        for i in [0usize, 100, ML_KEM_768_CT_LEN - 1] {
            let mut bytes = *ct.as_bytes();
            bytes[i] ^= 1;
            let bad = MlKem768Ciphertext::from_bytes(&bytes).unwrap();
            let got = dk.decapsulate(&bad).unwrap();
            assert_ne!(got.as_bytes(), ss.as_bytes(), "byte {i}");
        }
    }

    #[test]
    fn wrong_lengths_and_a_noncanonical_public_key_are_rejected() {
        assert!(matches!(
            MlKem768EncapsKey::from_bytes(&[0u8; 10]),
            Err(CryptoError::BadLength { .. })
        ));
        assert!(matches!(
            MlKem768Ciphertext::from_bytes(&[0u8; ML_KEM_768_CT_LEN + 1]),
            Err(CryptoError::BadLength { .. })
        ));
        // 0xFF coefficients are not canonical (>= q): FIPS 203's modulus check.
        assert_eq!(
            MlKem768EncapsKey::from_bytes(&[0xFF; ML_KEM_768_EK_LEN]).unwrap_err(),
            CryptoError::InvalidPublicKey
        );
    }

    #[test]
    fn a_modified_public_key_never_agrees_with_the_original_secret_key() {
        let (ek, dk) = MlKem768DecapsKey::generate().unwrap();
        let mut bytes = *ek.as_bytes();
        bytes[5] ^= 0x01;
        if let Ok(other) = MlKem768EncapsKey::from_bytes(&bytes) {
            let (ct, ss) = other.encapsulate().unwrap();
            assert_ne!(dk.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());
        }
    }
}
