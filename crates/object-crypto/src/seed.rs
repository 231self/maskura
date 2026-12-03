//! Deterministic expansion of the 32-byte whole-object seed.
//!
//! The host supplies the seed (a fresh random seed for a single PUT, or the
//! derived completion seed for a multipart completion). Expanding it through
//! HKDF-SHA256 with fixed labels makes the official plugin and the shared
//! test vectors produce byte-identical envelopes, while a different seed
//! still yields an independent data key and nonce prefix.

use hkdf::Hkdf;
use sha2::Sha256;

/// Required length of a whole-object seed, in bytes.
pub const OBJECT_SEED_LEN: usize = 32;

pub const LABEL_X25519_EPHEMERAL: &[u8] = b"maskura/whole-object-seed/x25519/v1";
pub const LABEL_MLKEM_COINS: &[u8] = b"maskura/whole-object-seed/ml-kem/v1";
pub const LABEL_NONCE_PREFIX: &[u8] = b"maskura/whole-object-seed/nonce-prefix/v1";

/// KEM inputs and the AES-GCM nonce prefix derived from one object seed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpandedSeed {
    pub x25519_ephemeral: [u8; 32],
    pub mlkem_coins: [u8; 32],
    pub nonce_prefix: [u8; 4],
}

impl core::fmt::Debug for ExpandedSeed {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never render secret KEM material into logs.
        formatter
            .debug_struct("ExpandedSeed")
            .finish_non_exhaustive()
    }
}

impl ExpandedSeed {
    /// The complete per-object AES-GCM nonce for `chunk_index` (12 bytes:
    /// 4-byte prefix || 8-byte big-endian index).
    pub fn nonce(&self, chunk_index: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..].copy_from_slice(&chunk_index.to_be_bytes());
        nonce
    }
}

/// `seed_prk = HKDF-Extract(salt = None, ikm = seed)` expanded under the
/// three fixed labels, exactly as recorded in the design spec.
pub fn expand_seed(seed: &[u8; OBJECT_SEED_LEN]) -> ExpandedSeed {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut x25519_ephemeral = [0u8; 32];
    let mut mlkem_coins = [0u8; 32];
    let mut nonce_prefix = [0u8; 4];
    hk.expand(LABEL_X25519_EPHEMERAL, &mut x25519_ephemeral)
        .expect("32-byte HKDF expand cannot exceed the output limit");
    hk.expand(LABEL_MLKEM_COINS, &mut mlkem_coins)
        .expect("32-byte HKDF expand cannot exceed the output limit");
    hk.expand(LABEL_NONCE_PREFIX, &mut nonce_prefix)
        .expect("4-byte HKDF expand cannot exceed the output limit");
    ExpandedSeed {
        x25519_ephemeral,
        mlkem_coins,
        nonce_prefix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_is_deterministic_and_domain_separated() {
        let seed = [0x42u8; OBJECT_SEED_LEN];
        let first = expand_seed(&seed);
        let second = expand_seed(&seed);
        assert_eq!(first, second);
        assert_ne!(first.x25519_ephemeral, first.mlkem_coins);
        let other = expand_seed(&[0x43u8; OBJECT_SEED_LEN]);
        assert_ne!(first.x25519_ephemeral, other.x25519_ephemeral);
        assert_ne!(first.mlkem_coins, other.mlkem_coins);
        assert_ne!(first.nonce_prefix, other.nonce_prefix);
    }

    #[test]
    fn nonce_is_prefix_plus_big_endian_index() {
        let seed = [0x11u8; OBJECT_SEED_LEN];
        let expanded = expand_seed(&seed);
        let zero = expanded.nonce(0);
        assert_eq!(&zero[..4], &expanded.nonce_prefix);
        assert_eq!(&zero[4..], &[0, 0, 0, 0, 0, 0, 0, 0]);
        let ten = expanded.nonce(10);
        assert_eq!(&ten[4..], &[0, 0, 0, 0, 0, 0, 0, 10]);
        let max = expanded.nonce(u64::MAX);
        assert_eq!(&max[4..], &[0xff; 8]);
        // Distinct indices never produce equal nonces.
        assert_ne!(zero, ten);
        assert_ne!(ten, max);
    }

    #[test]
    fn debug_output_does_not_leak_material() {
        let expanded = expand_seed(&[0x99u8; OBJECT_SEED_LEN]);
        let rendered = format!("{expanded:?}");
        assert_eq!(rendered, "ExpandedSeed { .. }");
        assert!(!rendered.contains("153"));
    }
}
