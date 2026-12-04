//! Shared client-side cryptography for Maskura object envelopes.
//!
//! This crate is the single implementation of the hybrid X25519 +
//! ML-KEM-768 key construction ([`hybrid`]) and the streaming `MSKURA01`
//! whole-object envelope ([`envelope`]) used by the gateway, the official
//! Wasm crypto plugins, the CLI, and the SDK parity tests. It builds for
//! `wasm32-wasip1` / `wasm32-unknown-unknown` with no host imports and no
//! networking or storage access.
//!
//! Design: `docs/superpowers/specs/2026-12-03-whole-object-encryption-design.md`.

pub mod envelope;
pub mod hybrid;
pub mod seed;

pub use envelope::{
    DEFAULT_CHUNK_SIZE, DecryptSummary, Decryptor, Encryptor, EnvelopeError, Header,
    looks_like_object_envelope,
};
pub use hybrid::{HybridPrivateKey, HybridPublicKey, generate_keypair};
pub use seed::{ExpandedSeed, OBJECT_SEED_LEN, expand_seed};
