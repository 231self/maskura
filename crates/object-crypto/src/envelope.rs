//! The `MSKURA01` streaming whole-object envelope.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! header: magic(8) || header_len(4) || key_id_len(1) || chunk_size(4)
//!       || nonce_prefix(4) || public_key_fingerprint(32) || wrapped_key(1120)
//!       || key_id(key_id_len)
//! frame: flags(1) || ciphertext_len(4) || ciphertext || tag(16)
//! ```
//!
//! Every frame's AES-256-GCM AAD is `SHA-256(header) || chunk_index(u64) ||
//! flags(u8) || plaintext_len(u32) || total_chunks(u64) ||
//! total_plaintext_bytes(u64)`. Non-final frames carry zero totals and
//! exactly `chunk_size` plaintext bytes; the final frame carries the complete
//! object totals, which binds the chunk count and total length. The decoder
//! rejects truncation, reordering, duplication, trailing data, modified
//! headers, and recipients whose fingerprint does not match.

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInPlace, generic_array::GenericArray},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::hybrid::{ENC_DEK_LEN, HybridPrivateKey, HybridPublicKey};
use crate::seed::{OBJECT_SEED_LEN, expand_seed};

/// Magic bytes; the trailing `01` is the format version.
pub const MAGIC: &[u8; 8] = b"MSKURA01";
/// HKDF-SHA256 info domain for whole-object data keys, distinct from the
/// field-envelope domain so a DEK can never serve both formats.
pub const WHOLE_OBJECT_KDF_INFO: &[u8] = b"maskura/hybrid/whole-object-dek/v1";

/// Bytes before the key ID in a minimum header (magic + length + key-ID
/// length + chunk size + nonce prefix + fingerprint + wrapped key).
pub const FIXED_HEADER_BYTES: usize = 8 + 4 + 1 + 4 + 4 + 32 + ENC_DEK_LEN; // 1173
pub const MIN_KEY_ID_BYTES: usize = 1;
pub const MAX_KEY_ID_BYTES: usize = 128;
/// Header-length ceiling the decoder accepts.
pub const MAX_HEADER_BYTES: usize = 4096;
pub const MIN_CHUNK_SIZE: u32 = 64 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;

pub const TAG_BYTES: usize = 16;
/// Per-frame overhead: 1-byte flags + 4-byte length + 16-byte GCM tag.
pub const FRAME_OVERHEAD_BYTES: usize = 5 + TAG_BYTES; // 21
pub const NONCE_PREFIX_BYTES: usize = 4;
pub const FINGERPRINT_BYTES: usize = 32;

const FINAL_FLAG: u8 = 0x01;
const AAD_BYTES: usize = FINGERPRINT_BYTES + 8 + 1 + 4 + 8 + 8; // 61

/// Marker value stored in object metadata when an encryption rule applies.
pub const ENCRYPTION_MARKER: &str = "whole-object-v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("input does not start with the MSKURA01 magic bytes")]
    BadMagic,
    #[error("unsupported MSKURA01 envelope version")]
    UnsupportedVersion,
    #[error("header is shorter than the fixed {FIXED_HEADER_BYTES}-byte layout")]
    HeaderTooShort,
    #[error("header length {0} exceeds the maximum {MAX_HEADER_BYTES}")]
    HeaderTooLarge(usize),
    #[error("header length field disagrees with the key ID length byte")]
    HeaderLengthMismatch,
    #[error("key ID must be 1-128 bytes of UTF-8 without control characters")]
    InvalidKeyId,
    #[error("chunk size {0} is outside the allowed range {MIN_CHUNK_SIZE}-{MAX_CHUNK_SIZE}")]
    InvalidChunkSize(u32),
    #[error("wrapped data key must be exactly {ENC_DEK_LEN} bytes")]
    WrappedKeyLength,
    #[error("frame flags carry bits outside the final marker")]
    InvalidFlags,
    #[error("frame ciphertext length {0} is not between the tag size and the chunk bound")]
    InvalidFrameLength(u32),
    #[error("non-final frame carries {0} plaintext bytes, expected the full chunk")]
    BadNonFinalFrameLength(usize),
    #[error("frame authentication failed (tampered, reordered, or duplicated)")]
    Authentication,
    #[error("envelope ended before the final frame")]
    MissingFinalFrame,
    #[error("envelope ended inside an incomplete frame")]
    TruncatedFrame,
    #[error("bytes follow the final frame")]
    DataAfterFinal,
    #[error("envelope was encrypted for a different recipient (key id {key_id:?})")]
    RecipientMismatch { key_id: String },
    #[error("object exceeds the frame counter limit")]
    TooManyChunks,
}

/// Parsed and validated envelope header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub key_id: String,
    pub chunk_size: u32,
    pub nonce_prefix: [u8; NONCE_PREFIX_BYTES],
    pub public_key_fingerprint: [u8; FINGERPRINT_BYTES],
    pub wrapped_data_key: Vec<u8>,
}

impl Header {
    pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
        validate_key_id(&self.key_id)?;
        validate_chunk_size(self.chunk_size)?;
        if self.wrapped_data_key.len() != ENC_DEK_LEN {
            return Err(EnvelopeError::WrappedKeyLength);
        }
        let key_id = self.key_id.as_bytes();
        let header_len = FIXED_HEADER_BYTES + key_id.len();
        let mut out = Vec::with_capacity(header_len);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(header_len as u32).to_be_bytes());
        out.push(key_id.len() as u8);
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.nonce_prefix);
        out.extend_from_slice(&self.public_key_fingerprint);
        out.extend_from_slice(&self.wrapped_data_key);
        out.extend_from_slice(key_id);
        Ok(out)
    }

    /// Parse a complete header from the start of `bytes`; `bytes` must cover
    /// the full header length. The returned count is the consumed header
    /// size; any remainder in the caller's buffer belongs to the frames.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), EnvelopeError> {
        if bytes.len() < FIXED_HEADER_BYTES + MIN_KEY_ID_BYTES {
            return Err(EnvelopeError::HeaderTooShort);
        }
        if bytes[..6] != MAGIC[..6] {
            return Err(EnvelopeError::BadMagic);
        }
        if bytes[6..8] != MAGIC[6..8] {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        let header_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if header_len < FIXED_HEADER_BYTES + MIN_KEY_ID_BYTES {
            return Err(EnvelopeError::HeaderTooShort);
        }
        if header_len > MAX_HEADER_BYTES {
            return Err(EnvelopeError::HeaderTooLarge(header_len));
        }
        if bytes.len() < header_len {
            return Err(EnvelopeError::HeaderTooShort);
        }
        let key_id_len = bytes[12] as usize;
        if !(MIN_KEY_ID_BYTES..=MAX_KEY_ID_BYTES).contains(&key_id_len)
            || header_len != FIXED_HEADER_BYTES + key_id_len
        {
            return Err(EnvelopeError::HeaderLengthMismatch);
        }
        let chunk_size = u32::from_be_bytes([bytes[13], bytes[14], bytes[15], bytes[16]]);
        validate_chunk_size(chunk_size)?;
        let mut nonce_prefix = [0u8; NONCE_PREFIX_BYTES];
        nonce_prefix.copy_from_slice(&bytes[17..21]);
        let mut public_key_fingerprint = [0u8; FINGERPRINT_BYTES];
        public_key_fingerprint.copy_from_slice(&bytes[21..53]);
        let wrapped_data_key = bytes[53..FIXED_HEADER_BYTES].to_vec();
        let key_id = std::str::from_utf8(&bytes[FIXED_HEADER_BYTES..header_len])
            .map_err(|_| EnvelopeError::InvalidKeyId)?
            .to_string();
        validate_key_id(&key_id)?;
        Ok((
            Self {
                key_id,
                chunk_size,
                nonce_prefix,
                public_key_fingerprint,
                wrapped_data_key,
            },
            header_len,
        ))
    }
}

fn validate_key_id(key_id: &str) -> Result<(), EnvelopeError> {
    let bytes = key_id.as_bytes();
    if !(MIN_KEY_ID_BYTES..=MAX_KEY_ID_BYTES).contains(&bytes.len()) {
        return Err(EnvelopeError::InvalidKeyId);
    }
    if bytes.iter().any(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(EnvelopeError::InvalidKeyId);
    }
    Ok(())
}

fn validate_chunk_size(chunk_size: u32) -> Result<(), EnvelopeError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(EnvelopeError::InvalidChunkSize(chunk_size));
    }
    Ok(())
}

/// Minimum number of bytes needed before the header can be parsed.
pub const HEADER_PROLOGUE_BYTES: usize = 12;

fn frame_aad(
    header_digest: &[u8; FINGERPRINT_BYTES],
    chunk_index: u64,
    flags: u8,
    plaintext_len: u32,
    total_chunks: u64,
    total_plaintext: u64,
) -> [u8; AAD_BYTES] {
    let mut aad = [0u8; AAD_BYTES];
    let mut rest = &mut aad[..];
    for part in [
        &header_digest[..],
        &chunk_index.to_be_bytes(),
        &[flags],
        &plaintext_len.to_be_bytes(),
        &total_chunks.to_be_bytes(),
        &total_plaintext.to_be_bytes(),
    ] {
        let (head, tail) = rest.split_at_mut(part.len());
        head.copy_from_slice(part);
        rest = tail;
    }
    aad
}

/// Streaming whole-object encryptor. [`push`](Self::push) emits only complete
/// non-final frames; [`finish`](Self::finish) emits exactly one final frame
/// carrying the object totals.
pub struct Encryptor {
    _dek: Zeroizing<[u8; 32]>,
    cipher: Aes256Gcm,
    header: Vec<u8>,
    header_digest: [u8; FINGERPRINT_BYTES],
    nonce_prefix: [u8; NONCE_PREFIX_BYTES],
    chunk_size: usize,
    buffer: Vec<u8>,
    index: u64,
    total_plaintext: u64,
    finished: bool,
}

impl core::fmt::Debug for Encryptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Encryptor")
            .field("header_len", &self.header.len())
            .field("index", &self.index)
            .field("total_plaintext", &self.total_plaintext)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Encryptor {
    /// Derive the per-object DEK from the recipient key and the object seed
    /// and build the complete header. The header bytes remain available via
    /// [`header`](Self::header) for host-side validation against the resolved
    /// encryption config.
    pub fn start(
        recipient: &HybridPublicKey,
        key_id: &str,
        object_seed: &[u8; OBJECT_SEED_LEN],
        chunk_size: u32,
    ) -> Result<Self, EnvelopeError> {
        validate_key_id(key_id)?;
        validate_chunk_size(chunk_size)?;
        let expanded = expand_seed(object_seed);
        let (dek, wrapped_data_key) = recipient
            .encapsulate_dek_with_info(
                expanded.x25519_ephemeral,
                expanded.mlkem_coins,
                WHOLE_OBJECT_KDF_INFO,
            )
            .map_err(|_| EnvelopeError::Authentication)?;
        let header = Header {
            key_id: key_id.to_string(),
            chunk_size,
            nonce_prefix: expanded.nonce_prefix,
            public_key_fingerprint: recipient.fingerprint(),
            wrapped_data_key,
        }
        .encode()?;
        let header_digest = Sha256::digest(&header).into();
        let cipher =
            Aes256Gcm::new_from_slice(dek.as_slice()).map_err(|_| EnvelopeError::Authentication)?;
        Ok(Self {
            _dek: Zeroizing::new(dek),
            cipher,
            header,
            header_digest,
            nonce_prefix: expanded.nonce_prefix,
            chunk_size: chunk_size as usize,
            buffer: Vec::new(),
            index: 0,
            total_plaintext: 0,
            finished: false,
        })
    }

    /// Complete header bytes.
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn header_digest(&self) -> &[u8; FINGERPRINT_BYTES] {
        &self.header_digest
    }

    /// Plaintext bytes retained between calls (never more than one chunk).
    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }

    /// Feed plaintext. Returns the bytes of zero or more complete non-final
    /// frames. The final frame is never emitted here.
    pub fn push(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        if self.finished {
            return Err(EnvelopeError::DataAfterFinal);
        }
        self.total_plaintext = self
            .total_plaintext
            .checked_add(plaintext.len() as u64)
            .ok_or(EnvelopeError::TooManyChunks)?;
        self.buffer.extend_from_slice(plaintext);
        let mut out = Vec::new();
        while self.buffer.len() >= self.chunk_size {
            let frame: Vec<u8> = self.buffer.drain(..self.chunk_size).collect();
            out.extend_from_slice(&self.encrypt_frame(&frame, false));
        }
        Ok(out)
    }

    /// Emit exactly one final frame for whatever plaintext remains (possibly
    /// zero bytes) with the complete object totals bound into its AAD.
    pub fn finish(&mut self) -> Result<Vec<u8>, EnvelopeError> {
        if self.finished {
            return Err(EnvelopeError::DataAfterFinal);
        }
        if self.buffer.len() > self.chunk_size {
            return Err(EnvelopeError::BadNonFinalFrameLength(self.buffer.len()));
        }
        let frame = std::mem::take(&mut self.buffer);
        self.finished = true;
        Ok(self.encrypt_frame(&frame, true))
    }

    fn encrypt_frame(&mut self, plaintext: &[u8], final_frame: bool) -> Vec<u8> {
        let flags = if final_frame { FINAL_FLAG } else { 0 };
        let plaintext_len = plaintext.len() as u32;
        let (total_chunks, total_bytes) = if final_frame {
            // `push` already counted this frame's bytes into the total.
            (self.index + 1, self.total_plaintext)
        } else {
            (0, 0)
        };
        let aad = frame_aad(
            &self.header_digest,
            self.index,
            flags,
            plaintext_len,
            total_chunks,
            total_bytes,
        );
        let nonce_bytes = self.nonce_for(self.index);
        let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
        let mut buffer = plaintext.to_vec();
        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, &aad, &mut buffer)
            .expect("AES-256-GCM encrypt cannot fail for in-range lengths");
        self.index += 1;
        let mut frame = Vec::with_capacity(5 + buffer.len() + TAG_BYTES);
        frame.push(flags);
        frame.extend_from_slice(&((buffer.len() + TAG_BYTES) as u32).to_be_bytes());
        frame.extend_from_slice(&buffer);
        frame.extend_from_slice(tag.as_slice());
        frame
    }

    fn nonce_for(&self, chunk_index: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..NONCE_PREFIX_BYTES].copy_from_slice(&self.nonce_prefix);
        nonce[NONCE_PREFIX_BYTES..].copy_from_slice(&chunk_index.to_be_bytes());
        nonce
    }
}

/// Result of a verified whole-object decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptSummary {
    pub key_id: String,
    pub chunk_size: u32,
    pub header: Header,
    pub total_chunks: u64,
    pub total_plaintext_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecryptState {
    Header,
    Frames,
    Done,
}

/// Streaming whole-object decryptor. `push` returns plaintext only for fully
/// authenticated frames; that plaintext remains provisional until
/// [`finish`](Self::finish) confirms the final frame and totals. Never
/// surface provisional output as a successful result.
pub struct Decryptor {
    private_key: HybridPrivateKey,
    state: DecryptState,
    pending: Vec<u8>,
    cipher: Option<Aes256Gcm>,
    header_digest: Option<[u8; FINGERPRINT_BYTES]>,
    header: Option<Header>,
    chunk_size: usize,
    index: u64,
    total_plaintext: u64,
}

impl core::fmt::Debug for Decryptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Decryptor")
            .field("state", &self.state)
            .field("index", &self.index)
            .field("total_plaintext", &self.total_plaintext)
            .finish_non_exhaustive()
    }
}

impl Decryptor {
    pub fn new(private_key: HybridPrivateKey) -> Self {
        Self {
            private_key,
            state: DecryptState::Header,
            pending: Vec::new(),
            cipher: None,
            header_digest: None,
            header: None,
            chunk_size: 0,
            index: 0,
            total_plaintext: 0,
        }
    }

    /// Feed ciphertext bytes; returns plaintext for each newly authenticated
    /// frame. Any error fails the whole decryption irrecoverably.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if self.state == DecryptState::Done {
            return Err(EnvelopeError::DataAfterFinal);
        }
        self.pending.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            match self.state {
                DecryptState::Header => {
                    if self.pending.len() < HEADER_PROLOGUE_BYTES {
                        break;
                    }
                    // Fail fast on magic before waiting for the full header.
                    if self.pending[..6] != MAGIC[..6] {
                        return Err(EnvelopeError::BadMagic);
                    }
                    if self.pending[6..8] != MAGIC[6..8] {
                        return Err(EnvelopeError::UnsupportedVersion);
                    }
                    // Peek the declared header length before parsing.
                    let header_len = u32::from_be_bytes([
                        self.pending[8],
                        self.pending[9],
                        self.pending[10],
                        self.pending[11],
                    ]) as usize;
                    if header_len > MAX_HEADER_BYTES {
                        return Err(EnvelopeError::HeaderTooLarge(header_len));
                    }
                    if header_len < FIXED_HEADER_BYTES + MIN_KEY_ID_BYTES {
                        return Err(EnvelopeError::HeaderTooShort);
                    }
                    if self.pending.len() < header_len {
                        break;
                    }
                    let (header, consumed) = Header::parse(&self.pending)?;
                    if header.public_key_fingerprint != self.private_key.fingerprint() {
                        return Err(EnvelopeError::RecipientMismatch {
                            key_id: header.key_id,
                        });
                    }
                    let dek = self
                        .private_key
                        .decapsulate_dek_with_info(&header.wrapped_data_key, WHOLE_OBJECT_KDF_INFO)
                        .map_err(|_| EnvelopeError::Authentication)?;
                    let cipher = Aes256Gcm::new_from_slice(dek.as_slice())
                        .map_err(|_| EnvelopeError::Authentication)?;
                    self.header_digest = Some(Sha256::digest(&self.pending[..consumed]).into());
                    self.chunk_size = header.chunk_size as usize;
                    self.cipher = Some(cipher);
                    self.header = Some(header);
                    self.pending.drain(..consumed);
                    self.state = DecryptState::Frames;
                }
                DecryptState::Frames => {
                    if self.pending.len() < 5 {
                        break;
                    }
                    let flags = self.pending[0];
                    if flags & !FINAL_FLAG != 0 {
                        return Err(EnvelopeError::InvalidFlags);
                    }
                    let is_final = flags & FINAL_FLAG != 0;
                    let ct_len = u32::from_be_bytes([
                        self.pending[1],
                        self.pending[2],
                        self.pending[3],
                        self.pending[4],
                    ]) as usize;
                    if ct_len < TAG_BYTES || ct_len > self.chunk_size + TAG_BYTES {
                        return Err(EnvelopeError::InvalidFrameLength(ct_len as u32));
                    }
                    if self.pending.len() < 5 + ct_len {
                        break;
                    }
                    let mut frame: Vec<u8> = self.pending.drain(..5 + ct_len).collect();
                    let plaintext_len = ct_len - TAG_BYTES;
                    if !is_final && plaintext_len != self.chunk_size {
                        return Err(EnvelopeError::BadNonFinalFrameLength(plaintext_len));
                    }
                    let (total_chunks, total_bytes) = if is_final {
                        (self.index + 1, self.total_plaintext + plaintext_len as u64)
                    } else {
                        (0, 0)
                    };
                    let aad = frame_aad(
                        self.header_digest
                            .as_ref()
                            .expect("header state sets the digest"),
                        self.index,
                        flags,
                        plaintext_len as u32,
                        total_chunks,
                        total_bytes,
                    );
                    let nonce_bytes = self.nonce_for(self.index);
                    let cipher = self.cipher.as_mut().expect("header state sets the cipher");
                    let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
                    let (body, tag) = frame[5..].split_at_mut(ct_len - TAG_BYTES);
                    let tag = GenericArray::from_slice(tag);
                    cipher
                        .decrypt_in_place_detached(nonce, &aad, body, tag)
                        .map_err(|_| EnvelopeError::Authentication)?;
                    out.extend_from_slice(body);
                    self.index += 1;
                    self.total_plaintext += plaintext_len as u64;
                    if is_final {
                        self.state = DecryptState::Done;
                        if !self.pending.is_empty() {
                            return Err(EnvelopeError::DataAfterFinal);
                        }
                        break;
                    }
                }
                DecryptState::Done => break,
            }
        }
        Ok(out)
    }

    /// Confirm the final frame was seen with no trailing or partial data.
    pub fn finish(self) -> Result<DecryptSummary, EnvelopeError> {
        if !self.pending.is_empty() {
            return Err(EnvelopeError::TruncatedFrame);
        }
        if self.state != DecryptState::Done {
            return Err(EnvelopeError::MissingFinalFrame);
        }
        let header = self.header.expect("done state carries a header");
        Ok(DecryptSummary {
            key_id: header.key_id.clone(),
            chunk_size: header.chunk_size,
            total_chunks: self.index,
            total_plaintext_bytes: self.total_plaintext,
            header,
        })
    }

    fn nonce_for(&self, chunk_index: u64) -> [u8; 12] {
        let prefix = self
            .header
            .as_ref()
            .expect("frames state carries a header")
            .nonce_prefix;
        let mut nonce = [0u8; 12];
        nonce[..NONCE_PREFIX_BYTES].copy_from_slice(&prefix);
        nonce[NONCE_PREFIX_BYTES..].copy_from_slice(&chunk_index.to_be_bytes());
        nonce
    }
}

/// Whole-buffer convenience for small callers. Returns the plaintext only
/// after the final frame verifies.
pub fn decrypt_bytes(
    private_key: &HybridPrivateKey,
    envelope: &[u8],
) -> Result<(Vec<u8>, DecryptSummary), EnvelopeError> {
    let mut decryptor = Decryptor::new(private_key.clone());
    let mut plaintext = decryptor.push(envelope)?;
    let summary = decryptor.finish()?;
    plaintext.truncate(summary.total_plaintext_bytes as usize);
    Ok((plaintext, summary))
}

/// True when `bytes` starts with the whole-object magic (any version).
pub fn looks_like_object_envelope(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && bytes[..6] == MAGIC[..6]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::generate_keypair;

    const CHUNK: u32 = MIN_CHUNK_SIZE;

    fn keypair() -> (HybridPublicKey, HybridPrivateKey) {
        generate_keypair([0x11; 32], [0x22; 64])
    }

    fn other_keypair() -> (HybridPublicKey, HybridPrivateKey) {
        generate_keypair([0x33; 32], [0x44; 64])
    }

    fn encrypt_all(
        recipient: &HybridPublicKey,
        key_id: &str,
        seed: &[u8; OBJECT_SEED_LEN],
        chunk: u32,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut encryptor = Encryptor::start(recipient, key_id, seed, chunk).unwrap();
        let mut out = encryptor.header().to_vec();
        out.extend_from_slice(&encryptor.push(plaintext).unwrap());
        out.extend_from_slice(&encryptor.finish().unwrap());
        out
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 + 1).collect()
    }

    #[test]
    fn roundtrip_all_frame_boundary_sizes() {
        let (public, private) = keypair();
        let seed = [0x77u8; OBJECT_SEED_LEN];
        for len in [
            0usize,
            1,
            5,
            (CHUNK as usize) - 1,
            CHUNK as usize,
            (CHUNK as usize) + 1,
            2 * CHUNK as usize + 3,
        ] {
            let plaintext = pattern(len);
            let envelope = encrypt_all(&public, "team-2026-01", &seed, CHUNK, &plaintext);
            let (decoded, summary) = decrypt_bytes(&private, &envelope).unwrap();
            assert_eq!(decoded, plaintext, "size {len}");
            assert_eq!(summary.total_plaintext_bytes, len as u64);
            let expected_chunks = len / CHUNK as usize + 1;
            assert_eq!(summary.total_chunks, expected_chunks as u64, "size {len}");
            assert_eq!(summary.key_id, "team-2026-01");
            assert_eq!(summary.chunk_size, CHUNK);
        }
    }

    #[test]
    fn empty_and_exact_multiple_objects_end_with_an_empty_final_frame() {
        let (public, _) = keypair();
        let full_frame = 5 + CHUNK as usize + TAG_BYTES;
        for len in [0usize, CHUNK as usize] {
            let envelope = encrypt_all(&public, "k", &[1u8; 32], CHUNK, &pattern(len));
            let final_start = FIXED_HEADER_BYTES + 1 + if len == 0 { 0 } else { full_frame };
            assert_eq!(envelope[final_start], FINAL_FLAG);
            let ct_len = u32::from_be_bytes([
                envelope[final_start + 1],
                envelope[final_start + 2],
                envelope[final_start + 3],
                envelope[final_start + 4],
            ]) as usize;
            assert_eq!(ct_len, TAG_BYTES, "final frame must carry zero plaintext");
            assert_eq!(envelope.len(), final_start + 5 + ct_len);
        }
    }

    #[test]
    fn header_is_exact_length_and_parses() {
        let (public, _) = keypair();
        let envelope = encrypt_all(&public, "team-2026-01", &[2u8; 32], CHUNK, b"hi");
        // header (1173 + 12) + one final frame (5 + 2 + 16).
        assert_eq!(envelope.len(), FIXED_HEADER_BYTES + 12 + 5 + 2 + TAG_BYTES);
        let (header, consumed) = Header::parse(&envelope).unwrap();
        assert_eq!(consumed, FIXED_HEADER_BYTES + 12);
        assert_eq!(header.key_id, "team-2026-01");
        assert_eq!(header.chunk_size, CHUNK);
        assert_eq!(header.public_key_fingerprint, public.fingerprint());
        assert_eq!(header.wrapped_data_key.len(), ENC_DEK_LEN);
        assert_eq!(&envelope[..8], MAGIC);
    }

    #[test]
    fn same_seed_is_deterministic_and_different_seeds_diverge() {
        let (public, _) = keypair();
        let plaintext = pattern(1000);
        let first = encrypt_all(&public, "k", &[9u8; 32], CHUNK, &plaintext);
        let again = encrypt_all(&public, "k", &[9u8; 32], CHUNK, &plaintext);
        assert_eq!(first, again);
        let other = encrypt_all(&public, "k", &[10u8; 32], CHUNK, &plaintext);
        assert_ne!(first[..FIXED_HEADER_BYTES], other[..FIXED_HEADER_BYTES]);
        assert_ne!(first, other);
    }

    #[test]
    fn truncation_inside_and_at_frame_boundaries_is_rejected() {
        let (public, private) = keypair();
        let seed = [3u8; 32];
        let plaintext = pattern(CHUNK as usize * 2 + 7);
        let envelope = encrypt_all(&public, "k", &seed, CHUNK, &plaintext);
        // Every prefix shorter than the whole envelope must fail.
        for cut in [
            8,
            FIXED_HEADER_BYTES,
            FIXED_HEADER_BYTES + 10,
            envelope.len() - 100,
            envelope.len() - FRAME_OVERHEAD_BYTES, // exactly before the final frame
            envelope.len() - 1,
        ] {
            let mut truncated = envelope.clone();
            truncated.truncate(cut);
            let error = decrypt_bytes(&private, &truncated).expect_err("size {cut}");
            assert!(
                matches!(
                    error,
                    EnvelopeError::TruncatedFrame | EnvelopeError::MissingFinalFrame
                ),
                "cut {cut}: {error}"
            );
        }
        // Cutting exactly at a non-final frame boundary loses the final frame.
        let boundary = FIXED_HEADER_BYTES + 1 + 5 + CHUNK as usize + TAG_BYTES;
        let mut truncated = envelope.clone();
        truncated.truncate(boundary);
        assert_eq!(
            decrypt_bytes(&private, &truncated).unwrap_err(),
            EnvelopeError::MissingFinalFrame
        );
    }

    #[test]
    fn reordering_and_duplication_are_rejected() {
        let (public, private) = keypair();
        let plaintext = pattern(CHUNK as usize * 2 + 1);
        let envelope = encrypt_all(&public, "k", &[4u8; 32], CHUNK, &plaintext);
        let header_len = FIXED_HEADER_BYTES + 1;
        let frame = 5 + CHUNK as usize + TAG_BYTES;
        let mut swapped = envelope.clone();
        let first = envelope[header_len..header_len + frame].to_vec();
        let second = envelope[header_len + frame..header_len + 2 * frame].to_vec();
        swapped[header_len..header_len + frame].copy_from_slice(&second);
        swapped[header_len + frame..header_len + 2 * frame].copy_from_slice(&first);
        assert_eq!(
            decrypt_bytes(&private, &swapped).unwrap_err(),
            EnvelopeError::Authentication
        );
        let mut duplicated = envelope[..header_len + frame].to_vec();
        duplicated.extend_from_slice(&envelope[header_len..header_len + frame]);
        assert_eq!(
            decrypt_bytes(&private, &duplicated).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn bit_flips_anywhere_are_rejected() {
        let (public, private) = keypair();
        let plaintext = pattern(CHUNK as usize + 5);
        let envelope = encrypt_all(&public, "k", &[5u8; 32], CHUNK, &plaintext);
        for position in [
            FIXED_HEADER_BYTES + 1 + 6, // first ciphertext byte
            FIXED_HEADER_BYTES + 2,     // inside the frame length field
            FIXED_HEADER_BYTES + 1 + frame_len(&envelope, 0) - 3, // last tag byte of frame 0
            envelope.len() - 3,         // final frame tag
        ] {
            let mut flipped = envelope.clone();
            flipped[position] ^= 0x40;
            let error = decrypt_bytes(&private, &flipped).expect_err("flip {position}");
            assert!(
                matches!(
                    error,
                    EnvelopeError::Authentication
                        | EnvelopeError::InvalidFrameLength(_)
                        | EnvelopeError::BadNonFinalFrameLength(_)
                        | EnvelopeError::RecipientMismatch { .. }
                        | EnvelopeError::InvalidFlags
                        | EnvelopeError::HeaderLengthMismatch
                ),
                "position {position}: {error:?}"
            );
        }
    }

    fn frame_len(envelope: &[u8], index: usize) -> usize {
        let start = FIXED_HEADER_BYTES + 1 + index * (5 + CHUNK as usize + TAG_BYTES);
        let ct = u32::from_be_bytes([
            envelope[start + 1],
            envelope[start + 2],
            envelope[start + 3],
            envelope[start + 4],
        ]) as usize;
        5 + ct
    }

    #[test]
    fn trailing_data_after_the_final_frame_is_rejected() {
        let (public, private) = keypair();
        let mut envelope = encrypt_all(&public, "k", &[6u8; 32], CHUNK, b"tail");
        envelope.push(0);
        assert_eq!(
            decrypt_bytes(&private, &envelope).unwrap_err(),
            EnvelopeError::DataAfterFinal
        );
        // Also across push boundaries.
        let mut decryptor = Decryptor::new(private.clone());
        let clean_len = envelope.len() - 1;
        decryptor.push(&envelope[..clean_len]).unwrap();
        assert_eq!(
            decryptor.push(&envelope[clean_len..]).unwrap_err(),
            EnvelopeError::DataAfterFinal
        );
    }

    #[test]
    fn header_tampering_is_rejected_field_by_field() {
        let (public, private) = keypair();
        let envelope = encrypt_all(&public, "k", &[7u8; 32], CHUNK, b"matrix");
        let mut bad = envelope.clone();
        bad[0] = b'X';
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::BadMagic
        );
        let mut bad = envelope.clone();
        bad[7] = b'2';
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::UnsupportedVersion
        );
        let mut bad = envelope.clone();
        bad[8..12].copy_from_slice(&8000u32.to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::HeaderTooLarge(8000)
        );
        let mut bad = envelope.clone();
        bad[8..12].copy_from_slice(&1173u32.to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::HeaderTooShort
        );
        let mut bad = envelope.clone();
        bad[12] = 5; // key ID length disagrees with the header length
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::HeaderLengthMismatch
        );
        let mut bad = envelope.clone();
        bad[13..17].copy_from_slice(&1024u32.to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::InvalidChunkSize(1024)
        );
        let mut bad = envelope.clone();
        bad[17] ^= 0x01; // nonce prefix
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::Authentication
        );
        let mut bad = envelope.clone();
        bad[21] ^= 0x01; // fingerprint
        assert!(matches!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::RecipientMismatch { .. }
        ));
        let mut bad = envelope.clone();
        bad[60] ^= 0x01; // wrapped key
        assert!(matches!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::Authentication | EnvelopeError::RecipientMismatch { .. }
        ));
        let mut bad = envelope.clone();
        let key_position = FIXED_HEADER_BYTES;
        bad[key_position] = b'K'; // key ID byte changed after the digest
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn flags_and_frame_length_rules() {
        let (public, private) = keypair();
        let envelope = encrypt_all(
            &public,
            "k",
            &[8u8; 32],
            CHUNK,
            &pattern(CHUNK as usize + 3),
        );
        let frame = 5 + CHUNK as usize + TAG_BYTES;
        let second = FIXED_HEADER_BYTES + 1 + frame; // final frame header
        let mut bad = envelope.clone();
        bad[FIXED_HEADER_BYTES + 1] = 0x02; // non-final flags bit
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::InvalidFlags
        );
        let mut bad = envelope.clone();
        bad[second] = 0x03; // final + extra bit
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::InvalidFlags
        );
        // A declared final frame longer than the bytes that exist truncates.
        let mut bad = envelope.clone();
        bad[second + 1..second + 5].copy_from_slice(&(3u32 + TAG_BYTES as u32 + 6).to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::TruncatedFrame
        );
        // A declared frame beyond the chunk bound is rejected outright.
        let mut bad = envelope.clone();
        bad[second + 1..second + 5].copy_from_slice(&(CHUNK + 100).to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::InvalidFrameLength(CHUNK + 100)
        );
        // A non-final frame shortened below the chunk is a length violation.
        let mut bad = envelope.clone();
        bad[FIXED_HEADER_BYTES + 2..FIXED_HEADER_BYTES + 6].copy_from_slice(&24u32.to_be_bytes());
        assert_eq!(
            decrypt_bytes(&private, &bad).unwrap_err(),
            EnvelopeError::BadNonFinalFrameLength(8)
        );
    }

    #[test]
    fn wrong_recipient_reports_the_header_key_id() {
        let (public, _) = keypair();
        let (_, other_private) = other_keypair();
        let envelope = encrypt_all(&public, "rotated-2026", &[8u8; 32], CHUNK, b"x");
        let error = decrypt_bytes(&other_private, &envelope).unwrap_err();
        assert_eq!(
            error,
            EnvelopeError::RecipientMismatch {
                key_id: "rotated-2026".to_string()
            }
        );
    }

    #[test]
    fn key_id_and_chunk_validation_on_start() {
        let (public, _) = keypair();
        let seed = [1u8; 32];
        assert_eq!(
            Encryptor::start(&public, "", &seed, CHUNK).unwrap_err(),
            EnvelopeError::InvalidKeyId
        );
        assert_eq!(
            Encryptor::start(&public, &"x".repeat(129), &seed, CHUNK).unwrap_err(),
            EnvelopeError::InvalidKeyId
        );
        assert_eq!(
            Encryptor::start(&public, "bad\nid", &seed, CHUNK).unwrap_err(),
            EnvelopeError::InvalidKeyId
        );
        assert_eq!(
            Encryptor::start(&public, "ok", &seed, 4096).unwrap_err(),
            EnvelopeError::InvalidChunkSize(4096)
        );
        assert_eq!(
            Encryptor::start(&public, "ok", &seed, MAX_CHUNK_SIZE + 1).unwrap_err(),
            EnvelopeError::InvalidChunkSize(MAX_CHUNK_SIZE + 1)
        );
        // 128 bytes is the maximum; multibyte UTF-8 counts bytes.
        let wide = "é".repeat(64); // 128 bytes
        assert!(Encryptor::start(&public, &wide, &seed, CHUNK).is_ok());
    }

    #[test]
    fn streaming_pushes_of_one_byte_match_whole_buffer() {
        let (public, private) = keypair();
        let plaintext = pattern(CHUNK as usize + 11);
        let envelope = encrypt_all(&public, "k", &[42u8; 32], CHUNK, &plaintext);
        let mut decryptor = Decryptor::new(private.clone());
        let mut output = Vec::new();
        for byte in envelope.iter() {
            output.extend(decryptor.push(&[*byte]).unwrap());
        }
        let summary = decryptor.finish().unwrap();
        assert_eq!(output, plaintext);
        assert_eq!(summary.total_plaintext_bytes, plaintext.len() as u64);
        // push never emits before the first complete frame.
        let mut slow = Decryptor::new(private);
        for byte in &envelope[..envelope.len() - (5 + 11 + TAG_BYTES) - 2] {
            let emitted = slow.push(&[*byte]).unwrap();
            assert!(emitted.is_empty() || emitted.len() == CHUNK as usize + FRAME_OVERHEAD_BYTES);
        }
    }

    #[test]
    fn encryptor_never_emits_a_final_frame_from_push() {
        let (public, _) = keypair();
        let mut encryptor = Encryptor::start(&public, "k", &[5u8; 32], CHUNK).unwrap();
        let out = encryptor.push(&pattern(CHUNK as usize * 3)).unwrap();
        let frame = 5 + CHUNK as usize + TAG_BYTES;
        assert_eq!(out.len(), 3 * frame);
        for chunk in out.chunks(frame) {
            assert_eq!(chunk[0] & FINAL_FLAG, 0);
        }
        let final_frame = encryptor.finish().unwrap();
        assert_eq!(final_frame[0] & FINAL_FLAG, FINAL_FLAG);
        assert_eq!(final_frame.len(), 5 + TAG_BYTES);
        assert!(matches!(
            encryptor.push(b"more"),
            Err(EnvelopeError::DataAfterFinal)
        ));
        assert!(matches!(
            encryptor.finish(),
            Err(EnvelopeError::DataAfterFinal)
        ));
    }

    #[test]
    fn detection_and_debug_redaction() {
        let (public, _) = keypair();
        let envelope = encrypt_all(&public, "k", &[1u8; 32], CHUNK, b"data");
        assert!(looks_like_object_envelope(&envelope));
        assert!(!looks_like_object_envelope(b"{\"alg\":"));
        assert!(!looks_like_object_envelope(b"MSK"));
        let encryptor = Encryptor::start(&public, "k", &[1u8; 32], CHUNK).unwrap();
        let rendered = format!("{encryptor:?}");
        assert!(!rendered.contains("dek"), "{rendered}");
    }

    #[test]
    fn cross_object_frame_replay_is_rejected() {
        let (public, private) = keypair();
        let first = encrypt_all(&public, "k", &[1u8; 32], CHUNK, &pattern(CHUNK as usize));
        let second = encrypt_all(&public, "k", &[2u8; 32], CHUNK, &pattern(CHUNK as usize));
        let header_len = FIXED_HEADER_BYTES + 1;
        let mut spliced = first[..header_len].to_vec();
        spliced.extend_from_slice(&second[header_len..]);
        assert_eq!(
            decrypt_bytes(&private, &spliced).unwrap_err(),
            EnvelopeError::Authentication
        );
    }
}
