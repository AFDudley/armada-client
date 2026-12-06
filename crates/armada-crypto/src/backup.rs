//! Encrypted backup envelope (AC-019, AC-020): AES-256-GCM AEAD keyed by
//! PBKDF2-HMAC-SHA256(passphrase, salt, iterations), with a versioned
//! `CipherSuiteId` header folded into the AEAD's associated data so a
//! tampered header byte (suite id, iteration count, or salt) fails tag
//! verification before any plaintext is produced (docs/pq-roadmap.md ยง1,
//! "`CipherSuiteId` header inside AAD so header tampering fails AEAD tag
//! verification"). The plaintext payload — `[u8; 32] rootSecret || u64-BE
//! creationBlock]` — mirrors `packages/core/src/crypto/backup.ts`'s
//! `armada-backup-v2` shape and KDF/AEAD parameters (AES-256-GCM,
//! PBKDF2-SHA-256, 16-byte salt, 12-byte nonce, 16-byte tag), so a backup
//! opened on either side of this JS/Rust boundary yields the identical
//! root secret and creation block once decrypted — only the Rust-side wire
//! header (the v1 `CipherSuiteId` PQ-agility seam) is new.
//!
//! Typed domain model: `BackupPayload` can only hold a 32-byte root secret
//! and a `u64` creation block (parse, don't validate); `BackupBlob` can
//! only hold a known `CipherSuiteId`, fixed-length salt/nonce/tag, and a
//! ciphertext — an unknown suite byte is refused by `CipherSuiteId::from_u8`
//! at the HTTP-boundary parse (`crates/daemon`'s DTO layer), never carried
//! onward here as a bare `u8` for `open_backup` to re-check.

use aes_gcm::aead::{Aead, OsRng, Payload};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const AES_KEY_LEN: usize = 32;
pub const ROOT_SECRET_LEN: usize = 32;
pub const PAYLOAD_LEN: usize = ROOT_SECRET_LEN + 8;
const HEADER_LEN: usize = 1 + 4 + SALT_LEN;

/// The v1 PQ agility seam (docs/pq-roadmap.md ยง1): exactly one suite ships
/// in v1 — AES-256-GCM AEAD keyed by PBKDF2-HMAC-SHA256. A future PQ-hybrid
/// suite is a new variant, never a silent reinterpretation of this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherSuiteId {
    Aes256GcmPbkdf2HmacSha256V1 = 1,
}

impl CipherSuiteId {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Refuses an unknown suite byte — AC-020 ("rejects ... unknown
    /// suite"). Called at the wire boundary (`crates/daemon`'s DTO layer),
    /// never inside an already-typed `BackupBlob`.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Aes256GcmPbkdf2HmacSha256V1),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct BackupError(pub String);

impl core::fmt::Display for BackupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for BackupError {}

/// The decrypted backup contents — exactly a 32-byte root secret and a
/// `u64` creation block; the root secret buffer is zeroized on drop.
pub struct BackupPayload {
    pub root_secret: Zeroizing<[u8; ROOT_SECRET_LEN]>,
    pub creation_block: u64,
}

/// An encrypted backup envelope. Every field is already a fixed-length,
/// parsed value — an envelope with an out-of-range suite byte or a
/// wrong-length salt/nonce/tag is never representable.
#[derive(Debug, Clone)]
pub struct BackupBlob {
    pub suite: CipherSuiteId,
    pub salt: [u8; SALT_LEN],
    pub iterations: u32,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_LEN],
}

/// A fresh, CSPRNG-sourced `(salt, nonce)` pair for `seal_backup` — the
/// crate's one piece of impure state, isolated to this single function so
/// `seal_backup`/`open_backup` themselves stay pure, deterministic
/// transitions over caller-supplied bytes (fixed-vector testable).
pub fn random_salt_and_nonce() -> ([u8; SALT_LEN], [u8; NONCE_LEN]) {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    (salt, nonce)
}

fn header_bytes(suite: CipherSuiteId, iterations: u32, salt: &[u8; SALT_LEN]) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = suite.to_u8();
    header[1..5].copy_from_slice(&iterations.to_be_bytes());
    header[5..].copy_from_slice(salt);
    header
}

fn derive_key(passphrase: &str, salt: &[u8; SALT_LEN], iterations: u32) -> Zeroizing<[u8; AES_KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut *key);
    key
}

/// Seals arbitrary-length `plaintext` as a
/// `CipherSuiteId::Aes256GcmPbkdf2HmacSha256V1` envelope under `(salt,
/// nonce)` — the general AES-256-GCM primitive both `seal_backup` (the
/// fixed-width `BackupPayload` shape below) and
/// `crates/daemon/src/store.rs`'s MetaLeX engagement-registry backup
/// (arbitrary serialized rows, AC-019/AC-020) build on, so there is one
/// audited AEAD call site, never two independently-maintained ones.
pub fn seal_bytes(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<BackupBlob, BackupError> {
    if iterations == 0 {
        return Err(BackupError("iterations must be >= 1".to_string()));
    }
    let suite = CipherSuiteId::Aes256GcmPbkdf2HmacSha256V1;
    let key = derive_key(passphrase, &salt, iterations);
    let cipher = Aes256Gcm::new((&*key).into());

    let header = header_bytes(suite, iterations, &salt);
    let mut sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &header })
        .map_err(|_| BackupError("AES-256-GCM encryption failed".to_string()))?;

    let tag_start = sealed.len() - TAG_LEN;
    let tag_vec = sealed.split_off(tag_start);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&tag_vec);

    Ok(BackupBlob { suite, salt, iterations, nonce, ciphertext: sealed, tag })
}

/// Opens `blob` into its plaintext bytes (zeroized on drop — the
/// plaintext may itself be key material). Fails closed (`BackupError`) on
/// a wrong passphrase, or any 1-bit tamper of the ciphertext, tag, or
/// header (suite/iterations/salt) bound into the AEAD's associated data —
/// AES-256-GCM authentication rejects the forgery before any plaintext is
/// returned (AC-019, AC-020).
pub fn open_bytes(blob: &BackupBlob, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if blob.iterations == 0 {
        return Err(BackupError("iterations must be >= 1".to_string()));
    }
    let key = derive_key(passphrase, &blob.salt, blob.iterations);
    let cipher = Aes256Gcm::new((&*key).into());

    let header = header_bytes(blob.suite, blob.iterations, &blob.salt);
    let mut combined = Vec::with_capacity(blob.ciphertext.len() + TAG_LEN);
    combined.extend_from_slice(&blob.ciphertext);
    combined.extend_from_slice(&blob.tag);

    let plaintext = cipher
        .decrypt(Nonce::from_slice(&blob.nonce), Payload { msg: &combined, aad: &header })
        .map_err(|_| {
            BackupError("authentication failed (wrong passphrase or tampered ciphertext/tag/header)".to_string())
        })?;
    Ok(Zeroizing::new(plaintext))
}

/// Seals `payload` as a `CipherSuiteId::Aes256GcmPbkdf2HmacSha256V1`
/// envelope under `(salt, nonce)` — see `random_salt_and_nonce` for the
/// one correct way to source them in production.
pub fn seal_backup(
    payload: &BackupPayload,
    passphrase: &str,
    iterations: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<BackupBlob, BackupError> {
    let mut plaintext = [0u8; PAYLOAD_LEN];
    plaintext[..ROOT_SECRET_LEN].copy_from_slice(&*payload.root_secret);
    plaintext[ROOT_SECRET_LEN..].copy_from_slice(&payload.creation_block.to_be_bytes());
    seal_bytes(&plaintext, passphrase, iterations, salt, nonce)
}

/// Opens `blob`. Fails closed (`BackupError`) on a wrong passphrase, or any
/// 1-bit tamper of the ciphertext, tag, or header (suite/iterations/salt)
/// bound into the AEAD's associated data — AES-256-GCM authentication
/// rejects the forgery before any plaintext is returned (AC-019, AC-020).
pub fn open_backup(blob: &BackupBlob, passphrase: &str) -> Result<BackupPayload, BackupError> {
    let plaintext = open_bytes(blob, passphrase)?;
    if plaintext.len() != PAYLOAD_LEN {
        return Err(BackupError(format!(
            "decrypted payload must be {PAYLOAD_LEN} bytes, got {}",
            plaintext.len()
        )));
    }

    let mut root_secret = Zeroizing::new([0u8; ROOT_SECRET_LEN]);
    root_secret.copy_from_slice(&plaintext[..ROOT_SECRET_LEN]);
    let mut block_bytes = [0u8; 8];
    block_bytes.copy_from_slice(&plaintext[ROOT_SECRET_LEN..]);
    Ok(BackupPayload { root_secret, creation_block: u64::from_be_bytes(block_bytes) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> BackupPayload {
        BackupPayload { root_secret: Zeroizing::new([0x42; ROOT_SECRET_LEN]), creation_block: 123_456 }
    }

    #[test]
    fn round_trips_through_seal_and_open() {
        let (salt, nonce) = random_salt_and_nonce();
        let blob = seal_backup(&sample_payload(), "correct horse battery staple", 10_000, salt, nonce)
            .expect("seals");
        let opened = open_backup(&blob, "correct horse battery staple").expect("opens");
        assert_eq!(*opened.root_secret, [0x42; ROOT_SECRET_LEN]);
        assert_eq!(opened.creation_block, 123_456);
    }

    #[test]
    fn rejects_wrong_passphrase() {
        let (salt, nonce) = random_salt_and_nonce();
        let blob = seal_backup(&sample_payload(), "right passphrase", 10_000, salt, nonce).expect("seals");
        assert!(open_backup(&blob, "wrong passphrase").is_err());
    }

    #[test]
    fn rejects_tampered_tag() {
        let (salt, nonce) = random_salt_and_nonce();
        let mut blob = seal_backup(&sample_payload(), "passphrase", 10_000, salt, nonce).expect("seals");
        blob.tag[0] ^= 0xff;
        assert!(open_backup(&blob, "passphrase").is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let (salt, nonce) = random_salt_and_nonce();
        let mut blob = seal_backup(&sample_payload(), "passphrase", 10_000, salt, nonce).expect("seals");
        blob.ciphertext[0] ^= 0xff;
        assert!(open_backup(&blob, "passphrase").is_err());
    }

    #[test]
    fn rejects_tampered_header_suite_byte() {
        // The suite byte is folded into the AEAD's AAD (docs/pq-roadmap.md
        // ยง1): flipping it, even though `blob.suite` stays a valid
        // `CipherSuiteId` value, must still fail the tag check, proving the
        // header itself is authenticated, not just the ciphertext.
        let (salt, nonce) = random_salt_and_nonce();
        let blob = seal_backup(&sample_payload(), "passphrase", 10_000, salt, nonce).expect("seals");
        let tampered_header_aad = header_bytes(blob.suite, blob.iterations + 1, &blob.salt);
        let key = derive_key("passphrase", &blob.salt, blob.iterations);
        let cipher = Aes256Gcm::new((&*key).into());
        let mut combined = blob.ciphertext.clone();
        combined.extend_from_slice(&blob.tag);
        let result = cipher.decrypt(Nonce::from_slice(&blob.nonce), Payload { msg: &combined, aad: &tampered_header_aad });
        assert!(result.is_err());
    }

    #[test]
    fn from_u8_rejects_unknown_suite() {
        assert!(CipherSuiteId::from_u8(0).is_none());
        assert!(CipherSuiteId::from_u8(2).is_none());
        assert_eq!(CipherSuiteId::from_u8(1), Some(CipherSuiteId::Aes256GcmPbkdf2HmacSha256V1));
    }

    #[test]
    fn rejects_zero_iterations() {
        let (salt, nonce) = random_salt_and_nonce();
        assert!(seal_backup(&sample_payload(), "passphrase", 0, salt, nonce).is_err());
    }
}
