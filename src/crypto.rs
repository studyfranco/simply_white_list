//! Cryptographic helpers for `CANONICAL_V1` request signing, token generation, SHA-256
//! hashing, and at-rest secret encryption (`XChaCha20-Poly1305` with `v1.plain.` read/dev mode).

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted timestamp skew (in seconds) for `CANONICAL_V1` requests.
pub const MAX_TIMESTAMP_SKEW_SECS: i64 = 300;

/// Mandatory algorithm tag prefix on every `X-Signature-256` header.
pub const SIGNATURE_PREFIX: &str = "sha256=";

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const PLAIN_PREFIX: &str = "v1.plain.";
const XCHACHA_PREFIX: &str = "v1.xchacha20poly1305.";

/// Errors produced when configuring [`SecretCipher`], sealing/unsealing secrets, or deriving HMACs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Configured encryption key is not valid 64-character hexadecimal (`32` raw bytes).
    #[error(
        "WHITELIST_ENCRYPTION_KEY (or SIGNING_SECRET_KEY) must be exactly 64 hexadecimal characters (32 bytes)"
    )]
    InvalidKey,
    /// AEAD encryption failed unexpectedly.
    #[error("Failed to encrypt secret with XChaCha20-Poly1305")]
    EncryptionFailed,
    /// AEAD decryption failed because the configured key is missing/wrong or ciphertext was tampered.
    #[error(
        "Stored secret could not be decrypted; check WHITELIST_ENCRYPTION_KEY (or SIGNING_SECRET_KEY)"
    )]
    DecryptionFailed,
    /// Stored secret framing did not match `v1.plain.` or `v1.xchacha20poly1305.`.
    #[error("Stored secret has an unrecognized or malformed envelope format")]
    MalformedCiphertext,
    /// HMAC initialization failed because the signing key could not be used.
    #[error("Invalid HMAC signing key material")]
    InvalidSigningKey,
}

impl From<CryptoError> for AppError {
    fn from(err: CryptoError) -> Self {
        tracing::error!(error = %err, "Cryptographic operation failed");
        Self::Internal(err.to_string())
    }
}

struct SealedCipher {
    aead: XChaCha20Poly1305,
    probe_derived_key: [u8; 32],
}

enum CipherMode {
    Plaintext,
    Sealed(Box<SealedCipher>),
}

/// Seals and unseals sensitive secrets stored in the database (`api_keys.signing_secret` and
/// `whitelist_links.token_ciphertext`), caching the expanded `Box<XChaCha20Poly1305>` key schedule.
pub struct SecretCipher {
    mode: CipherMode,
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.mode {
            CipherMode::Plaintext => f.write_str("SecretCipher::Plaintext"),
            CipherMode::Sealed(_) => f.write_str("SecretCipher::Sealed(<redacted>)"),
        }
    }
}

impl SecretCipher {
    /// Builds a cipher from optional `WHITELIST_ENCRYPTION_KEY` / `SIGNING_SECRET_KEY`.
    ///
    /// Accepts **strictly** a 64-character hexadecimal string (raw 256-bit key) when non-empty.
    /// Returns plaintext mode when `None` or blank/whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for any non-empty key that is not valid 64-char hex.
    pub fn from_raw(raw: Option<&str>) -> Result<Self, CryptoError> {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::plaintext());
        };
        Self::from_hex_key(trimmed)
    }

    /// Builds a cipher strictly from a 64-character hexadecimal 256-bit key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if decoding fails or the decoded length is not 32 bytes.
    pub fn from_hex_key(hex_key: &str) -> Result<Self, CryptoError> {
        let trimmed = hex_key.trim();
        if trimmed.len() != KEY_LEN * 2 {
            return Err(CryptoError::InvalidKey);
        }
        let bytes = hex::decode(trimmed).map_err(|_| CryptoError::InvalidKey)?;
        let raw_key: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self::from_key(raw_key))
    }

    /// Creates an unencrypted development cipher using `v1.plain.<hex>` framing.
    #[must_use]
    pub const fn plaintext() -> Self {
        Self {
            mode: CipherMode::Plaintext,
        }
    }

    /// Creates an encrypted cipher backed directly by a 256-bit key.
    #[must_use]
    pub fn from_key(key: [u8; KEY_LEN]) -> Self {
        let key_ref = Key::from(key);
        let aead = XChaCha20Poly1305::new(&key_ref);

        let mut hasher = Sha256::new();
        hasher.update(b"simply_white_list:probe_token:derived:v1:");
        hasher.update(key);
        let probe_derived_key: [u8; 32] = hasher.finalize().into();

        Self {
            mode: CipherMode::Sealed(Box::new(SealedCipher {
                aead,
                probe_derived_key,
            })),
        }
    }

    /// Returns `true` when encryption at rest (`XChaCha20-Poly1305`) is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self.mode, CipherMode::Sealed(_))
    }

    /// Derives a 256-bit HMAC key for public dual-stack probe proof tokens.
    ///
    /// If an explicit `PROBE_SIGNING_SECRET` is configured, it is hashed with domain separation;
    /// otherwise, the cipher's pre-derived domain-separated key is used when encrypted, falling
    /// back to an ephemeral process-local random key in plaintext mode.
    #[must_use]
    pub fn derive_probe_secret(&self, explicit_secret: Option<&str>) -> [u8; 32] {
        if let Some(secret) = explicit_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let mut hasher = Sha256::new();
            hasher.update(b"simply_white_list:probe_token:explicit:v1:");
            hasher.update(secret.as_bytes());
            return hasher.finalize().into();
        }
        if let CipherMode::Sealed(ref sealed) = self.mode {
            return sealed.probe_derived_key;
        }
        let mut random_key = [0u8; 32];
        rand::rng().fill_bytes(&mut random_key);
        random_key
    }

    /// Encrypts or encodes `plaintext` for persistent database storage.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EncryptionFailed`] if AEAD encryption fails.
    pub fn seal(&self, plaintext: &str) -> Result<String, CryptoError> {
        let CipherMode::Sealed(ref sealed) = self.mode else {
            return Ok(format!(
                "{PLAIN_PREFIX}{}",
                hex::encode(plaintext.as_bytes())
            ));
        };

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = sealed
            .aead
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok(format!(
            "{XCHACHA_PREFIX}{}.{}",
            hex::encode(nonce_bytes),
            hex::encode(ciphertext)
        ))
    }

    /// Decrypts or decodes a sealed secret read from database storage.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::MalformedCiphertext`] for unknown or truncated framing, or
    /// [`CryptoError::DecryptionFailed`] if decryption fails or an encrypted value is opened
    /// without an encryption key.
    pub fn unseal(&self, sealed_value: &str) -> Result<String, CryptoError> {
        if let Some(hex_body) = sealed_value.strip_prefix(PLAIN_PREFIX) {
            let bytes = hex::decode(hex_body).map_err(|_| CryptoError::MalformedCiphertext)?;
            return String::from_utf8(bytes).map_err(|_| CryptoError::MalformedCiphertext);
        }

        if let Some(rest) = sealed_value.strip_prefix(XCHACHA_PREFIX) {
            let CipherMode::Sealed(ref sealed) = self.mode else {
                return Err(CryptoError::DecryptionFailed);
            };
            let (nonce_hex, ct_hex) = rest
                .split_once('.')
                .ok_or(CryptoError::MalformedCiphertext)?;
            let nonce_vec = hex::decode(nonce_hex).map_err(|_| CryptoError::MalformedCiphertext)?;
            let nonce_arr: [u8; NONCE_LEN] = nonce_vec
                .try_into()
                .map_err(|_| CryptoError::MalformedCiphertext)?;
            let ct = hex::decode(ct_hex).map_err(|_| CryptoError::MalformedCiphertext)?;

            let nonce = XNonce::from(nonce_arr);
            let plaintext = sealed
                .aead
                .decrypt(&nonce, ct.as_ref())
                .map_err(|_| CryptoError::DecryptionFailed)?;
            return String::from_utf8(plaintext).map_err(|_| CryptoError::MalformedCiphertext);
        }

        Err(CryptoError::MalformedCiphertext)
    }
}

/// Outcome of the boot-time [`SecretCipher`] canary verification.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyCanary {
    /// No stored secrets exist yet to verify against.
    NoSealedSecrets,
    /// At least one stored secret opened cleanly under the active cipher.
    Verified,
}

/// Verifies at boot that the configured `SecretCipher` can unseal existing stored secrets.
///
/// # Errors
///
/// Fails loudly with [`CryptoError`] if any sampled stored value cannot be unsealed (wrong key,
/// missing `WHITELIST_ENCRYPTION_KEY` for sealed rows, or corrupt ciphertext).
pub fn check_key_canary(cipher: &SecretCipher, samples: &[&str]) -> Result<KeyCanary, CryptoError> {
    let mut checked = false;
    for sample in samples {
        cipher.unseal(sample)?;
        checked = true;
    }
    if checked {
        Ok(KeyCanary::Verified)
    } else {
        Ok(KeyCanary::NoSealedSecrets)
    }
}

/// Appends the lowercase hexadecimal SHA-256 digest of `bytes` directly into `out`.
pub fn append_sha256_hex(bytes: &[u8], out: &mut String) {
    let digest = Sha256::digest(bytes);
    let mut buf = [0u8; 64];
    if hex::encode_to_slice(digest, &mut buf).is_ok()
        && let Ok(hex_str) = std::str::from_utf8(&buf)
    {
        out.push_str(hex_str);
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    append_sha256_hex(bytes, &mut out);
    out
}

/// Generates a random API key token (`swl_<48 hex chars>`).
#[must_use]
pub fn generate_api_key() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    format!("swl_{}", hex::encode(bytes))
}

/// Generates a random 256-bit HMAC signing secret encoded as 64 lowercase hex characters.
#[must_use]
pub fn generate_signing_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generates a random 192-bit URL token (48 lowercase hex chars) for public whitelist links.
#[must_use]
pub fn generate_link_token() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generates a random 128-bit challenge token (32 lowercase hex chars) for probe binding.
#[must_use]
pub fn generate_challenge_token() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Extracts a safe 8-character identification prefix from a key or token.
#[must_use]
pub fn safe_prefix(raw: &str) -> String {
    raw.chars().take(8).collect()
}

/// Constructs the `CANONICAL_V1` message byte vector:
/// `METHOD\nPATH_AND_QUERY\nRAW_TIMESTAMP\nRAW_BODY`.
#[must_use]
pub fn canonical_v1_message(
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(method.len() + path_and_query.len() + timestamp.len() + body.len() + 3);
    message.extend_from_slice(method.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(path_and_query.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(timestamp.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(body);
    message
}

/// Signs a `CANONICAL_V1` request using `signing_secret` and returns `sha256=<lowercase hex>`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSigningKey`] if `signing_secret` is empty or invalid.
pub fn sign_canonical_v1(
    signing_secret: &str,
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<String, CryptoError> {
    if signing_secret.is_empty() {
        return Err(CryptoError::InvalidSigningKey);
    }
    let message = canonical_v1_message(method, path_and_query, timestamp, body);
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(signing_secret.as_bytes())
        .map_err(|_| CryptoError::InvalidSigningKey)?;
    mac.update(&message);
    Ok(format!(
        "{SIGNATURE_PREFIX}{}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// Constant-time verification of an incoming `X-Signature-256: sha256=<hex>` header against
/// `CANONICAL_V1`, returning the raw decoded 32-byte digest on success.
///
/// Signing operates over the **raw** `timestamp` header string rather than a re-serialized integer
/// so wire inputs like `+1700000000` or `01700000000` cannot alter the signed byte layout.
#[must_use]
pub fn verify_canonical_v1(
    signing_secret: &str,
    provided_signature: &str,
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    body: &[u8],
) -> Option<[u8; 32]> {
    let hex_sig = provided_signature
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)?
        .trim();
    let mut sig_bytes = [0u8; 32];
    hex::decode_to_slice(hex_sig, &mut sig_bytes).ok()?;
    if signing_secret.is_empty() {
        return None;
    }

    let message = canonical_v1_message(method, path_and_query, timestamp, body);
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(signing_secret.as_bytes()).ok()?;
    mac.update(&message);
    mac.verify_slice(&sig_bytes).ok()?;
    Some(sig_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn from_raw_enforces_strict_64_hex_or_empty() {
        assert!(!SecretCipher::from_raw(None).expect("none").is_encrypted());
        assert!(
            !SecretCipher::from_raw(Some("   "))
                .expect("blank")
                .is_encrypted()
        );

        assert!(
            SecretCipher::from_raw(Some(TEST_KEY))
                .expect("hex")
                .is_encrypted()
        );

        // Passphrases and wrong lengths must fail cleanly with InvalidKey
        assert_eq!(
            SecretCipher::from_raw(Some("a-long-passphrase-that-should-fail")).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(
            SecretCipher::from_raw(Some("012345")).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(
            SecretCipher::from_raw(Some(&"g".repeat(64))).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn seal_unseal_roundtrip_encrypted_and_plain() {
        let cipher = SecretCipher::from_raw(Some(TEST_KEY)).expect("valid 256-bit key");
        assert!(cipher.is_encrypted());

        let sealed = cipher.seal("super-secret-value").expect("seal");
        assert!(sealed.starts_with("v1.xchacha20poly1305."));
        assert_eq!(
            cipher.unseal(&sealed).expect("unseal"),
            "super-secret-value"
        );

        let wrong_cipher = SecretCipher::from_raw(Some(&"f".repeat(64))).expect("valid second key");
        assert_eq!(
            wrong_cipher.unseal(&sealed).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        let plain_cipher = SecretCipher::plaintext();
        assert!(!plain_cipher.is_encrypted());
        assert_eq!(
            plain_cipher.unseal(&sealed).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        let plain_sealed = plain_cipher.seal("fallback").expect("seal plain");
        assert!(plain_sealed.starts_with("v1.plain."));
        assert_eq!(
            cipher.unseal(&plain_sealed).expect("unseal plain"),
            "fallback"
        );
    }

    #[test]
    fn canary_verifies_samples_and_detects_key_mismatch() {
        let cipher = SecretCipher::from_raw(Some(TEST_KEY)).expect("key");
        assert_eq!(
            check_key_canary(&cipher, &[]).expect("empty"),
            KeyCanary::NoSealedSecrets
        );
        let sealed = cipher.seal("token").expect("seal");
        assert_eq!(
            check_key_canary(&cipher, &[&sealed]).expect("ok"),
            KeyCanary::Verified
        );

        let wrong = SecretCipher::from_raw(Some(&"0".repeat(64))).expect("other");
        assert_eq!(
            check_key_canary(&wrong, &[&sealed]).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn canonical_v1_sign_and_verify_raw_timestamp() {
        let sig = sign_canonical_v1("my-secret", "POST", "/api/links", "1700000000", b"{}")
            .expect("sign");
        assert!(sig.starts_with("sha256="));

        let digest =
            verify_canonical_v1("my-secret", &sig, "POST", "/api/links", "1700000000", b"{}")
                .expect("verified digest");
        assert_eq!(digest.len(), 32);

        // Uppercase hex variant produces the exact same canonical digest bytes
        let upper_sig = format!(
            "sha256={}",
            sig.trim_start_matches("sha256=").to_uppercase()
        );
        let upper_digest = verify_canonical_v1(
            "my-secret",
            &upper_sig,
            "POST",
            "/api/links",
            "1700000000",
            b"{}",
        )
        .expect("uppercase hex verifies identically");
        assert_eq!(digest, upper_digest);

        // Non-canonical timestamp spelling is signed over raw text, never re-formatted i64
        assert!(
            verify_canonical_v1(
                "my-secret",
                &sig,
                "POST",
                "/api/links",
                "01700000000",
                b"{}",
            )
            .is_none()
        );

        assert!(
            verify_canonical_v1(
                "wrong-secret",
                &sig,
                "POST",
                "/api/links",
                "1700000000",
                b"{}",
            )
            .is_none()
        );
    }
}
