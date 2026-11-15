//! Cryptographic helpers for `CANONICAL_V1` request signing, token generation, SHA-256
//! hashing, and at-rest secret encryption (`XChaCha20-Poly1305` with `v1.plain.` fallback).

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const PLAIN_PREFIX: &str = "v1.plain.";
const XCHACHA_PREFIX: &str = "v1.xchacha20poly1305.";

/// Seals and unseals sensitive secrets stored in the database (`api_keys.signing_secret` and
/// `whitelist_links.token_ciphertext`).
#[derive(Clone)]
pub struct SecretCipher {
    key: Option<[u8; 32]>,
}

impl std::fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretCipher")
            .field("encrypted", &self.key.is_some())
            .finish()
    }
}

impl SecretCipher {
    /// Builds a cipher from `WHITELIST_ENCRYPTION_KEY` (or its fallback alias
    /// `SIGNING_SECRET_KEY`).
    ///
    /// Accepts either a 64-character hex string (raw 256-bit key) or a passphrase of at least 16
    /// bytes (stretched deterministically via domain-separated SHA-256). When neither variable is
    /// set, falls back to plaintext wrapping (`v1.plain.`) and logs a startup warning.
    ///
    /// # Errors
    ///
    /// Returns an error if a non-empty key string is shorter than 16 bytes (when not valid 64-char
    /// hex) or invalid.
    pub fn from_raw(raw: Option<&str>) -> Result<Self, String> {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self { key: None });
        };

        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let bytes = hex::decode(trimmed).map_err(|err| format!("Invalid hex key: {err}"))?;
            let key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Decoded encryption key must be 32 bytes".to_owned())?;
            return Ok(Self { key: Some(key) });
        }

        if trimmed.len() < 16 {
            return Err(
                "WHITELIST_ENCRYPTION_KEY must be 64 hex chars (32 bytes) or a passphrase of at least 16 characters"
                    .to_owned(),
            );
        }

        let mut hasher = Sha256::new();
        hasher.update(b"simply_white_list:master_key:v1:");
        hasher.update(trimmed.as_bytes());
        let derived: [u8; 32] = hasher.finalize().into();
        Ok(Self { key: Some(derived) })
    }

    /// Creates an unencrypted development cipher using `v1.plain.<hex>` framing.
    #[must_use]
    pub const fn plaintext() -> Self {
        Self { key: None }
    }

    /// Creates an encrypted cipher backed directly by a 256-bit key.
    #[must_use]
    pub const fn from_key(key: [u8; 32]) -> Self {
        Self { key: Some(key) }
    }

    /// Returns `true` when encryption at rest (`XChaCha20-Poly1305`) is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    /// Derives a 256-bit HMAC key for public dual-stack probe proof tokens.
    ///
    /// If an explicit `probe_signing_secret` is configured, it is hashed with domain separation;
    /// otherwise, the cipher's encryption key is used when configured, falling back to an
    /// ephemeral process-local random key.
    #[must_use]
    pub fn derive_probe_secret(&self, explicit_secret: Option<&str>) -> [u8; 32] {
        if let Some(secret) = explicit_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let mut hasher = Sha256::new();
            hasher.update(b"simply_white_list:probe_token:explicit:v1:");
            hasher.update(secret.as_bytes());
            return hasher.finalize().into();
        }
        if let Some(master_key) = &self.key {
            let mut hasher = Sha256::new();
            hasher.update(b"simply_white_list:probe_token:derived:v1:");
            hasher.update(master_key);
            return hasher.finalize().into();
        }
        let mut random_key = [0u8; 32];
        rand::rng().fill_bytes(&mut random_key);
        random_key
    }

    /// Encrypts or encodes `plaintext` for persistent database storage.
    ///
    /// # Errors
    ///
    /// Returns an error if AEAD encryption fails.
    pub fn seal(&self, plaintext: &str) -> Result<String, String> {
        let Some(key) = &self.key else {
            return Ok(format!(
                "{PLAIN_PREFIX}{}",
                hex::encode(plaintext.as_bytes())
            ));
        };

        let cipher = XChaCha20Poly1305::new(key.into());
        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|err| format!("Failed to encrypt secret: {err}"))?;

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
    /// Returns an error if the framing is unknown, hex decoding fails, decryption fails, or
    /// `v1.xchacha20poly1305.` ciphertext is read without an encryption key configured.
    pub fn unseal(&self, sealed: &str) -> Result<String, String> {
        if let Some(hex_body) = sealed.strip_prefix(PLAIN_PREFIX) {
            let bytes =
                hex::decode(hex_body).map_err(|err| format!("Corrupt v1.plain secret: {err}"))?;
            return String::from_utf8(bytes)
                .map_err(|err| format!("Invalid UTF-8 in sealed secret: {err}"));
        }

        if let Some(rest) = sealed.strip_prefix(XCHACHA_PREFIX) {
            let key = self.key.as_ref().ok_or_else(|| {
                "Encrypted secret in database cannot be decrypted without WHITELIST_ENCRYPTION_KEY"
                    .to_owned()
            })?;
            let (nonce_hex, ct_hex) = rest
                .split_once('.')
                .ok_or_else(|| "Malformed v1.xchacha20poly1305 payload".to_owned())?;
            let nonce_vec =
                hex::decode(nonce_hex).map_err(|err| format!("Invalid nonce hex: {err}"))?;
            let nonce_arr: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| "Invalid XChaCha20 nonce length".to_owned())?;
            let ct = hex::decode(ct_hex).map_err(|err| format!("Invalid ciphertext hex: {err}"))?;

            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::from(nonce_arr);
            let plaintext = cipher
                .decrypt(&nonce, ct.as_ref())
                .map_err(|_| "Failed to decrypt secret (wrong key or tampered data)".to_owned())?;
            return String::from_utf8(plaintext)
                .map_err(|err| format!("Decrypted secret is not valid UTF-8: {err}"));
        }

        Err("Unrecognized sealed secret format".to_owned())
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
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

/// Extracts a safe 8-character identification prefix from a key or token.
#[must_use]
pub fn safe_prefix(raw: &str) -> String {
    raw.chars().take(8).collect()
}

/// Constructs the `CANONICAL_V1` message byte vector:
/// `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY`.
#[must_use]
pub fn canonical_v1_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> Vec<u8> {
    let header = format!("{method}\n{path_and_query}\n{timestamp}\n");
    let mut message = Vec::with_capacity(header.len() + body.len());
    message.extend_from_slice(header.as_bytes());
    message.extend_from_slice(body);
    message
}

/// Signs a `CANONICAL_V1` request using `signing_secret` and returns `sha256=<lowercase hex>`.
///
/// # Errors
///
/// Returns an error if `signing_secret` is empty or invalid for HMAC-SHA256.
pub fn sign_canonical_v1(
    signing_secret: &str,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, String> {
    if signing_secret.is_empty() {
        return Err("Signing secret cannot be empty".to_owned());
    }
    let message = canonical_v1_message(method, path_and_query, timestamp, body);
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(signing_secret.as_bytes())
        .map_err(|err| format!("HMAC initialization failed: {err}"))?;
    mac.update(&message);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// Constant-time verification of an incoming `X-Signature-256: sha256=<hex>` header against
/// `CANONICAL_V1`.
#[must_use]
pub fn verify_canonical_v1(
    signing_secret: &str,
    provided_signature: &str,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> bool {
    let Some(hex_sig) = provided_signature.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(hex_sig) else {
        return false;
    };
    if sig_bytes.len() != 32 || signing_secret.is_empty() {
        return false;
    }

    let message = canonical_v1_message(method, path_and_query, timestamp, body);
    let Ok(mut mac) = <HmacSha256 as hmac::KeyInit>::new_from_slice(signing_secret.as_bytes())
    else {
        return false;
    };
    mac.update(&message);
    mac.verify_slice(&sig_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_unseal_roundtrip_encrypted_and_plain() {
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cipher = SecretCipher::from_raw(Some(key_hex)).expect("valid 256-bit key");
        assert!(cipher.is_encrypted());

        let sealed = cipher.seal("super-secret-value").expect("seal");
        assert!(sealed.starts_with("v1.xchacha20poly1305."));
        assert_eq!(
            cipher.unseal(&sealed).expect("unseal"),
            "super-secret-value"
        );

        let plain_cipher = SecretCipher::plaintext();
        assert!(!plain_cipher.is_encrypted());
        let plain_sealed = plain_cipher.seal("fallback").expect("seal plain");
        assert!(plain_sealed.starts_with("v1.plain."));
        // Encrypted cipher can still read legacy v1.plain entries
        assert_eq!(
            cipher.unseal(&plain_sealed).expect("unseal plain"),
            "fallback"
        );
    }

    #[test]
    fn canonical_v1_sign_and_verify() {
        let sig = sign_canonical_v1("my-secret", "POST", "/api/links", 1_700_000_000, b"{}")
            .expect("sign");
        assert!(sig.starts_with("sha256="));
        assert!(verify_canonical_v1(
            "my-secret",
            &sig,
            "POST",
            "/api/links",
            1_700_000_000,
            b"{}"
        ));
        assert!(!verify_canonical_v1(
            "wrong-secret",
            &sig,
            "POST",
            "/api/links",
            1_700_000_000,
            b"{}"
        ));
    }
}
