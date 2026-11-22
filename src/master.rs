//! Single-master bootstrapper, schema uniqueness verification, and immutable runtime `MasterPin`
//! defense against out-of-band `is_master` privilege tampering.

use std::sync::{Arc, OnceLock};

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{
    SecretCipher, generate_api_key, generate_signing_secret, safe_prefix, sha256_hex,
};
use crate::entities::api_key;

/// Process-lifetime pinned identity of the sole legitimate Master key.
///
/// Backed by [`OnceLock`] with **no** runtime re-election or setter: once the Master key UUID is
/// pinned at startup (or created empty for custom fixture tests), nothing in the running process
/// can switch mastership to another key row.
#[derive(Clone, Default, Debug)]
pub struct MasterPin {
    pinned_id: Arc<OnceLock<Uuid>>,
}

/// Newly auto-generated Master credentials returned only on first bootstrap of an empty database.
#[derive(Debug)]
pub struct BootstrappedMaster {
    /// Master key UUID.
    pub id: Uuid,
    /// Raw API bearer key (`X-API-Key`).
    pub raw_key: String,
    /// Raw HMAC-SHA256 signing secret.
    pub signing_secret: String,
}

impl MasterPin {
    /// Creates an unpinned `MasterPin` (useful in tests or pre-bootstrap failure simulation).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a `MasterPin` permanently locked to a known Master key UUID.
    #[must_use]
    pub fn pinned(id: Uuid) -> Self {
        let lock = OnceLock::new();
        let _ = lock.set(id);
        Self {
            pinned_id: Arc::new(lock),
        }
    }

    /// Returns the pinned Master key UUID, if set.
    #[must_use]
    pub fn get(&self) -> Option<Uuid> {
        self.pinned_id.get().copied()
    }

    /// Returns `true` iff `key_id` matches the pinned Master identity.
    #[must_use]
    pub fn is_master(&self, key_id: Uuid) -> bool {
        self.get() == Some(key_id)
    }

    /// Enforces `MasterPin` integrity on an authenticated [`api_key::Model`] right after HMAC
    /// verification succeeds.
    ///
    /// If the database row claims `is_master = true` for a UUID different from the pinned Master
    /// (or when no Master is pinned at all), logs a security alert and **silently demotes**
    /// `key.is_master = false` so downstream handlers treat the credential strictly as an ordinary
    /// key without leaking a pre-auth `403` oracle or crashing.
    pub fn authenticate(&self, key: &mut api_key::Model) {
        if key.is_master && !self.is_master(key.id) {
            tracing::error!(
                key_id = %key.id,
                prefix = %key.prefix,
                pinned_master_id = ?self.get(),
                "Security alert: database row has is_master=true for unpinned key; silently demoting to non-master"
            );
            key.is_master = false;
        }
    }
}

/// Verifies `idx_api_keys_master_marker`, checks that at most one row holds `is_master = true`,
/// and bootstraps the Master key on an empty database if absent.
///
/// # Errors
///
/// Fails loudly if `idx_api_keys_master_marker` is missing, if more than one Master exists, or if
/// database/secret-sealing operations fail.
pub async fn verify_and_bootstrap_master(
    db: &DatabaseConnection,
    config: &Config,
    cipher: &SecretCipher,
) -> Result<(MasterPin, Option<BootstrappedMaster>), String> {
    let has_index = crate::db::has_index(db, "api_keys", "idx_api_keys_master_marker")
        .await
        .map_err(|err| format!("Failed to check master_marker index: {err}"))?;
    if !has_index {
        return Err(
            "Startup aborted: required unique index idx_api_keys_master_marker is missing"
                .to_owned(),
        );
    }

    let masters = api_key::Entity::find()
        .filter(api_key::Column::IsMaster.eq(true))
        .all(db)
        .await
        .map_err(|err| format!("Failed to query master keys: {err}"))?;

    if masters.len() > 1 {
        return Err(format!(
            "Startup aborted: found {} rows with is_master=true (expected at most 1)",
            masters.len()
        ));
    }

    if let Some(existing) = masters.into_iter().next() {
        return Ok((MasterPin::pinned(existing.id), None));
    }

    let raw_key = config
        .initial_master_key
        .clone()
        .unwrap_or_else(generate_api_key);
    let signing_secret = config
        .initial_master_signing_secret
        .clone()
        .unwrap_or_else(generate_signing_secret);
    let sealed_secret = cipher
        .seal(&signing_secret)
        .map_err(|err| format!("Failed to seal bootstrapped master signing secret: {err}"))?;

    let now = OffsetDateTime::now_utc();
    let id = Uuid::new_v4();
    let prefix = safe_prefix(&raw_key);
    let key_hash = sha256_hex(raw_key.as_bytes());

    let model = api_key::ActiveModel {
        id: Set(id),
        name: Set("Master Key".to_owned()),
        key_hash: Set(key_hash),
        signing_secret: Set(Some(sealed_secret)),
        prefix: Set(prefix),
        is_master: Set(true),
        parent_key_id: Set(None),
        bound_ips: Set(config.bootstrap_subnet.clone()),
        created_at: Set(now),
        updated_at: Set(now),
    };

    model
        .insert(db)
        .await
        .map_err(|err| format!("Failed to insert bootstrapped master key: {err}"))?;

    let bootstrapped = BootstrappedMaster {
        id,
        raw_key,
        signing_secret,
    };
    Ok((MasterPin::pinned(id), Some(bootstrapped)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(id: Uuid, is_master: bool) -> api_key::Model {
        let now = OffsetDateTime::now_utc();
        api_key::Model {
            id,
            name: "test".to_owned(),
            key_hash: "0".repeat(64),
            signing_secret: None,
            prefix: "swl_test".to_owned(),
            is_master,
            parent_key_id: None,
            bound_ips: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn master_pin_authenticate_preserves_pinned_and_demotes_impostor() {
        let pinned_id = Uuid::new_v4();
        let impostor_id = Uuid::new_v4();
        let pin = MasterPin::pinned(pinned_id);

        let mut legit = sample_key(pinned_id, true);
        pin.authenticate(&mut legit);
        assert!(legit.is_master);
        assert!(pin.is_master(pinned_id));

        let mut rogue = sample_key(impostor_id, true);
        pin.authenticate(&mut rogue);
        assert!(!rogue.is_master, "unpinned master flag must be demoted");
        assert!(!pin.is_master(impostor_id));

        let empty_pin = MasterPin::empty();
        let mut unpinned_rogue = sample_key(pinned_id, true);
        empty_pin.authenticate(&mut unpinned_rogue);
        assert!(!unpinned_rogue.is_master);
    }
}
