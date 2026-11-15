//! Single-master bootstrapper, schema uniqueness verification, and runtime `MasterPin`
//! defense against out-of-band `is_master` privilege tampering.

use std::sync::Arc;

use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use sea_orm_migration::SchemaManager;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{
    SecretCipher, generate_api_key, generate_signing_secret, safe_prefix, sha256_hex,
};
use crate::entities::api_key;

/// Process-lifetime pinned identity of the sole legitimate Master key.
#[derive(Clone, Default)]
pub struct MasterPin {
    pinned_id: Arc<RwLock<Option<Uuid>>>,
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
    /// Creates an empty `MasterPin` (for tests constructing custom fixtures).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a `MasterPin` locked to a known Master key UUID.
    #[must_use]
    pub fn pinned(id: Uuid) -> Self {
        Self {
            pinned_id: Arc::new(RwLock::new(Some(id))),
        }
    }

    /// Returns the currently pinned Master key UUID, if any.
    pub async fn get(&self) -> Option<Uuid> {
        *self.pinned_id.read().await
    }

    /// Records the sole pinned Master key UUID.
    pub async fn set(&self, id: Uuid) {
        *self.pinned_id.write().await = Some(id);
    }

    /// Verifies that a database key row does not claim `is_master = true` while belonging to a
    /// different row ID than the pinned Master key.
    ///
    /// # Errors
    ///
    /// Returns an error message if a rogue `is_master` row is detected.
    pub async fn verify_caller(&self, key: &api_key::Model) -> Result<(), &'static str> {
        if !key.is_master {
            return Ok(());
        }
        let pinned = *self.pinned_id.read().await;
        if pinned == Some(key.id) {
            Ok(())
        } else {
            Err("Caller master flag failed runtime MasterPin integrity verification")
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
    let schema_manager = SchemaManager::new(db);
    let has_index = schema_manager
        .has_index("api_keys", "idx_api_keys_master_marker")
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
    let sealed_secret = cipher.seal(&signing_secret)?;

    let now = Utc::now();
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
