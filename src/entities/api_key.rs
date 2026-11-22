//! The `api_keys` table: authentication tokens, master flag, and CIDR network binding.
//!
//! Note: `master_marker` exists in the database schema as a generated column
//! (`GENERATED ALWAYS AS (CASE WHEN is_master THEN 1 ELSE NULL END)`) under a unique index,
//! and is deliberately omitted from `Model` so `SeaORM` never includes it in `INSERT`/`UPDATE`
//! column lists.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// An API key identity used to authenticate administrative and link-creation requests.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "api_keys")]
pub struct Model {
    /// Unique identifier for the API key.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Human-readable label for the key (also included in Vault `cause` attributions).
    pub name: String,
    /// SHA-256 hex digest of the raw API key bearer token.
    #[sea_orm(unique)]
    pub key_hash: String,
    /// Per-key HMAC-SHA256 signing secret, sealed at rest via `SecretCipher`.
    #[sea_orm(column_type = "Text", nullable)]
    pub signing_secret: Option<String>,
    /// Leading characters of the raw key for non-secret identification in logs and UI.
    pub prefix: String,
    /// Whether this key is the sole Master identity. Bootstrap-only; never settable via HTTP.
    pub is_master: bool,
    /// Lineage pointer to the Master key that created this key. Confers no authority.
    pub parent_key_id: Option<Uuid>,
    /// Comma-separated allowed caller IP/CIDR/hostname rules. `None` means unrestricted.
    #[sea_orm(column_type = "Text", nullable)]
    pub bound_ips: Option<String>,
    /// Creation timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last modification timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Relations from `api_keys` to child entities.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Whitelist group permissions granted to this key.
    #[sea_orm(has_many = "super::vault_group_permission::Entity")]
    VaultGroupPermissions,
    /// Whitelist links created by this key.
    #[sea_orm(has_many = "super::whitelist_link::Entity")]
    WhitelistLinks,
    /// Audit log entries attributed to this key.
    #[sea_orm(has_many = "super::audit_log::Entity")]
    AuditLogs,
}

impl Related<super::vault_group_permission::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::VaultGroupPermissions.def()
    }
}

impl Related<super::whitelist_link::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::WhitelistLinks.def()
    }
}

impl Related<super::audit_log::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::AuditLogs.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
