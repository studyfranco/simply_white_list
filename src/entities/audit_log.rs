//! The `audit_logs` table: audit trail for administrative mutations and public link usages.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A single audit trail entry.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "audit_logs")]
pub struct Model {
    /// Unique audit log entry ID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Acting API key ID (`None` for unauthenticated visitor submissions or deleted keys).
    pub api_key_id: Option<Uuid>,
    /// Snapshot of the acting API key name (or `"public-visitor"` for link submissions).
    pub api_key_name: String,
    /// Snapshot of the acting API key prefix (or the link's token prefix).
    pub api_key_prefix: String,
    /// Caller IP address resolved via `TRUSTED_PROXIES`.
    pub client_ip: String,
    /// Action identifier, e.g. `KEY_CREATE`, `LINK_CREATE`, `LINK_USED`.
    pub action: String,
    /// Affected resource summary, e.g. `whitelist_link:<id>`.
    #[sea_orm(column_type = "Text", nullable)]
    pub target_resource: Option<String>,
    /// Human-readable details about the operation.
    #[sea_orm(column_type = "Text", nullable)]
    pub details: Option<String>,
    /// Event timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
}

/// Relations from `audit_logs`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Acting API key, if present.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::ApiKeyId",
        to = "super::api_key::Column::Id",
        on_update = "NoAction",
        on_delete = "SetNull"
    )]
    ApiKey,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
