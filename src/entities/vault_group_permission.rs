//! The `vault_group_permissions` table: binds a Daughter API key to specific `simply_ip_vault`
//! `whitelist` groups that it is permitted to target when creating whitelist links.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A single Vault whitelist group grant attached to an API key.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "vault_group_permissions")]
pub struct Model {
    /// Unique identifier for this permission binding.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// The API key receiving this Vault group grant.
    pub api_key_id: Uuid,
    /// Optional UUID of the group in the linked `simply_ip_vault`.
    pub vault_group_id: Option<Uuid>,
    /// Name of the Vault whitelist group (e.g. `vpn_friends`).
    pub vault_group_name: String,
    /// Timestamp when the permission was granted (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Relations from `vault_group_permissions`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning API key.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::ApiKeyId",
        to = "super::api_key::Column::Id",
        on_update = "NoAction",
        on_delete = "Cascade"
    )]
    ApiKey,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
