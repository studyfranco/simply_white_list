//! The `whitelist_links` table: single-use or limited-use temporary invitation links that allow
//! visitors to register their IPv4 `/32` and IPv6 `/64` into a designated Vault whitelist group.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A generated whitelist invitation link.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "whitelist_links")]
pub struct Model {
    /// Unique identifier for the whitelist link.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Owning API key ID (`None` if the creating key was deleted and links were preserved).
    pub owner_key_id: Option<Uuid>,
    /// Snapshot of the owning key's name for Vault `cause` formatting and historical clarity.
    pub owner_key_name: String,
    /// SHA-256 hex digest of the public URL token.
    #[sea_orm(unique)]
    pub token_hash: String,
    /// First 8 characters of the token for safe display and log correlation.
    pub token_prefix: String,
    /// Public URL token sealed via `SecretCipher` so authorized owners can re-copy the link.
    #[sea_orm(column_type = "Text")]
    pub token_ciphertext: String,
    /// Optional UUID of the target group in `simply_ip_vault`.
    pub vault_group_id: Option<Uuid>,
    /// Name of the target `whitelist` group in `simply_ip_vault`.
    pub vault_group_name: String,
    /// Reason/note attached by the API key creator (included in the Vault IP `cause`).
    #[sea_orm(column_type = "Text")]
    pub cause_note: String,
    /// Welcome message revealed to the visitor once their IP registration succeeds.
    #[sea_orm(column_type = "Text")]
    pub welcome_message: String,
    /// Whether local/private IPs (`RFC1918`, `CGNAT`, `ULA`) are accepted for this link.
    /// Loopback and link-local addresses are always ignored regardless of this flag.
    pub allow_private_ips: bool,
    /// Number of full days a whitelisted IP remains valid in Vault (`0` = infinite; `N >= 1` =
    /// `N` days plus the remaining window until the next daily 05:00 cleanup run).
    pub whitelist_duration_days: i32,
    /// Maximum allowed consumptions (`0` = unlimited when permitted by global ceiling).
    pub max_uses: i32,
    /// Number of successful visitor submissions recorded so far.
    pub used_count: i32,
    /// UTC expiration timestamp of the link itself.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Administrative revocation flag.
    pub is_revoked: bool,
    /// Creation timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last modification timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Relations from `whitelist_links`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning API key.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::OwnerKeyId",
        to = "super::api_key::Column::Id",
        on_update = "NoAction",
        on_delete = "SetNull"
    )]
    ApiKey,
    /// Recorded visitor submissions against this link.
    #[sea_orm(has_many = "super::link_usage::Entity")]
    LinkUsages,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl Related<super::link_usage::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::LinkUsages.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
