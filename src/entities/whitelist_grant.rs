//! The `whitelist_grants` table: minimal expiration queue storing only `(target_address,
//! vault_group_id, vault_group_name, expires_at)` tuples that still require scheduled deletion
//! from `simply_ip_vault`.
//!
//! Infinite grants (`duration_days == 0`) are never stored here, overlapping finite renewals update
//! `expires_at` in place, infinite renewals delete any pending tuple, and entries are deleted from
//! this table as soon as Vault removal succeeds.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A finite Vault whitelist entry scheduled for daily automatic deletion.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "whitelist_grants")]
pub struct Model {
    /// Unique identifier for REST revocation targeting.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Normalized CIDR pushed to Vault (`x.x.x.x/32` or `xxxx::/64`).
    pub target_address: String,
    /// Optional Vault group UUID (used on deletion so group renames never orphan grants).
    pub vault_group_id: Option<Uuid>,
    /// Target Vault `whitelist` group name (stored for display and fallback lookup).
    pub vault_group_name: String,
    /// Scheduled UTC expiration timestamp (`05:00` UTC daily cleanup cutoff).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Relations from `whitelist_grants` (intentionally standalone so deletions never cascade-break
/// cleanup and row footprint stays minimal).
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
