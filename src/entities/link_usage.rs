//! The `link_usages` table: immutable record of each visitor submission on a whitelist link.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A single recorded consumption of a whitelist link.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "link_usages")]
pub struct Model {
    /// Unique identifier for this usage event.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Foreign key to the parent `whitelist_links` row.
    pub link_id: Uuid,
    /// Sanitized name submitted by the visitor ("What is your name?").
    pub visitor_name: String,
    /// Detected and pushed IPv4 address (host IP), if available.
    pub detected_ipv4: Option<String>,
    /// Detected and pushed IPv6 prefix normalized to `/64`, if available.
    pub detected_ipv6_cidr: Option<String>,
    /// Full composed `cause` string sent to `simply_ip_vault`.
    #[sea_orm(column_type = "Text")]
    pub applied_cause: String,
    /// Direct HTTP submitter IP resolved by the backend.
    pub client_ip: String,
    /// Submission timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Relations from `link_usages`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent whitelist link.
    #[sea_orm(
        belongs_to = "super::whitelist_link::Entity",
        from = "Column::LinkId",
        to = "super::whitelist_link::Column::Id",
        on_update = "NoAction",
        on_delete = "Cascade"
    )]
    WhitelistLink,
}

impl Related<super::whitelist_link::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::WhitelistLink.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
