//! Additive migration adding nullable `vault_group_id` to `whitelist_grants` (preserving cleanup
//! resilience across Vault group renames) plus secondary indexes on `vault_group_permissions` and
//! `audit_logs`.

use sea_orm::sea_query::{self, ColumnDef, Iden, Index, IndexOrder, Table};
use sea_orm::{ConnectionTrait, DbErr};

use super::runner::SchemaRunner;

pub(super) async fn up(manager: &SchemaRunner<'_, impl ConnectionTrait>) -> Result<(), DbErr> {
    if !manager
        .has_column("whitelist_grants", "vault_group_id")
        .await?
    {
        manager
            .alter_table(
                Table::alter()
                    .table(WhitelistGrants::Table)
                    .add_column(ColumnDef::new(WhitelistGrants::VaultGroupId).uuid().null())
                    .to_owned(),
            )
            .await?;
    }

    manager
        .create_index(
            WhitelistGrants::Table,
            "idx_whitelist_grants_vault_group_id",
            Index::create()
                .col(WhitelistGrants::VaultGroupId)
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            VaultGroupPermissions::Table,
            "idx_vault_group_permissions_group_id",
            Index::create()
                .col(VaultGroupPermissions::VaultGroupId)
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            AuditLogs::Table,
            "idx_audit_logs_client_ip_timestamp",
            Index::create()
                .col(AuditLogs::ClientIp)
                .col((AuditLogs::Timestamp, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            AuditLogs::Table,
            "idx_audit_logs_api_key_name",
            Index::create().col(AuditLogs::ApiKeyName).to_owned(),
        )
        .await?;

    manager
        .create_index(
            AuditLogs::Table,
            "idx_audit_logs_api_key_prefix",
            Index::create().col(AuditLogs::ApiKeyPrefix).to_owned(),
        )
        .await?;

    Ok(())
}

#[derive(Iden)]
enum WhitelistGrants {
    Table,
    VaultGroupId,
}

#[derive(Iden)]
enum VaultGroupPermissions {
    Table,
    VaultGroupId,
}

#[derive(Iden)]
enum AuditLogs {
    Table,
    ClientIp,
    ApiKeyName,
    ApiKeyPrefix,
    Timestamp,
}
