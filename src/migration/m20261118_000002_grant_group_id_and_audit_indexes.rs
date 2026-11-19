//! Additive migration adding nullable `vault_group_id` to `whitelist_grants` (preserving cleanup
//! resilience across Vault group renames) plus secondary indexes on `vault_group_permissions` and
//! `audit_logs`.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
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
                Index::create()
                    .if_not_exists()
                    .name("idx_whitelist_grants_vault_group_id")
                    .table(WhitelistGrants::Table)
                    .col(WhitelistGrants::VaultGroupId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_vault_group_permissions_group_id")
                    .table(VaultGroupPermissions::Table)
                    .col(VaultGroupPermissions::VaultGroupId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_audit_logs_client_ip_timestamp")
                    .table(AuditLogs::Table)
                    .col(AuditLogs::ClientIp)
                    .col((AuditLogs::Timestamp, IndexOrder::Desc))
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_audit_logs_api_key_name")
                    .table(AuditLogs::Table)
                    .col(AuditLogs::ApiKeyName)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_audit_logs_api_key_prefix")
                    .table(AuditLogs::Table)
                    .col(AuditLogs::ApiKeyPrefix)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for index in [
            "idx_audit_logs_api_key_prefix",
            "idx_audit_logs_api_key_name",
            "idx_audit_logs_client_ip_timestamp",
            "idx_vault_group_permissions_group_id",
            "idx_whitelist_grants_vault_group_id",
        ] {
            manager
                .drop_index(Index::drop().name(index).if_exists().to_owned())
                .await?;
        }

        if manager
            .has_column("whitelist_grants", "vault_group_id")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table(WhitelistGrants::Table)
                        .drop_column(WhitelistGrants::VaultGroupId)
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}

#[derive(DeriveIden)]
enum WhitelistGrants {
    Table,
    VaultGroupId,
}

#[derive(DeriveIden)]
enum VaultGroupPermissions {
    Table,
    VaultGroupId,
}

#[derive(DeriveIden)]
enum AuditLogs {
    Table,
    ClientIp,
    ApiKeyName,
    ApiKeyPrefix,
    Timestamp,
}
