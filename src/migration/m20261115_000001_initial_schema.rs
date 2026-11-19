//! Initial schema for `simply_white_list`: `api_keys` (with engine-derived `master_marker`),
//! `vault_group_permissions`, `whitelist_links`, `link_usages`, `whitelist_grants`, `audit_logs`,
//! and indexes.

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::DatabaseBackend;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        create_api_keys(manager).await?;
        create_vault_group_permissions(manager).await?;
        create_whitelist_links(manager).await?;
        create_link_usages(manager).await?;
        create_whitelist_grants(manager).await?;
        create_audit_logs(manager).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuditLogs::Table).if_exists().to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(WhitelistGrants::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(LinkUsages::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(WhitelistLinks::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(VaultGroupPermissions::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_index(
                Index::drop()
                    .name("idx_api_keys_master_marker")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table(ApiKeys::Table).if_exists().to_owned())
            .await?;
        Ok(())
    }
}

async fn create_api_keys(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(ApiKeys::Table)
                .if_not_exists()
                .col(ColumnDef::new(ApiKeys::Id).uuid().not_null().primary_key())
                .col(ColumnDef::new(ApiKeys::Name).string().not_null())
                .col(
                    ColumnDef::new(ApiKeys::KeyHash)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(ApiKeys::SigningSecret).text())
                .col(ColumnDef::new(ApiKeys::Prefix).string().not_null())
                .col(
                    ColumnDef::new(ApiKeys::IsMaster)
                        .boolean()
                        .not_null()
                        .default(false),
                )
                .col(ColumnDef::new(ApiKeys::ParentKeyId).uuid())
                .col(ColumnDef::new(ApiKeys::BoundIps).text())
                .col(
                    ColumnDef::new(ApiKeys::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(ApiKeys::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .to_owned(),
        )
        .await?;

    // Engine-derived single-master constraint: nullable generated column under a unique index.
    // Postgres requires STORED; SQLite requires VIRTUAL; MySQL accepts either.
    let backend = manager.get_database_backend();
    let storage = match backend {
        DatabaseBackend::Postgres => "STORED",
        _ => "VIRTUAL",
    };
    manager
        .alter_table(
            Table::alter()
                .table(ApiKeys::Table)
                .add_column(
                    ColumnDef::new(ApiKeys::MasterMarker).integer().extra(format!(
                        "GENERATED ALWAYS AS (CASE WHEN is_master THEN 1 ELSE NULL END) {storage}"
                    )),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_api_keys_master_marker")
                .table(ApiKeys::Table)
                .col(ApiKeys::MasterMarker)
                .unique()
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_api_keys_prefix")
                .table(ApiKeys::Table)
                .col(ApiKeys::Prefix)
                .to_owned(),
        )
        .await?;

    Ok(())
}

async fn create_vault_group_permissions(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(VaultGroupPermissions::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(VaultGroupPermissions::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(VaultGroupPermissions::ApiKeyId)
                        .uuid()
                        .not_null(),
                )
                .col(ColumnDef::new(VaultGroupPermissions::VaultGroupId).uuid())
                .col(
                    ColumnDef::new(VaultGroupPermissions::VaultGroupName)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(VaultGroupPermissions::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_vault_group_permissions_api_key")
                        .from(
                            VaultGroupPermissions::Table,
                            VaultGroupPermissions::ApiKeyId,
                        )
                        .to(ApiKeys::Table, ApiKeys::Id)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_vault_group_permissions_key_group")
                .table(VaultGroupPermissions::Table)
                .col(VaultGroupPermissions::ApiKeyId)
                .col(VaultGroupPermissions::VaultGroupName)
                .unique()
                .to_owned(),
        )
        .await?;

    Ok(())
}

async fn create_whitelist_links(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(WhitelistLinks::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(WhitelistLinks::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(ColumnDef::new(WhitelistLinks::OwnerKeyId).uuid())
                .col(
                    ColumnDef::new(WhitelistLinks::OwnerKeyName)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::TokenHash)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::TokenPrefix)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::TokenCiphertext)
                        .text()
                        .not_null(),
                )
                .col(ColumnDef::new(WhitelistLinks::VaultGroupId).uuid())
                .col(
                    ColumnDef::new(WhitelistLinks::VaultGroupName)
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(WhitelistLinks::CauseNote).text().not_null())
                .col(
                    ColumnDef::new(WhitelistLinks::WelcomeMessage)
                        .text()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::AllowPrivateIps)
                        .boolean()
                        .not_null()
                        .default(false),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::WhitelistDurationDays)
                        .integer()
                        .not_null()
                        .default(1),
                )
                .col(ColumnDef::new(WhitelistLinks::MaxUses).integer().not_null())
                .col(
                    ColumnDef::new(WhitelistLinks::UsedCount)
                        .integer()
                        .not_null()
                        .default(0),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::ExpiresAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::IsRevoked)
                        .boolean()
                        .not_null()
                        .default(false),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistLinks::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_whitelist_links_owner_key")
                        .from(WhitelistLinks::Table, WhitelistLinks::OwnerKeyId)
                        .to(ApiKeys::Table, ApiKeys::Id)
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .to_owned(),
        )
        .await?;

    create_whitelist_links_indexes(manager).await?;
    Ok(())
}

async fn create_whitelist_links_indexes(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_index(
            Index::create()
                .name("idx_whitelist_links_owner_created")
                .table(WhitelistLinks::Table)
                .col(WhitelistLinks::OwnerKeyId)
                .col((WhitelistLinks::CreatedAt, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_whitelist_links_expires_at")
                .table(WhitelistLinks::Table)
                .col(WhitelistLinks::ExpiresAt)
                .to_owned(),
        )
        .await?;

    Ok(())
}

async fn create_link_usages(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(LinkUsages::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(LinkUsages::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(ColumnDef::new(LinkUsages::LinkId).uuid().not_null())
                .col(ColumnDef::new(LinkUsages::VisitorName).string().not_null())
                .col(ColumnDef::new(LinkUsages::DetectedIpv4).string())
                .col(ColumnDef::new(LinkUsages::DetectedIpv6Cidr).string())
                .col(ColumnDef::new(LinkUsages::AppliedCause).text().not_null())
                .col(ColumnDef::new(LinkUsages::ClientIp).string().not_null())
                .col(
                    ColumnDef::new(LinkUsages::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_link_usages_link")
                        .from(LinkUsages::Table, LinkUsages::LinkId)
                        .to(WhitelistLinks::Table, WhitelistLinks::Id)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_link_usages_link_created")
                .table(LinkUsages::Table)
                .col(LinkUsages::LinkId)
                .col((LinkUsages::CreatedAt, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    Ok(())
}

async fn create_whitelist_grants(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(WhitelistGrants::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(WhitelistGrants::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(WhitelistGrants::TargetAddress)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistGrants::VaultGroupName)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(WhitelistGrants::ExpiresAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .to_owned(),
        )
        .await?;

    create_whitelist_grants_indexes(manager).await?;
    Ok(())
}

async fn create_whitelist_grants_indexes(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_index(
            Index::create()
                .name("idx_whitelist_grants_target_group")
                .table(WhitelistGrants::Table)
                .col(WhitelistGrants::TargetAddress)
                .col(WhitelistGrants::VaultGroupName)
                .unique()
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_whitelist_grants_expires_at")
                .table(WhitelistGrants::Table)
                .col(WhitelistGrants::ExpiresAt)
                .to_owned(),
        )
        .await?;

    Ok(())
}

async fn create_audit_logs(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(AuditLogs::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(AuditLogs::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(ColumnDef::new(AuditLogs::ApiKeyId).uuid())
                .col(ColumnDef::new(AuditLogs::ApiKeyName).string().not_null())
                .col(ColumnDef::new(AuditLogs::ApiKeyPrefix).string().not_null())
                .col(ColumnDef::new(AuditLogs::ClientIp).string().not_null())
                .col(ColumnDef::new(AuditLogs::Action).string().not_null())
                .col(ColumnDef::new(AuditLogs::TargetResource).text())
                .col(ColumnDef::new(AuditLogs::Details).text())
                .col(
                    ColumnDef::new(AuditLogs::Timestamp)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_audit_logs_api_key")
                        .from(AuditLogs::Table, AuditLogs::ApiKeyId)
                        .to(ApiKeys::Table, ApiKeys::Id)
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_audit_logs_timestamp_desc")
                .table(AuditLogs::Table)
                .col((AuditLogs::Timestamp, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_audit_logs_action_timestamp_desc")
                .table(AuditLogs::Table)
                .col(AuditLogs::Action)
                .col((AuditLogs::Timestamp, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_audit_logs_api_key_id_timestamp")
                .table(AuditLogs::Table)
                .col(AuditLogs::ApiKeyId)
                .col((AuditLogs::Timestamp, IndexOrder::Desc))
                .to_owned(),
        )
        .await?;

    Ok(())
}

#[derive(DeriveIden)]
enum ApiKeys {
    Table,
    Id,
    Name,
    KeyHash,
    SigningSecret,
    Prefix,
    IsMaster,
    MasterMarker,
    ParentKeyId,
    BoundIps,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum VaultGroupPermissions {
    Table,
    Id,
    ApiKeyId,
    VaultGroupId,
    VaultGroupName,
    CreatedAt,
}

#[derive(DeriveIden)]
enum WhitelistLinks {
    Table,
    Id,
    OwnerKeyId,
    OwnerKeyName,
    TokenHash,
    TokenPrefix,
    TokenCiphertext,
    VaultGroupId,
    VaultGroupName,
    CauseNote,
    WelcomeMessage,
    AllowPrivateIps,
    WhitelistDurationDays,
    MaxUses,
    UsedCount,
    ExpiresAt,
    IsRevoked,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum LinkUsages {
    Table,
    Id,
    LinkId,
    VisitorName,
    DetectedIpv4,
    DetectedIpv6Cidr,
    AppliedCause,
    ClientIp,
    CreatedAt,
}

#[derive(DeriveIden)]
enum WhitelistGrants {
    Table,
    Id,
    TargetAddress,
    VaultGroupName,
    ExpiresAt,
}

#[derive(DeriveIden)]
enum AuditLogs {
    Table,
    Id,
    ApiKeyId,
    ApiKeyName,
    ApiKeyPrefix,
    ClientIp,
    Action,
    TargetResource,
    Details,
    Timestamp,
}
