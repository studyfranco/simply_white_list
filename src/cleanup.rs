//! Daily scheduled expiration cleanup for `simply_ip_vault` whitelist entries and periodic
//! bounded purging of aged `audit_logs` rows.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration as StdDuration;

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, SqliteTransactionMode, TransactionOptions,
    TransactionTrait,
};
use serde::Serialize;
use time::{Duration, OffsetDateTime, Time, UtcOffset};
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::entities::{audit_log, whitelist_grant};
use crate::error::{AppError, is_transient_lock_error};
use crate::state::AppState;

const AUDIT_PURGE_BATCH_SIZE: u64 = 500;
const LOCK_RETRY_ATTEMPTS: usize = 3;

/// Summary returned after running a whitelist expiration cleanup sweep.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CleanupReport {
    /// Number of due expiration rows inspected.
    pub checked: usize,
    /// Entries removed from `simply_ip_vault` (or confirmed absent) and pruned from DB.
    pub removed_from_vault: usize,
    /// Entries whose Vault deletion failed transiently (retained in DB for retry on next sweep).
    pub failed: usize,
    /// Number of aged `audit_logs` rows pruned according to `AUDIT_LOG_RETENTION_DAYS`.
    pub purged_audit_logs: u64,
}

/// Computes the exact UTC expiration instant for a whitelist grant created at `submitted_at`:
/// - `duration_days <= 0`: returns `None` (infinite whitelist).
/// - `duration_days >= 1`: adds `duration_days` calendar days and rounds up to the next daily
///   `cleanup_hour:cleanup_minute:00` UTC wall-clock instant.
#[must_use]
pub fn compute_whitelist_expiry(
    submitted_at: OffsetDateTime,
    duration_days: i32,
    cleanup_hour: u32,
    cleanup_minute: u32,
) -> Option<OffsetDateTime> {
    if duration_days <= 0 {
        return None;
    }

    let min_valid_until = submitted_at.saturating_add(Duration::days(i64::from(duration_days)));
    Some(next_wall_clock_at_or_after(
        min_valid_until,
        cleanup_hour,
        cleanup_minute,
        false,
    ))
}

/// Computes the next scheduled UTC wakeup instant for `cleanup_hour:cleanup_minute:00` strictly
/// after `after`.
#[must_use]
pub fn next_daily_cleanup_utc(
    after: OffsetDateTime,
    cleanup_hour: u32,
    cleanup_minute: u32,
) -> OffsetDateTime {
    next_wall_clock_at_or_after(after, cleanup_hour, cleanup_minute, true)
}

fn next_wall_clock_at_or_after(
    anchor: OffsetDateTime,
    hour: u32,
    minute: u32,
    strictly_after: bool,
) -> OffsetDateTime {
    let today = anchor.to_offset(UtcOffset::UTC).date();
    let target = Time::from_hms(
        u8::try_from(hour.min(23)).unwrap_or(23),
        u8::try_from(minute.min(59)).unwrap_or(59),
        0,
    )
    .unwrap_or(Time::MIDNIGHT);
    let today_candidate = today.with_time(target).assume_utc();

    let needs_next_day = if strictly_after {
        today_candidate <= anchor
    } else {
        today_candidate < anchor
    };

    if needs_next_day {
        today_candidate.saturating_add(Duration::days(1))
    } else {
        today_candidate
    }
}

async fn find_grant_pair<C: ConnectionTrait>(
    conn: &C,
    target_address: &str,
    vault_group_id: Option<Uuid>,
    vault_group_name: &str,
) -> Result<Option<whitelist_grant::Model>, DbErr> {
    if let Some(gid) = vault_group_id
        && let Some(found) = whitelist_grant::Entity::find()
            .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
            .filter(whitelist_grant::Column::VaultGroupId.eq(gid))
            .one(conn)
            .await?
    {
        return Ok(Some(found));
    }

    let mut by_name = whitelist_grant::Entity::find()
        .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
        .filter(whitelist_grant::Column::VaultGroupName.eq(vault_group_name));
    if let Some(gid) = vault_group_id {
        by_name = by_name.filter(
            sea_orm::Condition::any()
                .add(whitelist_grant::Column::VaultGroupId.is_null())
                .add(whitelist_grant::Column::VaultGroupId.eq(gid)),
        );
    }
    by_name.one(conn).await
}

/// Synchronizes a compact expiration row on an active connection/transaction (`Immediate`-safe).
///
/// # Errors
///
/// Returns [`DbErr`] on query/update failure.
pub async fn sync_grant_expiration_with_conn<C: ConnectionTrait>(
    conn: &C,
    target_address: &str,
    vault_group_id: Option<Uuid>,
    vault_group_name: &str,
    expires_at: Option<OffsetDateTime>,
) -> Result<(), DbErr> {
    let Some(new_exp) = expires_at else {
        if let Some(gid) = vault_group_id {
            whitelist_grant::Entity::delete_many()
                .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
                .filter(whitelist_grant::Column::VaultGroupId.eq(gid))
                .exec(conn)
                .await?;
            whitelist_grant::Entity::delete_many()
                .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
                .filter(whitelist_grant::Column::VaultGroupName.eq(vault_group_name))
                .filter(whitelist_grant::Column::VaultGroupId.is_null())
                .exec(conn)
                .await?;
        } else {
            whitelist_grant::Entity::delete_many()
                .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
                .filter(whitelist_grant::Column::VaultGroupName.eq(vault_group_name))
                .exec(conn)
                .await?;
        }
        return Ok(());
    };

    if let Some(existing) =
        find_grant_pair(conn, target_address, vault_group_id, vault_group_name).await?
    {
        let needs_update = new_exp > existing.expires_at
            || (existing.vault_group_id != vault_group_id && vault_group_id.is_some())
            || existing.vault_group_name != vault_group_name;
        if needs_update {
            let max_exp = existing.expires_at.max(new_exp);
            let mut active: whitelist_grant::ActiveModel = existing.into();
            active.expires_at = Set(max_exp);
            if vault_group_id.is_some() {
                active.vault_group_id = Set(vault_group_id);
            }
            active.vault_group_name = Set(vault_group_name.to_owned());
            active.update(conn).await?;
        }
        return Ok(());
    }

    let model = whitelist_grant::ActiveModel {
        id: Set(Uuid::new_v4()),
        target_address: Set(target_address.to_owned()),
        vault_group_id: Set(vault_group_id),
        vault_group_name: Set(vault_group_name.to_owned()),
        expires_at: Set(new_exp),
    };
    match model.insert(conn).await {
        Ok(_) => Ok(()),
        Err(insert_err) => {
            if let Some(existing) =
                find_grant_pair(conn, target_address, vault_group_id, vault_group_name).await?
            {
                if new_exp > existing.expires_at {
                    let mut active: whitelist_grant::ActiveModel = existing.into();
                    active.expires_at = Set(new_exp);
                    if vault_group_id.is_some() {
                        active.vault_group_id = Set(vault_group_id);
                    }
                    active.update(conn).await?;
                }
                Ok(())
            } else {
                Err(insert_err)
            }
        }
    }
}

/// Synchronizes a compact expiration row inside an `Immediate` SQLite transaction with bounded
/// retry on transient lock contention (`SQLITE_BUSY`/`SQLITE_LOCKED`).
///
/// # Errors
///
/// Returns `AppError::Database` (`503` on transient lock exhaustion, `500` otherwise).
pub async fn sync_grant_expiration(
    db: &DatabaseConnection,
    target_address: &str,
    vault_group_id: Option<Uuid>,
    vault_group_name: &str,
    expires_at: Option<OffsetDateTime>,
) -> Result<(), AppError> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let result: Result<(), DbErr> = async {
            let txn = db
                .begin_with_options(TransactionOptions {
                    sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                    ..Default::default()
                })
                .await?;
            sync_grant_expiration_with_conn(
                &txn,
                target_address,
                vault_group_id,
                vault_group_name,
                expires_at,
            )
            .await?;
            txn.commit().await
        }
        .await;

        match result {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_lock_error(&err) && attempt < LOCK_RETRY_ATTEMPTS => {
                tokio::time::sleep(StdDuration::from_millis(
                    50 * u64::try_from(attempt).unwrap_or(1),
                ))
                .await;
            }
            Err(err) => return Err(AppError::Database(err)),
        }
    }
}

/// Purges aged `audit_logs` rows older than `retention_days` in bounded index-driven chunks so
/// SQLite WAL writers are never blocked by huge single-transaction table scans.
///
/// Returns total deleted rows (`0` if `retention_days <= 0`).
///
/// # Errors
///
/// Returns [`DbErr`] if querying or deleting aged logs fails.
pub async fn purge_expired_audit_logs(
    db: &DatabaseConnection,
    retention_days: i64,
) -> Result<u64, DbErr> {
    if retention_days <= 0 {
        return Ok(0);
    }

    let Some(cutoff) = retention_days
        .checked_mul(86_400)
        .and_then(|seconds| OffsetDateTime::now_utc().checked_sub(Duration::seconds(seconds)))
        .filter(|cutoff| cutoff.year() >= 0)
    else {
        return Ok(0);
    };
    let mut total_deleted = 0u64;

    loop {
        let batch_ids: Vec<Uuid> = audit_log::Entity::find()
            .filter(audit_log::Column::Timestamp.lt(cutoff))
            .order_by_asc(audit_log::Column::Timestamp)
            .limit(AUDIT_PURGE_BATCH_SIZE)
            .all(db)
            .await?
            .into_iter()
            .map(|row| row.id)
            .collect();

        if batch_ids.is_empty() {
            break;
        }

        let batch_len = u64::try_from(batch_ids.len()).unwrap_or(AUDIT_PURGE_BATCH_SIZE);
        let txn = db
            .begin_with_options(TransactionOptions {
                sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await?;
        let res = audit_log::Entity::delete_many()
            .filter(audit_log::Column::Id.is_in(batch_ids))
            .exec(&txn)
            .await?;
        txn.commit().await?;

        total_deleted = total_deleted.saturating_add(res.rows_affected);
        if batch_len < AUDIT_PURGE_BATCH_SIZE {
            break;
        }
        tokio::task::yield_now().await;
    }

    Ok(total_deleted)
}

/// Sweeps all pending `(target_address, vault_group_id, vault_group_name, expires_at)` rows whose
/// `expires_at <= now`, deleting expired entries from `simply_ip_vault` (by `group_id` when
/// available so renamed groups still clean up cleanly), pruning completed rows from
/// `whitelist_grants`, and pruning aged `audit_logs`.
///
/// # Errors
///
/// Returns `AppError::Database` if listing/pruning queries fail. Transient Vault errors increment
/// `report.failed` without halting remaining due entries.
pub async fn run_cleanup_sweep(
    state: &AppState,
    now: OffsetDateTime,
) -> Result<CleanupReport, AppError> {
    let due_grants = whitelist_grant::Entity::find()
        .filter(whitelist_grant::Column::ExpiresAt.lte(now))
        .all(&state.db)
        .await?;

    let mut report = CleanupReport {
        checked: due_grants.len(),
        ..CleanupReport::default()
    };

    for grant in due_grants {
        match state
            .vault_client
            .delete_whitelist_ip(
                &grant.target_address,
                grant.vault_group_id,
                &grant.vault_group_name,
                state.config.vault_delete_hard,
            )
            .await
        {
            Ok(deleted_in_vault) => {
                whitelist_grant::Entity::delete_by_id(grant.id)
                    .exec(&state.db)
                    .await?;
                report.removed_from_vault += 1;

                let status_note = if deleted_in_vault {
                    "deleted in Vault"
                } else {
                    "already absent in Vault"
                };
                let _ = create_audit_log(
                    &state.db,
                    AuditActor {
                        api_key_id: None,
                        api_key_name: "system-cron".to_owned(),
                        api_key_prefix: "cron-05h".to_owned(),
                    },
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    "GRANT_EXPIRED_CLEANUP",
                    Some(format!("whitelist_grant:{}", grant.id)),
                    Some(format!(
                        "{} in {} ({status_note})",
                        grant.target_address, grant.vault_group_name
                    )),
                )
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    grant_id = %grant.id,
                    target = %grant.target_address,
                    group_id = ?grant.vault_group_id,
                    group = %grant.vault_group_name,
                    error = %err,
                    "Expired whitelist entry Vault cleanup failed; row kept for next sweep retry"
                );
                report.failed += 1;
            }
        }
    }

    report.purged_audit_logs =
        purge_expired_audit_logs(&state.db, state.config.audit_log_retention_days).await?;

    Ok(report)
}

/// Spawns the background daily cleanup scheduler running at
/// `WHITELIST_CLEANUP_HOUR:WHITELIST_CLEANUP_MINUTE` (plus a startup catch-up sweep for any
/// overdue entries missed while the container was stopped).
#[must_use]
pub fn spawn_cleanup_worker(
    state: AppState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if state.vault_client.is_configured() {
            match run_cleanup_sweep(&state, OffsetDateTime::now_utc()).await {
                Ok(rep) if rep.checked > 0 || rep.purged_audit_logs > 0 => {
                    tracing::info!(
                        ?rep,
                        "Startup whitelist expiration catch-up sweep completed"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(error = %err, "Startup catch-up sweep failed"),
            }
        } else if state.config.audit_log_retention_days > 0
            && let Err(err) =
                purge_expired_audit_logs(&state.db, state.config.audit_log_retention_days).await
        {
            tracing::warn!(error = %err, "Startup audit log retention sweep failed");
        }

        loop {
            let now = OffsetDateTime::now_utc();
            let next_run = next_daily_cleanup_utc(
                now,
                state.config.whitelist_cleanup_hour,
                state.config.whitelist_cleanup_minute,
            );
            let wait_secs = (next_run - now).whole_seconds().max(1);
            let wait_dur = StdDuration::from_secs(u64::try_from(wait_secs).unwrap_or(60));

            let scheduled = next_run
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| next_run.to_string());

            tracing::info!(
                next_cleanup_utc = %scheduled,
                wait_seconds = wait_secs,
                "Scheduled next daily whitelist expiration cleanup"
            );

            tokio::select! {
                () = tokio::time::sleep(wait_dur) => {
                    if state.vault_client.is_configured() {
                        match run_cleanup_sweep(&state, OffsetDateTime::now_utc()).await {
                            Ok(rep) => tracing::info!(?rep, "Daily whitelist cleanup sweep finished"),
                            Err(err) => tracing::error!(error = %err, "Daily whitelist cleanup sweep error"),
                        }
                    } else {
                        match purge_expired_audit_logs(&state.db, state.config.audit_log_retention_days).await {
                            Ok(purged) => tracing::info!(purged, "Daily audit log retention sweep finished"),
                            Err(err) => tracing::error!(error = %err, "Daily audit log retention sweep failed"),
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    tracing::info!("Whitelist cleanup worker shutting down cleanly.");
                    break;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::connect_and_migrate;
    use sea_orm::PaginatorTrait;

    #[test]
    fn compute_expiry_rounds_up_to_daily_cleanup_hour() {
        let submitted = time::macros::datetime!(2026-11-15 14:00 UTC);
        assert!(compute_whitelist_expiry(submitted, 0, 5, 0).is_none());

        let exp = compute_whitelist_expiry(submitted, 1, 5, 0).expect("finite");
        assert!(exp >= submitted + Duration::days(1));
        assert_eq!(exp, time::macros::datetime!(2026-11-17 05:00 UTC));
        assert_eq!(
            next_daily_cleanup_utc(exp, 5, 0),
            time::macros::datetime!(2026-11-18 05:00 UTC)
        );
    }

    #[tokio::test]
    async fn sync_grant_expiration_coalesces_extends_and_clears_on_infinite() {
        let db = connect_and_migrate("sqlite::memory:")
            .await
            .expect("sqlite memory");
        let gid = Uuid::new_v4();

        sync_grant_expiration(&db, "93.184.216.1/32", Some(gid), "vpn", None)
            .await
            .expect("infinite noop");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            0
        );

        let t1 = OffsetDateTime::now_utc() + Duration::days(1);
        let t2 = OffsetDateTime::now_utc() + Duration::days(3);
        let t0 = OffsetDateTime::now_utc() + Duration::hours(6);

        sync_grant_expiration(&db, "93.184.216.1/32", Some(gid), "vpn", Some(t1))
            .await
            .expect("insert t1");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            1
        );

        // Shorter renewal must not shorten existing expiry
        sync_grant_expiration(&db, "93.184.216.1/32", Some(gid), "vpn", Some(t0))
            .await
            .expect("keep t1");
        let row = find_grant_pair(&db, "93.184.216.1/32", Some(gid), "vpn")
            .await
            .expect("query")
            .expect("row");
        assert_eq!(row.expires_at, t1);
        assert_eq!(row.vault_group_id, Some(gid));

        // Longer renewal after upstream group rename preserves group_id match without duplicating
        sync_grant_expiration(&db, "93.184.216.1/32", Some(gid), "vpn_renamed", Some(t2))
            .await
            .expect("extend t2");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            1
        );
        let row = find_grant_pair(&db, "93.184.216.1/32", Some(gid), "vpn_renamed")
            .await
            .expect("query")
            .expect("row");
        assert_eq!(row.expires_at, t2);
        assert_eq!(row.vault_group_name, "vpn_renamed");

        // Infinite upgrade removes that row from cleanup queue cleanly
        sync_grant_expiration(&db, "93.184.216.1/32", Some(gid), "vpn_renamed", None)
            .await
            .expect("upgrade infinite");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            0
        );
    }

    #[tokio::test]
    async fn purge_expired_audit_logs_removes_only_aged_entries() {
        let db = connect_and_migrate("sqlite::memory:")
            .await
            .expect("sqlite memory");
        let old_ts = OffsetDateTime::now_utc() - Duration::days(400);
        let fresh_ts = OffsetDateTime::now_utc() - Duration::days(10);

        for (i, ts) in [(1, old_ts), (2, old_ts), (3, fresh_ts)] {
            audit_log::ActiveModel {
                id: Set(Uuid::new_v4()),
                api_key_id: Set(None),
                api_key_name: Set(format!("k{i}")),
                api_key_prefix: Set("swl_test".to_owned()),
                client_ip: Set("93.184.216.1".to_owned()),
                action: Set("TEST".to_owned()),
                target_resource: Set(None),
                details: Set(None),
                timestamp: Set(ts),
            }
            .insert(&db)
            .await
            .expect("insert");
        }

        let purged = purge_expired_audit_logs(&db, 365).await.expect("purge");
        assert_eq!(purged, 2);
        assert_eq!(
            audit_log::Entity::find()
                .count(&db)
                .await
                .expect("remaining"),
            1
        );
    }
}
