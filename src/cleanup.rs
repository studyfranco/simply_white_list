//! Daily scheduled expiration cleanup for `simply_ip_vault` whitelist entries.
//!
//! To minimize database storage overhead, `whitelist_grants` stores strictly
//! `(id, target_address, vault_group_name, expires_at)` tuples for finite grants pending
//! deletion. Infinite whitelists (`duration_days == 0`) are never stored (and clear any prior
//! finite timer for the same `(ip, group)`), while expired or manually revoked entries are deleted
//! from the table immediately once removed from Vault.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use serde::Serialize;
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::entities::whitelist_grant;
use crate::error::AppError;
use crate::state::AppState;

/// Summary returned after running a whitelist expiration cleanup sweep.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CleanupReport {
    /// Number of due expiration rows inspected.
    pub checked: usize,
    /// Entries removed from `simply_ip_vault` (or confirmed absent) and pruned from DB.
    pub removed_from_vault: usize,
    /// Entries whose Vault deletion failed transiently (retained in DB for retry on next sweep).
    pub failed: usize,
}

/// Computes the exact UTC expiration instant for a whitelist grant created at `submitted_at`:
/// - `duration_days <= 0`: returns `None` (infinite whitelist).
/// - `duration_days >= 1`: adds `duration_days` calendar days and rounds up to the next daily
///   `cleanup_hour:cleanup_minute:00` local wall-clock instant.
#[must_use]
pub fn compute_whitelist_expiry(
    submitted_at: DateTime<Utc>,
    duration_days: i32,
    cleanup_hour: u32,
    cleanup_minute: u32,
) -> Option<DateTime<Utc>> {
    if duration_days <= 0 {
        return None;
    }

    let min_valid_until = submitted_at + Duration::days(i64::from(duration_days));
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
    after: DateTime<Utc>,
    cleanup_hour: u32,
    cleanup_minute: u32,
) -> DateTime<Utc> {
    next_wall_clock_at_or_after(after, cleanup_hour, cleanup_minute, true)
}

fn next_wall_clock_at_or_after(
    anchor: DateTime<Utc>,
    hour: u32,
    minute: u32,
    strictly_after: bool,
) -> DateTime<Utc> {
    let local_anchor = anchor.with_timezone(&Local);
    let target_time =
        NaiveTime::from_hms_opt(hour.min(23), minute.min(59), 0).unwrap_or(NaiveTime::MIN);

    let today = local_anchor.date_naive();
    let today_candidate = resolve_local_datetime(today, target_time);

    let needs_next_day = if strictly_after {
        today_candidate <= anchor
    } else {
        today_candidate < anchor
    };

    if needs_next_day {
        let tomorrow = today.succ_opt().unwrap_or(today);
        resolve_local_datetime(tomorrow, target_time)
    } else {
        today_candidate
    }
}

fn resolve_local_datetime(date: NaiveDate, time: NaiveTime) -> DateTime<Utc> {
    let naive = NaiveDateTime::new(date, time);
    Local
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| Local.from_local_datetime(&naive).latest())
        .map_or_else(
            || DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc),
            |dt| dt.with_timezone(&Utc),
        )
}

async fn find_pair(
    db: &DatabaseConnection,
    target_address: &str,
    vault_group_name: &str,
) -> Result<Option<whitelist_grant::Model>, sea_orm::DbErr> {
    whitelist_grant::Entity::find()
        .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
        .filter(whitelist_grant::Column::VaultGroupName.eq(vault_group_name))
        .one(db)
        .await
}

/// Synchronizes the compact `(target_address, vault_group_name, expires_at)` cleanup schedule:
/// - `expires_at == None` (infinite): removes any pending scheduled deletion for `(ip, group)` so
///   the permanent grant is never pruned by future sweeps, storing zero rows for permanent IPs.
/// - `expires_at == Some(exp)`: inserts `(ip, group, exp)` or extends an existing `expires_at` if
///   `exp` is later (never shortening a longer active grant).
///
/// # Errors
///
/// Returns `AppError::Database` on unrecoverable SQL errors.
pub async fn sync_grant_expiration(
    db: &DatabaseConnection,
    target_address: &str,
    vault_group_name: &str,
    expires_at: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    let Some(new_exp) = expires_at else {
        whitelist_grant::Entity::delete_many()
            .filter(whitelist_grant::Column::TargetAddress.eq(target_address))
            .filter(whitelist_grant::Column::VaultGroupName.eq(vault_group_name))
            .exec(db)
            .await?;
        return Ok(());
    };

    if let Some(existing) = find_pair(db, target_address, vault_group_name).await? {
        if new_exp > existing.expires_at {
            let mut active: whitelist_grant::ActiveModel = existing.into();
            active.expires_at = Set(new_exp);
            active.update(db).await?;
        }
        return Ok(());
    }

    let model = whitelist_grant::ActiveModel {
        id: Set(Uuid::new_v4()),
        target_address: Set(target_address.to_owned()),
        vault_group_name: Set(vault_group_name.to_owned()),
        expires_at: Set(new_exp),
    };
    match model.insert(db).await {
        Ok(_) => Ok(()),
        Err(insert_err) => {
            if let Some(existing) = find_pair(db, target_address, vault_group_name).await? {
                if new_exp > existing.expires_at {
                    let mut active: whitelist_grant::ActiveModel = existing.into();
                    active.expires_at = Set(new_exp);
                    active.update(db).await?;
                }
                Ok(())
            } else {
                Err(AppError::Database(insert_err))
            }
        }
    }
}

/// Sweeps all pending `(target_address, vault_group_name, expires_at)` rows whose
/// `expires_at <= now`, deleting expired entries from `simply_ip_vault` and immediately pruning
/// completed rows from `whitelist_grants`. Failed Vault deletions remain in DB for retry on the
/// next run.
///
/// # Errors
///
/// Returns `AppError::Database` if listing/pruning queries fail. Transient Vault errors increment
/// `report.failed` without halting remaining due entries.
pub async fn run_cleanup_sweep(
    state: &AppState,
    now: DateTime<Utc>,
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
                    group = %grant.vault_group_name,
                    error = %err,
                    "Expired whitelist entry Vault cleanup failed; row kept for next sweep retry"
                );
                report.failed += 1;
            }
        }
    }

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
            match run_cleanup_sweep(&state, Utc::now()).await {
                Ok(rep) if rep.checked > 0 => {
                    tracing::info!(
                        ?rep,
                        "Startup whitelist expiration catch-up sweep completed"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(error = %err, "Startup catch-up sweep failed"),
            }
        }

        loop {
            let now = Utc::now();
            let next_run = next_daily_cleanup_utc(
                now,
                state.config.whitelist_cleanup_hour,
                state.config.whitelist_cleanup_minute,
            );
            let wait_secs = (next_run - now).num_seconds().max(1);
            let wait_dur = StdDuration::from_secs(u64::try_from(wait_secs).unwrap_or(60));

            tracing::info!(
                next_cleanup_utc = %next_run,
                wait_seconds = wait_secs,
                "Scheduled next daily whitelist expiration cleanup"
            );

            tokio::select! {
                () = tokio::time::sleep(wait_dur) => {
                    if state.vault_client.is_configured() {
                        match run_cleanup_sweep(&state, Utc::now()).await {
                            Ok(rep) => tracing::info!(?rep, "Daily whitelist cleanup sweep finished"),
                            Err(err) => tracing::error!(error = %err, "Daily whitelist cleanup sweep error"),
                        }
                    } else {
                        tracing::debug!("Skipping scheduled whitelist cleanup: Vault is not configured");
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("Shutting down daily whitelist cleanup scheduler");
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use chrono::Timelike;
    use sea_orm::PaginatorTrait;

    use crate::db::connect_and_migrate;

    use super::*;

    #[test]
    fn finite_duration_adds_days_plus_time_until_daily_cutoff() {
        let utc_noon = DateTime::parse_from_rfc3339("2026-11-15T12:00:00Z")
            .expect("valid")
            .with_timezone(&Utc);
        let exp = compute_whitelist_expiry(utc_noon, 1, 5, 0).expect("finite");
        let min_24h = utc_noon + Duration::days(1);
        assert!(exp >= min_24h);
        assert!(exp <= min_24h + Duration::hours(24));

        let local_exp = exp.with_timezone(&Local);
        assert_eq!(local_exp.hour(), 5);
        assert_eq!(local_exp.minute(), 0);
        assert_eq!(local_exp.second(), 0);
    }

    #[test]
    fn zero_duration_produces_infinite_none() {
        let now = Utc::now();
        assert!(compute_whitelist_expiry(now, 0, 5, 0).is_none());
    }

    #[tokio::test]
    async fn sync_grant_expiration_stores_only_finite_and_upgrades_to_max_or_clears() {
        let db = connect_and_migrate("sqlite::memory:")
            .await
            .expect("sqlite memory");

        sync_grant_expiration(&db, "203.0.113.1/32", "vpn", None)
            .await
            .expect("infinite noop");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            0
        );

        let t1 = Utc::now() + Duration::days(1);
        let t2 = Utc::now() + Duration::days(3);
        let t0 = Utc::now() + Duration::hours(6);

        sync_grant_expiration(&db, "203.0.113.1/32", "vpn", Some(t1))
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
        sync_grant_expiration(&db, "203.0.113.1/32", "vpn", Some(t0))
            .await
            .expect("keep t1");
        let row = find_pair(&db, "203.0.113.1/32", "vpn")
            .await
            .expect("query")
            .expect("row");
        assert_eq!(row.expires_at, t1);

        // Longer renewal extends in place without inserting duplicate row
        sync_grant_expiration(&db, "203.0.113.1/32", "vpn", Some(t2))
            .await
            .expect("extend t2");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            1
        );
        let row = find_pair(&db, "203.0.113.1/32", "vpn")
            .await
            .expect("query")
            .expect("row");
        assert_eq!(row.expires_at, t2);

        // Same IP in a second group creates independent pair row
        sync_grant_expiration(&db, "203.0.113.1/32", "ops", Some(t1))
            .await
            .expect("second group");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            2
        );

        // Infinite upgrade removes that (ip, group) row from cleanup queue cleanly
        sync_grant_expiration(&db, "203.0.113.1/32", "vpn", None)
            .await
            .expect("upgrade infinite");
        assert_eq!(
            whitelist_grant::Entity::find()
                .count(&db)
                .await
                .expect("count"),
            1
        );
        assert!(
            find_pair(&db, "203.0.113.1/32", "vpn")
                .await
                .expect("query")
                .is_none()
        );
        assert!(
            find_pair(&db, "203.0.113.1/32", "ops")
                .await
                .expect("query")
                .is_some()
        );
    }
}
