//! Idempotent `SQLite`-only migration normalizing legacy UTC text timestamps (e.g. `+00:00`
//! written by the retired patched driver) to the upstream `sea-orm 2.0.4` / `sqlx-sqlite 0.9.1`
//! `time::OffsetDateTime` encoding (`RFC 3339` with `Z` suffix).
//!
//! `PostgreSQL` and `MySQL` keep their native `TIMESTAMPTZ` / `DATETIME` columns untouched.

use sea_orm::sea_query::{Alias, Expr, ExprTrait, Query};
use sea_orm::{ConnectionTrait, DbBackend, DbErr};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use super::runner::SchemaRunner;

const TIMESTAMP_COLUMNS: [(&str, &str); 9] = [
    ("api_keys", "created_at"),
    ("api_keys", "updated_at"),
    ("vault_group_permissions", "created_at"),
    ("whitelist_links", "expires_at"),
    ("whitelist_links", "created_at"),
    ("whitelist_links", "updated_at"),
    ("link_usages", "created_at"),
    ("whitelist_grants", "expires_at"),
    ("audit_logs", "timestamp"),
];

pub(super) async fn up(manager: &SchemaRunner<'_, impl ConnectionTrait>) -> Result<(), DbErr> {
    if manager.get_database_backend() != DbBackend::Sqlite {
        return Ok(());
    }
    let conn = manager.conn();
    for (table, column) in TIMESTAMP_COLUMNS {
        normalize_sqlite_column(conn, table, column).await?;
    }
    Ok(())
}

async fn normalize_sqlite_column(
    conn: &impl ConnectionTrait,
    table: &str,
    column: &str,
) -> Result<(), DbErr> {
    let id_col = Alias::new("id");
    let ts_col = Alias::new(column);
    let table_alias = Alias::new(table);

    let rows = conn
        .query_all(
            Query::select()
                .columns([id_col.clone(), ts_col.clone()])
                .from(table_alias.clone()),
        )
        .await?;

    for row in rows {
        let raw = row.try_get::<String>("", column)?;
        let Some(normalized) = normalize_to_rfc3339_z(&raw)? else {
            continue;
        };
        let id = row.try_get::<String>("", "id")?;
        conn.execute(
            Query::update()
                .table(table_alias.clone())
                .value(ts_col.clone(), normalized)
                .and_where(Expr::col(id_col.clone()).eq(id)),
        )
        .await?;
    }
    Ok(())
}

fn normalize_to_rfc3339_z(raw: &str) -> Result<Option<String>, DbErr> {
    let candidate = raw.trim().replace(' ', "T");
    let dt = OffsetDateTime::parse(&candidate, &Rfc3339)
        .map_err(|err| DbErr::Type(format!("Invalid stored SQLite timestamp '{raw}': {err}")))?
        .to_offset(UtcOffset::UTC);
    let formatted = dt
        .format(&Rfc3339)
        .map_err(|err| DbErr::Type(format!("Failed to format SQLite timestamp '{raw}': {err}")))?;
    Ok((formatted != raw).then_some(formatted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_to_rfc3339_z_converts_legacy_plus_zero_and_space() {
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00.001Z").unwrap(),
            None
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00+00:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00.001+00:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00.001Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15 06:00:00+01:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00Z")
        );
        assert!(normalize_to_rfc3339_z("not-a-timestamp").is_err());
    }

    #[tokio::test]
    async fn sqlite_migration_normalizes_legacy_rows_idempotently() {
        let db = crate::db::connect("sqlite::memory:").await.unwrap();
        crate::migration::run(&db).await.unwrap();

        let id = uuid::Uuid::new_v4().to_string();
        db.execute(
            Query::insert()
                .into_table(Alias::new("whitelist_grants"))
                .columns([
                    Alias::new("id"),
                    Alias::new("target_address"),
                    Alias::new("vault_group_name"),
                    Alias::new("expires_at"),
                ])
                .values_panic([
                    id.clone().into(),
                    "198.51.100.1/32".into(),
                    "legacy".into(),
                    "2026-11-15T05:00:00.001+00:00".into(),
                ]),
        )
        .await
        .unwrap();

        let schema = SchemaRunner(&db);
        up(&schema).await.unwrap();
        up(&schema).await.unwrap();

        let row = db
            .query_one(
                Query::select()
                    .column(Alias::new("expires_at"))
                    .from(Alias::new("whitelist_grants"))
                    .and_where(Expr::col(Alias::new("id")).eq(id)),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.try_get::<String>("", "expires_at").unwrap(),
            "2026-11-15T05:00:00.001Z"
        );
    }
}
