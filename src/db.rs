//! Database connection setup: two-phase isolated migrations, `SQLite` engine tuning (`WAL`,
//! `synchronous=NORMAL`, `busy_timeout`, `temp_store=MEMORY`, `mmap_size`, `cache_size`,
//! `analysis_limit`, incremental auto-vacuum), and backend-portable catalog inspection.

use std::str::FromStr;
use std::time::Duration;

use sea_orm::sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbErr, SqlxSqliteConnector};

use crate::migration;

/// Default `SQLite` busy wait timeout (milliseconds) before raising `SQLITE_BUSY`.
pub const DEFAULT_SQLITE_BUSY_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SQLITE_MMAP_SIZE_BYTES: i64 = 512 * 1024 * 1024;
const DEFAULT_SQLITE_CACHE_SIZE_KIB: i64 = 128 * 1024;
const SQLITE_MEMORY_MAX_CONNECTIONS: u32 = 1;
const MIGRATION_POOL_MAX_CONNECTIONS: u32 = 1;
const SQLITE_FILE_MAX_CONNECTIONS_CEILING: u32 = 10;
const DEFAULT_SQLITE_FILE_MAX_CONNECTIONS: u32 = 8;
const DEFAULT_SQLITE_FILE_MIN_CONNECTIONS: u32 = 2;
const DEFAULT_POOL_MAX_CONNECTIONS: u32 = 32;
const DEFAULT_POOL_MIN_CONNECTIONS: u32 = 2;
const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SLOW_THRESHOLD_MS: u64 = 500;

fn parse_env_num<T: std::str::FromStr + std::fmt::Display + Copy>(var: &str, default: T) -> T {
    if let Ok(raw) = std::env::var(var)
        && !raw.trim().is_empty()
    {
        if let Ok(v) = raw.trim().parse::<T>() {
            return v;
        }
        tracing::warn!(env_var = var, value = %raw, default = %default, "Invalid numeric env var; using default");
    }
    default
}

fn sqlite_busy_timeout() -> Duration {
    Duration::from_millis(
        parse_env_num("SQLITE_BUSY_TIMEOUT_MS", DEFAULT_SQLITE_BUSY_TIMEOUT_MS).max(100),
    )
}

fn sqlite_mmap_size_bytes() -> i64 {
    let v = parse_env_num("SQLITE_MMAP_SIZE_BYTES", DEFAULT_SQLITE_MMAP_SIZE_BYTES);
    if v < 0 {
        DEFAULT_SQLITE_MMAP_SIZE_BYTES
    } else {
        v
    }
}

fn sqlite_cache_size_kib() -> i64 {
    let v = parse_env_num("SQLITE_CACHE_SIZE_KIB", DEFAULT_SQLITE_CACHE_SIZE_KIB);
    if v <= 0 {
        DEFAULT_SQLITE_CACHE_SIZE_KIB
    } else {
        v
    }
}

fn slow_query_threshold() -> Duration {
    Duration::from_millis(parse_env_num(
        "DATABASE_SLOW_THRESHOLD_MS",
        DEFAULT_SLOW_THRESHOLD_MS,
    ))
}

fn acquire_timeout() -> Duration {
    Duration::from_secs(
        parse_env_num(
            "DATABASE_ACQUIRE_TIMEOUT_SECONDS",
            DEFAULT_ACQUIRE_TIMEOUT_SECS,
        )
        .max(1),
    )
}

fn idle_timeout() -> Duration {
    Duration::from_secs(
        parse_env_num("DATABASE_IDLE_TIMEOUT_SECONDS", DEFAULT_IDLE_TIMEOUT_SECS).max(5),
    )
}

/// Returns `true` when `database_url` targets an in-process ephemeral `SQLite` database.
#[must_use]
pub fn is_in_memory_sqlite(database_url: &str) -> bool {
    let (path, query) = database_url.split_once('?').unwrap_or((database_url, ""));
    path.ends_with(":memory:")
        || query
            .split('&')
            .any(|param| param.eq_ignore_ascii_case("mode=memory"))
}

/// Builds uniform `SqliteConnectOptions` replayed on every opened or recycled SQLite connection.
fn build_sqlite_connect_options(database_url: &str) -> Result<SqliteConnectOptions, DbErr> {
    use sea_orm::sqlx::ConnectOptions as _;

    Ok(SqliteConnectOptions::from_str(database_url)
        .map_err(|err| DbErr::Conn(sea_orm::RuntimeErr::Internal(err.to_string())))?
        .create_if_missing(true)
        .foreign_keys(true)
        .auto_vacuum(SqliteAutoVacuum::Incremental)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(sqlite_busy_timeout())
        .pragma("temp_store", "MEMORY")
        .pragma("mmap_size", sqlite_mmap_size_bytes().to_string())
        .pragma("cache_size", format!("-{}", sqlite_cache_size_kib()))
        .pragma("analysis_limit", "400")
        .log_slow_statements(log::LevelFilter::Warn, slow_query_threshold()))
}

/// Phase 1: Runs pending schema migrations on a dedicated single-connection pool and awaits full
/// pool closure before returning (file-backed `SQLite`, `PostgreSQL`, `MySQL`).
///
/// Must **not** be used on `sqlite::memory:` because closing the migration pool destroys an
/// unnamed in-memory database; use [`connect_and_migrate`] for in-memory fixtures.
///
/// # Errors
///
/// Returns [`DbErr`] if connecting, migrating, or closing the isolated pool fails.
pub async fn run_migrations_isolated(database_url: &str) -> Result<(), DbErr> {
    if is_in_memory_sqlite(database_url) {
        return Err(DbErr::Custom(
            "run_migrations_isolated cannot be called on an in-memory SQLite database; use connect_and_migrate"
                .to_owned(),
        ));
    }

    let db = if database_url.starts_with("sqlite:") {
        let connect_options = build_sqlite_connect_options(database_url)?;
        let pool = SqlitePoolOptions::new()
            .max_connections(MIGRATION_POOL_MAX_CONNECTIONS)
            .acquire_timeout(acquire_timeout())
            .connect_with(connect_options)
            .await
            .map_err(|err| DbErr::Conn(sea_orm::RuntimeErr::Internal(err.to_string())))?;
        SqlxSqliteConnector::from_sqlx_sqlite_pool(pool)
    } else {
        let mut opt = ConnectOptions::new(database_url.to_owned());
        opt.sqlx_logging(true)
            .sqlx_logging_level(log::LevelFilter::Debug)
            .sqlx_slow_statements_logging_settings(log::LevelFilter::Warn, slow_query_threshold())
            .max_connections(MIGRATION_POOL_MAX_CONNECTIONS)
            .acquire_timeout(acquire_timeout());
        Database::connect(opt).await?
    };

    migration::run(&db).await?;
    db.close().await
}

/// Phase 2: Opens the runtime database connection pool without running DDL migrations.
///
/// File-backed `SQLite` uses a bounded multi-reader WAL pool (`<= 10` connections), `sqlite::memory:`
/// stays pinned to `1` connection, and `PostgreSQL`/`MySQL` use standard pool sizing.
///
/// # Errors
///
/// Returns [`DbErr`] if connecting to `database_url` fails.
pub async fn connect(database_url: &str) -> Result<DatabaseConnection, DbErr> {
    if !database_url.starts_with("sqlite:") {
        let max_conns =
            parse_env_num("DATABASE_MAX_CONNECTIONS", DEFAULT_POOL_MAX_CONNECTIONS).max(1);
        let min_conns =
            parse_env_num("DATABASE_MIN_CONNECTIONS", DEFAULT_POOL_MIN_CONNECTIONS).min(max_conns);
        let mut opt = ConnectOptions::new(database_url.to_owned());
        opt.sqlx_logging(true)
            .sqlx_logging_level(log::LevelFilter::Debug)
            .sqlx_slow_statements_logging_settings(log::LevelFilter::Warn, slow_query_threshold())
            .max_connections(max_conns)
            .min_connections(min_conns)
            .idle_timeout(idle_timeout())
            .acquire_timeout(acquire_timeout());
        return Database::connect(opt).await;
    }

    let connect_options = build_sqlite_connect_options(database_url)?;
    let mut pool_options = SqlitePoolOptions::new();
    pool_options = if is_in_memory_sqlite(database_url) {
        pool_options.max_connections(SQLITE_MEMORY_MAX_CONNECTIONS)
    } else {
        let max_conns = parse_env_num(
            "DATABASE_MAX_CONNECTIONS",
            DEFAULT_SQLITE_FILE_MAX_CONNECTIONS,
        )
        .clamp(1, SQLITE_FILE_MAX_CONNECTIONS_CEILING);
        let min_conns = parse_env_num(
            "DATABASE_MIN_CONNECTIONS",
            DEFAULT_SQLITE_FILE_MIN_CONNECTIONS,
        )
        .min(max_conns);
        pool_options
            .max_connections(max_conns)
            .min_connections(min_conns)
            .idle_timeout(idle_timeout())
            .acquire_timeout(acquire_timeout())
    };

    let pool = pool_options
        .connect_with(connect_options)
        .await
        .map_err(|err| DbErr::Conn(sea_orm::RuntimeErr::Internal(err.to_string())))?;
    Ok(SqlxSqliteConnector::from_sqlx_sqlite_pool(pool))
}

/// Connects and applies migrations on the opened pool (for `sqlite::memory:` tests or two-phase
/// bootstrap on file-backed/client-server databases).
///
/// # Errors
///
/// Returns [`DbErr`] if connecting or running migrations fails.
pub async fn connect_and_migrate(database_url: &str) -> Result<DatabaseConnection, DbErr> {
    if is_in_memory_sqlite(database_url) {
        let db = connect(database_url).await?;
        migration::run(&db).await?;
        return Ok(db);
    }

    run_migrations_isolated(database_url).await?;
    connect(database_url).await
}

/// Checks whether `index` exists on `table` in a database-backend-portable way.
///
/// # Errors
///
/// Returns [`DbErr`] if the backend catalog query cannot be executed or the backend is unsupported.
pub async fn has_index(db: &DatabaseConnection, table: &str, index: &str) -> Result<bool, DbErr> {
    migration::has_index(db, table, index).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_sqlite_detection_covers_all_forms() {
        assert!(is_in_memory_sqlite("sqlite::memory:"));
        assert!(is_in_memory_sqlite("sqlite://:memory:"));
        assert!(is_in_memory_sqlite(
            "sqlite://foo.db?mode=memory&cache=shared"
        ));
        assert!(!is_in_memory_sqlite("sqlite:///tmp/test.db?mode=rwc"));
    }

    #[tokio::test]
    async fn sqlite_time_values_compare_with_existing_utc_text() {
        use sea_orm::ConnectionTrait;
        use sea_orm::sea_query::{Alias, ColumnDef, Expr, ExprTrait, Query, Table};
        use time::macros::datetime;

        let db = connect("sqlite::memory:").await.unwrap();
        let table = Alias::new("timestamps");
        let column = Alias::new("instant");
        db.execute(
            Table::create()
                .table(table.clone())
                .col(ColumnDef::new(column.clone()).timestamp_with_time_zone()),
        )
        .await
        .unwrap();
        db.execute(
            Query::insert()
                .into_table(table.clone())
                .columns([column.clone()])
                // Upstream sea-orm 2.0.4 (sqlx-sqlite 0.9.1) encodes OffsetDateTime as RFC 3339 `Z`.
                .values_panic(["2026-11-15T05:00:01Z".into()])
                .values_panic([datetime!(2026-11-15 05:00:00.001 UTC).into()]),
        )
        .await
        .unwrap();

        let records = db
            .query_all(
                Query::select()
                    .column(column.clone())
                    .from(table)
                    .and_where(
                        Expr::col(column.clone()).lte(datetime!(2026-11-15 05:00:00.001 UTC)),
                    ),
            )
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].try_get::<String>("", "instant").unwrap(),
            "2026-11-15T05:00:00.001Z"
        );
    }

    #[tokio::test]
    async fn sqlite_offset_datetime_matches_rfc3339_z_encoding() {
        use sea_orm::ConnectionTrait;
        use sea_orm::sea_query::{Alias, ColumnDef, Query, Table};
        use time::format_description::well_known::Rfc3339;
        use time::macros::datetime;

        let db = connect("sqlite::memory:").await.unwrap();
        let table = Alias::new("rfc3339_check");
        let id_col = Alias::new("id");
        let ts_col = Alias::new("instant");
        db.execute(
            Table::create()
                .table(table.clone())
                .col(ColumnDef::new(id_col.clone()).integer().not_null())
                .col(ColumnDef::new(ts_col.clone()).timestamp_with_time_zone()),
        )
        .await
        .unwrap();

        let cases = [
            (
                1_i32,
                Some(datetime!(2026-11-15 05:00:00 UTC)),
                Some("2026-11-15T05:00:00Z"),
            ),
            (
                2_i32,
                Some(datetime!(2026-11-15 05:00:00.001 UTC)),
                Some("2026-11-15T05:00:00.001Z"),
            ),
            (
                3_i32,
                Some(datetime!(2026-11-15 05:00:00.120 UTC)),
                Some("2026-11-15T05:00:00.12Z"),
            ),
            (4_i32, None, None),
        ];

        for (id, value, expected) in cases {
            if let Some(dt) = value {
                assert_eq!(dt.format(&Rfc3339).unwrap().as_str(), expected.unwrap());
            }
            db.execute(
                Query::insert()
                    .into_table(table.clone())
                    .columns([id_col.clone(), ts_col.clone()])
                    .values_panic([id.into(), value.into()]),
            )
            .await
            .unwrap();
        }

        let rows = db
            .query_all(
                Query::select()
                    .columns([id_col.clone(), ts_col.clone()])
                    .from(table)
                    .order_by(id_col, sea_orm::sea_query::Order::Asc),
            )
            .await
            .unwrap();

        assert_eq!(rows.len(), cases.len());
        for (row, (_, _, expected)) in rows.iter().zip(cases.iter()) {
            let stored: Option<String> = row.try_get("", "instant").unwrap();
            assert_eq!(stored.as_deref(), *expected);
        }
    }

    #[tokio::test]
    async fn two_phase_file_sqlite_enables_wal_and_indexes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("wal_test.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());

        run_migrations_isolated(&url)
            .await
            .expect("isolated migrations");
        let db = connect(&url).await.expect("connect");

        assert!(
            has_index(&db, "api_keys", "idx_api_keys_master_marker")
                .await
                .expect("has_index")
        );
        assert!(
            !has_index(&db, "api_keys", "idx_nonexistent")
                .await
                .expect("missing index")
        );
        assert!(db_path.with_extension("db-wal").exists());
    }
}
