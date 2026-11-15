//! Database connection setup, `SQLite` engine `PRAGMA` tuning, and automatic `SeaORM` migration.

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseBackend, DatabaseConnection, DbErr,
};
use sea_orm_migration::MigratorTrait;

use crate::migration::Migrator;

/// Connects to `database_url`, configures engine-appropriate pool & `SQLite` `PRAGMA` settings, and
/// runs all pending schema migrations.
///
/// # Errors
///
/// Returns [`DbErr`] if connecting, applying `PRAGMA`s, or executing migrations fails.
pub async fn connect_and_migrate(database_url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut opts = ConnectOptions::new(database_url.to_owned());
    opts.sqlx_logging(true)
        .sqlx_logging_level(log::LevelFilter::Debug);

    if database_url.contains(":memory:") {
        // Keep in-memory SQLite on a single shared connection so migrations and runtime queries
        // always see the same ephemeral database instance.
        opts.max_connections(1).min_connections(1);
    } else if database_url.starts_with("sqlite:") {
        opts.max_connections(8).min_connections(1);
    } else {
        opts.max_connections(16).min_connections(2);
    }

    let db = Database::connect(opts).await?;
    if db.get_database_backend() == DatabaseBackend::Sqlite {
        apply_sqlite_pragmas(&db).await?;
    }

    Migrator::up(&db, None).await?;
    Ok(db)
}

async fn apply_sqlite_pragmas(db: &DatabaseConnection) -> Result<(), DbErr> {
    // PRAGMA statements configure the SQLite engine only (no table DML).
    for stmt in [
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = NORMAL;",
        "PRAGMA foreign_keys = ON;",
        "PRAGMA busy_timeout = 5000;",
    ] {
        db.execute_unprepared(stmt).await?;
    }
    Ok(())
}
