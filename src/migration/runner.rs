use sea_orm::sea_query::{
    Iden, IndexCreateStatement, IntoIden, SelectStatement, TableAlterStatement,
    TableCreateStatement,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, EntityTrait, Set, SqliteTransactionMode,
    TransactionOptions, TransactionTrait,
};
use sea_schema::probe::{Has, SchemaProbe};
use sea_schema::{mysql::MySql, postgres::Postgres, sqlite::Sqlite};
use time::OffsetDateTime;

use super::{
    m20261115_000001_initial_schema as initial,
    m20261118_000002_grant_group_id_and_audit_indexes as grant_indexes,
    m20261228_000001_normalize_sqlite_rfc3339_z as normalize_sqlite_z,
};

mod history {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "seaql_migrations")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub version: String,
        pub applied_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

const INITIAL: &str = "m20261115_000001_initial_schema";
const GRANT_INDEXES: &str = "m20261118_000002_grant_group_id_and_audit_indexes";
const NORMALIZE_SQLITE_Z: &str = "m20261228_000001_normalize_sqlite_rfc3339_z";
const MIGRATIONS: [&str; 3] = [INITIAL, GRANT_INDEXES, NORMALIZE_SQLITE_Z];

pub(crate) async fn run(db: &DatabaseConnection) -> Result<(), DbErr> {
    if db.get_database_backend() == DbBackend::MySql {
        // MySQL implicitly commits DDL. Probe before adding indexes or columns so a retry
        // can finish any partially applied migration and then record it in a transaction.
        migrate_mysql(db).await
    } else {
        let tx = db
            .begin_with_options(TransactionOptions {
                sqlite_transaction_mode: (db.get_database_backend() == DbBackend::Sqlite)
                    .then_some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await?;
        let schema = SchemaRunner(&tx);
        install_history(&schema).await?;
        for version in MIGRATIONS {
            if !is_applied(&tx, version).await? {
                apply(&schema, version).await?;
                record(&tx, version).await?;
            }
        }
        tx.commit().await
    }
}

async fn migrate_mysql(db: &DatabaseConnection) -> Result<(), DbErr> {
    let schema = SchemaRunner(db);
    install_history(&schema).await?;
    for version in MIGRATIONS {
        if !is_applied(db, version).await? {
            apply(&schema, version).await?;
            let tx = db.begin().await?;
            record(&tx, version).await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

async fn install_history(schema: &SchemaRunner<'_, impl ConnectionTrait>) -> Result<(), DbErr> {
    let mut table = sea_orm::Schema::new(schema.get_database_backend())
        .create_table_from_entity(history::Entity);
    table.if_not_exists();
    schema.create_table(table).await
}

async fn is_applied(db: &impl ConnectionTrait, version: &str) -> Result<bool, DbErr> {
    Ok(history::Entity::find_by_id(version.to_owned())
        .one(db)
        .await?
        .is_some())
}

async fn apply(
    schema: &SchemaRunner<'_, impl ConnectionTrait>,
    version: &str,
) -> Result<(), DbErr> {
    match version {
        INITIAL => initial::up(schema).await,
        GRANT_INDEXES => grant_indexes::up(schema).await,
        NORMALIZE_SQLITE_Z => normalize_sqlite_z::up(schema).await,
        _ => Err(DbErr::Custom(format!(
            "Unknown migration version {version}"
        ))),
    }
}

async fn record(db: &impl ConnectionTrait, version: &str) -> Result<(), DbErr> {
    history::Entity::insert(history::ActiveModel {
        version: Set(version.to_owned()),
        applied_at: Set(OffsetDateTime::now_utc().unix_timestamp()),
    })
    .exec_without_returning(db)
    .await?;
    Ok(())
}

pub(super) struct SchemaRunner<'a, C>(pub(super) &'a C);

impl<C: ConnectionTrait> SchemaRunner<'_, C> {
    pub(super) fn conn(&self) -> &C {
        self.0
    }

    pub(super) fn get_database_backend(&self) -> DbBackend {
        self.0.get_database_backend()
    }

    pub(super) async fn create_table(&self, table: TableCreateStatement) -> Result<(), DbErr> {
        self.0.execute(&table).await?;
        Ok(())
    }

    pub(super) async fn alter_table(&self, table: TableAlterStatement) -> Result<(), DbErr> {
        self.0.execute(&table).await?;
        Ok(())
    }

    pub(super) async fn create_index(
        &self,
        table: impl IntoIden,
        name: &str,
        mut index: IndexCreateStatement,
    ) -> Result<(), DbErr> {
        let table = table.into_iden();
        if !has_index(self.0, &table.inner(), name).await? {
            self.0.execute(index.table(table).name(name)).await?;
        }
        Ok(())
    }

    pub(super) async fn has_column(&self, table: &str, column: &str) -> Result<bool, DbErr> {
        let query = match self.get_database_backend() {
            DbBackend::Sqlite => Sqlite.has_column(table, column),
            DbBackend::Postgres => Postgres.has_column(table, column),
            DbBackend::MySql => MySql.has_column(table, column),
            backend => return Err(unsupported_backend(backend)),
        };
        probe(self.0, &query, Has::Column).await
    }
}

pub(crate) async fn has_index(
    db: &impl ConnectionTrait,
    table: &str,
    index: &str,
) -> Result<bool, DbErr> {
    let query = match db.get_database_backend() {
        DbBackend::Sqlite => Sqlite.has_index(table, index),
        DbBackend::Postgres => Postgres.has_index(table, index),
        DbBackend::MySql => MySql.has_index(table, index),
        backend => return Err(unsupported_backend(backend)),
    };
    probe(db, &query, Has::Index).await
}

fn unsupported_backend(backend: DbBackend) -> DbErr {
    DbErr::Custom(format!("Unsupported migration backend {backend:?}"))
}

async fn probe(
    db: &impl ConnectionTrait,
    query: &SelectStatement,
    result: Has,
) -> Result<bool, DbErr> {
    db.query_one(query)
        .await?
        .ok_or_else(|| DbErr::Custom("Schema probe returned no row".to_owned()))?
        .try_get("", result.unquoted())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rerunning_preserves_existing_migration_history() {
        let db = crate::db::connect("sqlite::memory:").await.unwrap();
        run(&db).await.unwrap();
        for version in MIGRATIONS {
            history::Entity::update(history::ActiveModel {
                version: Set(version.to_owned()),
                applied_at: Set(123),
            })
            .exec(&db)
            .await
            .unwrap();
        }
        let before = history::Entity::find().all(&db).await.unwrap();
        assert_eq!(before.len(), MIGRATIONS.len());
        let index = "idx_audit_logs_api_key_prefix";
        assert!(has_index(&db, "audit_logs", index).await.unwrap());
        db.execute(&sea_orm::sea_query::Index::drop().name(index).to_owned())
            .await
            .unwrap();

        run(&db).await.unwrap();
        assert_eq!(history::Entity::find().all(&db).await.unwrap(), before);
        assert!(!has_index(&db, "audit_logs", index).await.unwrap());
    }
}
