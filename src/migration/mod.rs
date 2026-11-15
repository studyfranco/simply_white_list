//! Database migration registry for `simply_white_list`. Migrations run automatically on startup.

pub use sea_orm_migration::prelude::*;

mod m20261115_000001_initial_schema;

/// The ordered set of schema migrations for `simply_white_list`.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(m20261115_000001_initial_schema::Migration)]
    }
}
