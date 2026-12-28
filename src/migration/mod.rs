//! Database migrations applied automatically at startup.

mod m20261115_000001_initial_schema;
mod m20261118_000002_grant_group_id_and_audit_indexes;
mod m20261228_000001_normalize_sqlite_rfc3339_z;
mod runner;

pub(crate) use runner::{has_index, run};
