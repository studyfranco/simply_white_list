# Agent Instructions (`simply_white_list`)

This repository implements `simply_white_list` in Rust (`edition = "2024"`, `rust-version = "1.85"`), designed for the `simply_*` firewall ecosystem (`simply_ip_vault`, `simply_ip_exporter`, `simply_ip_sync`, `simply_hook_executor`).

## Non-Negotiable Architecture Rules

1. **Zero Panics in Production (`src/`)**:
   - No `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` outside `#[cfg(test)] mod tests`.
   - `tests/source_hygiene.rs` enforces this automatically across `src/`.
2. **Clippy Pedantic & Missing Docs**:
   - `Cargo.toml` sets `unsafe_code = "warn"`, `clippy::all = "warn"`, `clippy::pedantic = "warn"`.
   - `src/lib.rs` enables `#![warn(missing_docs)]`.
   - Always pass `cargo clippy --all-targets -- -D warnings`.
3. **SQL-Agnostic `SeaORM`**:
   - Never write raw SQL DML/queries inside `src/api/`, `src/cleanup.rs`, etc. Only `src/db.rs` (SQLite `PRAGMA`s) and `src/migration/` (schema DDL) use backend-specific expressions.
4. **Master Key Integrity (`MasterPin`)**:
   - Only one `is_master = true` row may ever exist, enforced by the DB-level generated column `master_marker` + unique index AND verified at runtime by `MasterPin` on `/api/*`. Never add any API route to promote/create Master keys.
5. **Group RBAC Precedence**:
   - Daughter permissions (`vault_group_permissions`) are checked **before** querying `simply_ip_vault` group details so Daughter callers cannot probe ungranted Vault group names.
   - `banlist` groups in `simply_ip_vault` can NEVER be targeted by any link (not even by the Master key).
6. **`CANONICAL_V1` Full Target Signing**:
   - Inside Axum `.nest("/api", ...)`, `auth_middleware` extracts `OriginalUri` so signatures are verified against the unstripped `/api/...` path + query string (`METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY`).
7. **IP Policy & Cleanup Rules**:
   - IPv4 -> `/32`, IPv6 -> masked `/64`.
   - Loopback / link-local / unspecified / multicast / broadcast -> always rejected.
   - Private/local (`RFC1918`, `CGNAT`, `ULA`) -> governed strictly per-link via `whitelist_links.allow_private_ips`.
   - Whitelist grant expiry (`duration_days >= 1`) = `submitted_at + N days` rounded up to next daily `WHITELIST_CLEANUP_HOUR:WHITELIST_CLEANUP_MINUTE` local container time; `0` = infinite (`expires_at = NULL`).
8. **Frontend Static Assets (`static/`)**:
   - Strictly vanilla HTML/CSS/JS (no build step, no frameworks, KDE Plasma dark theme).
   - Never hardcode root `fetch('/...')`; always derive base path dynamically (`requestBase()` / `mountBase`).
   - Run `cargo test --test source_hygiene` to verify JS syntax with `oxc_parser` and HTML ID cross-checks.
