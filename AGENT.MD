- [Documentation index](docs/INDEX.md)
- [Project goals and network boundaries](docs/specs/GOALS.md)
- [Operator skill](.agents/skills/use-white-list/SKILL.md)

# Agent Instructions (`simply_white_list`)

This repository implements `simply_white_list` in Rust (`edition = "2024"`), designed for the `simply_*` firewall ecosystem (`simply_ip_vault`, `simply_ip_exporter`, `simply_ip_sync`, `simply_hook_executor`). See [`docs/INDEX.md`](docs/INDEX.md) for the full documentation map (policy: **strictly 2 canonical root Markdown files** [`README.md`](README.md) and [`AGENT.MD`](AGENT.MD), **zero working `.md` files in Git**).

## Non-Negotiable Architecture Rules

1. **Zero Panics in Production (`src/`)**:
   - No `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` outside `#[cfg(test)] mod tests`.
   - `tests/source_hygiene.rs` enforces this automatically across `src/`.
2. **Clippy Pedantic & Missing Docs**:
   - `Cargo.toml` sets `unsafe_code = "forbid"`, `clippy::all = "warn"`, `clippy::pedantic = "warn"`.
   - `src/lib.rs` enables `#![warn(missing_docs)]`.
   - Run `./scripts/pre_push.sh` before pushing. It checks formatting, Clippy, tests with zero failures and zero ignored, `cargo audit --deny warnings` with zero ignores, E2E shell syntax, and the dependency tree.
   - Enable the repository hook with `git config core.hooksPath .githooks`. Git runs `.githooks/pre-push` on push.
3. **SQL-Agnostic `SeaORM`**:
   - The migration runner uses SeaORM transactions and SeaQuery DDL, and sea-schema probes for column and index checks. Preserve existing versions and history in `seaql_migrations`. Use SeaORM and SeaQuery for database access and schema changes. Zero raw SQL is allowed in `src/`, including `src/db.rs` and `src/migration/`. The source hygiene tests enforce this across production Rust files.
4. **Master Key Integrity (`MasterPin`)**:
   - Only one `is_master = true` row may ever exist, enforced by the DB-level generated column `master_marker` + unique index AND verified at runtime by `MasterPin` on `/api/*`. Never add any API route to promote/create Master keys.
5. **Group RBAC Precedence**:
   - Daughter permissions (`vault_group_permissions`) are checked **before** querying `simply_ip_vault` group details so Daughter callers cannot probe ungranted Vault group names.
   - `banlist` groups in `simply_ip_vault` can NEVER be targeted by any link (not even by the Master key).
6. **`CANONICAL_V1` Full Target Signing**:
   - Inside Axum `.nest("/api", ...)`, `auth_middleware` extracts `OriginalUri` so signatures are verified against the unstripped `/api/...` path + query string (`METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY`).
7. **IP Policy & Cleanup Rules**:
   - Use the `time` crate with UTC scheduling and RFC 3339 DTO timestamps. Keep the `local-offset` feature disabled.
   - IPv4 -> `/32`, IPv6 -> masked `/64`.
   - Loopback / link-local / unspecified / multicast / broadcast -> always rejected.
   - Private/local (`RFC1918`, `CGNAT`, `ULA`) -> governed strictly per-link via `whitelist_links.allow_private_ips`.
   - Whitelist grant expiry (`duration_days >= 1`) = `submitted_at + N days` rounded up to next daily `WHITELIST_CLEANUP_HOUR:WHITELIST_CLEANUP_MINUTE` UTC; `0` = infinite (`expires_at = NULL`).
8. **Frontend Static Assets (`static/`)**:
   - Strictly vanilla HTML/CSS/JS (no build step, no frameworks, KDE Plasma dark theme).
   - Never hardcode root `fetch('/...')`; always derive base path dynamically (`requestBase()` / `mountBase`).
   - Run `cargo test --test source_hygiene` to verify JS syntax with `oxc_parser` and HTML ID cross-checks.
   - Place every Add or Create action in the header above its table or list. Open a form modal at least 720px wide on desktop, with a responsive width on smaller screens.
   - Use `#383e45` for modal, panel, and filter surfaces and `#17191b` for inputs, selects, and textareas.
   - Display revealed secrets on one line with ellipsis and a control to copy the full value. Use the red `.badge-scope-master` badge for Master keys.
   - Keep Audit Logs columns in this order: Timestamp | API Key | Client IP | Action | Target | Details.
