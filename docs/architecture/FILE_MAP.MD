# File Map (`simply_white_list`)

## Backend (`src/`)
- `src/main.rs` — Entrypoint, CLI/env setup, graceful signal shutdown, spawns daily Vault cleanup cron worker.
- `src/lib.rs` — Library root (`#![warn(missing_docs)]`), `setup_state()`, and Axum router assembly (`create_app`).
- `src/config.rs` — Validated runtime configuration from environment variables (`Config::from_env`).
- `src/state.rs` — Shared `AppState` (DB pool, cipher, probe HMAC secret, `ReplayGuard`, `MasterPin`, `DnsCache`, `VaultClient`).
- `src/db.rs` — `SeaORM` connection pool setup, SQLite `PRAGMA` tuning, auto-migration runner.
- `src/crypto.rs` — `SecretCipher` (`XChaCha20-Poly1305` / `v1.plain`), `CANONICAL_V1` sign & verify, key/token generators.
- `src/master.rs` — `MasterPin` invariant verification and first-run Master key bootstrapping.
- `src/middleware.rs` — Proxy-aware `resolve_client_ip` (trusted proxy right-to-left peel) + `CANONICAL_V1` `auth_middleware` using `OriginalUri`.
- `src/replay.rs` — Bounded in-memory anti-replay signature cache.
- `src/bound_ips.rs` & `src/dns_cache.rs` — CIDR / IP / hostname allowlist parsing and bounded DNS resolution cache.
- `src/ip_detect.rs` — IPv4 `/32` and IPv6 `/64` normalization, loopback/link-local exclusion, per-link private-IP gating, HMAC probe proof token signing/verification.
- `src/vault_client.rs` — Signed `CANONICAL_V1` client for `simply_ip_vault` (`GET /api/groups`, `POST /api/white`, `DELETE /api/ips`).
- `src/cleanup.rs` — `N days + remaining time until daily 05:00 UTC` expiration computation, daily cron worker, startup catch-up sweep, supersede-safe Vault deletion.
- `src/error.rs` & `src/extract.rs` — Structured `AppError` JSON responses and strict path/query/JSON extractors.
- `src/entities/` — `SeaORM` models (`api_key`, `vault_group_permission`, `whitelist_link`, `link_usage`, `whitelist_grant`, `audit_log`).
- `src/migration/` — Ordered initial schema and grant group ID / audit index migrations. `runner.rs` applies SeaQuery DDL, tracks versions in `seaql_migrations`, and checks metadata with sea-schema probes.
- `src/api/` — HTTP handlers: `auth`, `audit`, `grants`, `groups`, `guards`, `health`, `keys`, `links`, `public`, `settings`.

## Frontend (`static/`)
- `static/index.html` & `static/app.js` — Operator dashboard (Links, Vault Grants, API Keys, Audit Logs, Settings) with pure-JS `CANONICAL_V1` signing and subpath awareness.
- `static/link.html` & `static/link.js` — Public visitor page ("What is your name?"), optional dual-stack browser probing, and post-submit result + welcome banner.
- `static/style.css` & `static/favicon.svg` — KDE Plasma dark theme derived from sibling `simply_*` services.

## Tests & Scripts
- `tests/source_hygiene.rs` — Zero-unwrap/panic, no-raw-SQL, `#[cfg(test)]` placement, `oxc_parser` JS parse, DOM ID cross-checks, dependency/audit policy, canonical 2-root-MD & `docs/INDEX.md` enforcement, and reserved example data in `docs/specs/GOALS.md`.
- `tests/integration.rs` — End-to-end HTTP integration tests against an ephemeral mock `simply_ip_vault`.
- `tests_blackbox/` — Strictly black-box STDD acceptance tests (`run_blackbox.py`, `cdp_helper.py`, `test_api_blackbox.py`, `test_ui_blackbox.py`) tagged with `@req("REQ-XXX")`.
- `scripts/verify_req_traceability.sh` — Bidirectional AST traceability check (`docs/specs/FEATURES.md` <-> `tests_blackbox/`) and 4-stage CI enforcement.
- `scripts/test_e2e.sh` — Live E2E test harness building and running a real `simply_ip_vault` alongside `simply_white_list`, plus `cargo audit`.
- `scripts/pre_push.sh` and `.githooks/pre-push` — Local pre-push checks and Git hook.

## Project documentation and dependencies

- `docs/INDEX.md` — Role-based documentation index.
- `docs/specs/GOALS.md` — Project scope, Vault interaction, and Docker network boundaries.
- `docs/specs/FEATURES.md` — STDD v1.3.0 executable `REQ-001`..`REQ-015` + Gherkin specification.
- `docs/contracts/RBAC_MODEL.md` — `MasterPin` invariants, role authorization matrix, `vault_group_permissions` precedence, and `banlist` prohibition.
- `docs/contracts/UI_CONTRACT.md` — Breeze Dark WebUI selector & viewport contract.
- `vendor/sea-orm/` — SeaORM source and local patch for the lockfile and SQLite timestamp compatibility. See `PATCH.md` in that directory.
