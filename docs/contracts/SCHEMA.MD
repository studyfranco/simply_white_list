# Database Schema (`simply_white_list`)

Migrations live in `src/migration/` and use SeaORM, SeaQuery, and sea-schema catalog probes across SQLite (WAL mode with two-phase isolated migration startup), PostgreSQL, and MySQL.

`seaql_migrations` stores `version` (string primary key, NOT NULL) and `applied_at` (big integer Unix seconds, NOT NULL). The startup runner skips recorded versions and applies pending versions in order.

1. `m20261115_000001_initial_schema`
2. `m20261118_000002_grant_group_id_and_audit_indexes`

SQLite and PostgreSQL apply schema changes and history together in a transaction. MySQL commits DDL implicitly, so the runner checks for existing columns and indexes before adding them and records successful versions in a transaction.

## Tables

### 1. `api_keys`
Stores `CANONICAL_V1` identities authorized to manage/create links.
- `id` (`UUID`, PK)
- `name` (`String`, NOT NULL)
- `key_hash` (`String`, NOT NULL, UNIQUE) — SHA-256 hex digest of raw API key.
- `signing_secret` (`Text`, nullable) — `SecretCipher` sealed (`v1.xchacha20poly1305.` or `v1.plain.`). Verified via boot key canary on startup.
- `prefix` (`String`, NOT NULL) — first 8 characters for display.
- `is_master` (`Boolean`, NOT NULL, default `false`)
- `master_marker` (`Integer`, generated column: `CASE WHEN is_master THEN 1 ELSE NULL END`, UNIQUE index `idx_api_keys_master_marker`) — enforces at most one Master key at the SQL engine level.
- `parent_key_id` (`UUID`, nullable) — lineage pointer to the creating key.
- `bound_ips` (`Text`, nullable) — comma-separated IP/CIDR/hostname allowlist.
- Index `idx_api_keys_prefix` on `prefix`.
- `created_at`, `updated_at` (`TimestampWithTimeZone`, NOT NULL)

### 2. `vault_group_permissions`
Explicit `whitelist` groups in `simply_ip_vault` that a Daughter API key is permitted to target.
- `id` (`UUID`, PK)
- `api_key_id` (`UUID`, NOT NULL, FK -> `api_keys.id` `ON DELETE CASCADE`)
- `vault_group_id` (`UUID`, nullable)
- `vault_group_name` (`String`, NOT NULL)
- `created_at` (`TimestampWithTimeZone`, NOT NULL)
- Unique index `idx_vault_group_permissions_key_group` on `(api_key_id, vault_group_name)`, plus index `idx_vault_group_permissions_group_id` on `vault_group_id`.

### 3. `whitelist_links`
Shareable visitor invitation links.
- `id` (`UUID`, PK)
- `owner_key_id` (`UUID`, nullable, FK -> `api_keys.id` `ON DELETE SET NULL`)
- `owner_key_name` (`String`, NOT NULL)
- `token_hash` (`String`, NOT NULL, UNIQUE) — SHA-256 hex digest of URL token.
- `token_prefix` (`String`, NOT NULL)
- `token_ciphertext` (`Text`, NOT NULL) — sealed public URL token so authorized admins can re-copy `/l/<token>`.
- `vault_group_id` (`UUID`, nullable)
- `vault_group_name` (`String`, NOT NULL)
- `cause_note` (`Text`, NOT NULL)
- `welcome_message` (`Text`, NOT NULL)
- `allow_private_ips` (`Boolean`, NOT NULL, default `false`)
- `whitelist_duration_days` (`Integer`, NOT NULL, default `1`) — `0` = infinite; `N >= 1` = `N` days + remaining window until daily UTC cleanup.
- `max_uses` (`Integer`, NOT NULL) — `0` = unlimited.
- `used_count` (`Integer`, NOT NULL, default `0`) — atomically incremented on consumption using an `Immediate` transaction on SQLite. The service releases the reservation if no address is registered in Vault.
- `expires_at` (`TimestampWithTimeZone`, NOT NULL)
- `is_revoked` (`Boolean`, NOT NULL, default `false`)
- `created_at`, `updated_at` (`TimestampWithTimeZone`, NOT NULL)
- Indexes `idx_whitelist_links_owner_created` on `(owner_key_id, created_at DESC)` and `idx_whitelist_links_expires_at` on `expires_at`.

### 4. `link_usages`
Audit trail of each visitor consumption of a link.
- `id` (`UUID`, PK)
- `link_id` (`UUID`, NOT NULL, FK -> `whitelist_links.id` `ON DELETE CASCADE`)
- `visitor_name` (`String`, NOT NULL)
- `detected_ipv4` (`String`, nullable) — e.g. `93.184.216.45/32`.
- `detected_ipv6_cidr` (`String`, nullable) — e.g. `2606:4700:4700:12::/64`.
- `applied_cause` (`Text`, NOT NULL) — composed cause written to Vault.
- `client_ip` (`String`, NOT NULL)
- `created_at` (`TimestampWithTimeZone`, NOT NULL)
- Index `idx_link_usages_link_created` on `(link_id, created_at DESC)`.

### 5. `whitelist_grants`
Ultra-compact pending cleanup queue storing **only** finite entries awaiting deletion from `simply_ip_vault`. Infinite entries (`whitelist_duration_days == 0`) are not persisted here, overlapping finite renewals extend `expires_at` in place, infinite renewals delete any pending tuple, and entries are deleted immediately once removed from Vault.
- `id` (`UUID`, PK)
- `target_address` (`String`, NOT NULL) — `/32` or `/64`.
- `vault_group_id` (`UUID`, nullable, added in `m20261118_000002_grant_group_id_and_audit_indexes`) — Vault group UUID so upstream group renames never orphan expiring grants.
- `vault_group_name` (`String`, NOT NULL)
- `expires_at` (`TimestampWithTimeZone`, NOT NULL) — scheduled UTC cleanup timestamp.
- Unique index `idx_whitelist_grants_target_group` on `(target_address, vault_group_name)`, plus indexes `idx_whitelist_grants_expires_at` (`expires_at`) and `idx_whitelist_grants_vault_group_id` (`vault_group_id`).

### 6. `audit_logs`
Immutable operational audit history (bounded automatically via `AUDIT_LOG_RETENTION_DAYS`, default `365`).
- `id` (`UUID`, PK)
- `timestamp` (`TimestampWithTimeZone`, NOT NULL)
- `api_key_id` (`UUID`, nullable, FK -> `api_keys.id` `ON DELETE SET NULL`)
- `api_key_name`, `api_key_prefix`, `client_ip`, `action` (`String`, NOT NULL)
- `target_resource` (`Text`, nullable)
- `details` (`Text`, nullable)
- Indexes: `idx_audit_logs_timestamp_desc` (`timestamp DESC`), `idx_audit_logs_action_timestamp_desc` (`action, timestamp DESC`), `idx_audit_logs_api_key_id_timestamp` (`api_key_id, timestamp DESC`), `idx_audit_logs_client_ip_timestamp` (`client_ip, timestamp DESC`), `idx_audit_logs_api_key_name` (`api_key_name`), `idx_audit_logs_api_key_prefix` (`api_key_prefix`).
