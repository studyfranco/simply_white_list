# API Reference (`simply_white_list`)

All `/api/*` endpoints require `CANONICAL_V1` authentication headers:
- `X-API-Key`: bearer token (`swl_...` or bootstrapped key)
- `X-Timestamp`: Unix epoch seconds (`±300s`, signed using the exact raw header value)
- `X-Signature-256`: `sha256=<hex>` HMAC-SHA256 over `"METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY"`

---

## Health & Readiness (Unauthenticated)
- `GET /health` | `GET /healthz` -> `200 OK` (`{"status":"ok","service":"simply_white_list"}`)
- `GET /ready` | `GET /readyz` -> `200 OK` (`{"status":"ready","service":"simply_white_list"}`) when DB responds and `MasterPin` is initialized, otherwise `503 Service Unavailable`.

## Public Visitor Endpoints (Unauthenticated, Per-IP Rate Limited)
- `GET /l/{token}` — Serves `static/link.html` (neutral visitor form).
- `GET /public/probe?challenge=<id>` (also `OPTIONS /public/probe`) — Validates the single-use session challenge minted by `GET /public/links/{token}` and returns `{ family: "v4"|"v6", observed_ip, normalized_ip, is_private, proof_token, expires_in_seconds }`. Emits CORS headers (`Access-Control-Allow-Origin` + `Vary: Origin`) only when `PROBE_ALLOWED_ORIGIN` is explicitly set to a valid `http://` or `https://` origin (no wildcard `*` by default). Loopback, link-local, documentation, and reserved bogon peers return `400`.
- `GET /public/links/{token}` — Returns non-sensitive status `{ status, active, expires_at, remaining_uses, allow_private_ips, probe_challenge, ipv4_probe_url, ipv6_probe_url }` (attaching `?challenge=<id>` to configured probe URLs when active). Omits `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name`.
- `POST /public/links/{token}/submit` — Body: `{ visitor_name, v4_proof_token?, v6_proof_token? }`.
  - Validates link status/TTL/uses and verifies real-time `owner_key_id` `vault_group_permissions` (`403` if owner permission was revoked).
  - Verifies challenge-bound, link-bound signed proof tokens (preventing replay and cross-session/cross-link A+B splicing) and resolves direct client IP fallback.
  - Enforces `link.allow_private_ips` (loopback, link-local, and bogon/documentation ranges always rejected).
  - Atomically claims a usage slot inside a `SQLite Immediate` transaction (compensating on total Vault failure), pushes IPv4 (`/32`) and/or IPv6 (`/64`) to `simply_ip_vault` `POST /api/white`, inserts `link_usages`, synchronizes compact expiration schedule `(target_address, vault_group_id, vault_group_name, expires_at)` in `whitelist_grants` (only for finite retention; infinite grants never insert and clear any pending timer), writes a `LINK_USED` audit log, and returns `200` with `{ status: "whitelisted", visitor_name, detected_ipv4, detected_ipv6, whitelist_duration_days, whitelist_expires_at, applied_cause, welcome_message, warnings }`.

## Identity & Settings
- `GET /api/auth/me` — Returns `{ id, name, prefix, is_master, bound_ips, granted_vault_groups, link_limits }`.
- `GET /api/vault-groups` — Lists available `whitelist` groups from Vault (Master sees all `whitelist` groups; Daughter sees intersection with granted permissions).
- `GET /api/settings` *(Master only)* — Returns non-secret runtime config (`vault_configured`, `probe_allowed_origin`, probe URLs, TTL/use/retention ceilings, cleanup schedule, `audit_log_retention_days`, `encryption_at_rest`, `trusted_proxies`, `trusted_proxies_count`, `public_rate_limit_per_minute`, `api_rate_limit_per_minute`) and DB entity counters (`api_key_count`, `link_count`, `link_usage_count`, `pending_grant_count`, `audit_log_count`).
- `GET /api/audit-logs` *(Master only)* — Filterable paginated audit trail (`?action=&client_ip=&api_key=&api_key_id=&since=&until=&search=&limit=&offset=`, `since`/`until` accept RFC 3339 timestamps).

## Whitelist Links (`Master` & `Daughter`, scoped by ownership)
- `POST /api/links` — Create link (`{ group_name, cause_note?, welcome_message, allow_private_ips?, whitelist_duration_days?, ttl_hours?, ttl_seconds?, max_uses? }`). Returns `201`.
- `GET /api/links` — List links (`?owner_key_id=...&status=...&limit=...&offset=...`).
- `GET /api/links/{id}` — Link summary + `usages[]`.
- `POST /api/links/{id}/revoke` — Mark link revoked immediately.
- `DELETE /api/links/{id}` — Delete link (any finite `(target_address, vault_group_id, vault_group_name)` entries in `whitelist_grants` persist independently until scheduled Vault expiration).

## Scheduled Vault Expirations & Maintenance *(Master Only)*
- `GET /api/grants` — List pending scheduled Vault deletions (`?group_name=...&status=upcoming|due&limit=...&offset=...`). Infinite whitelists and already-cleaned/revoked entries are not retained.
- `POST /api/grants/{id}/revoke` — Immediately delete target from `simply_ip_vault` (by `vault_group_id` when present, else `vault_group_name`) and remove the row from `whitelist_grants`.
- `POST /api/maintenance/cleanup` — Run an immediate expiration cleanup sweep plus aged audit log retention purge, write a `MAINTENANCE_CLEANUP` audit entry, and return `{ checked, removed_from_vault, failed, purged_audit_logs }`.

## API Key & Group Permission Management *(Master Only)*
- `GET /api/keys` — List all keys + granted groups + SQL-aggregated `owned_link_count`.
- `POST /api/keys` — Create a Daughter key (`{ name, bound_ips?, allowed_groups? }`). Returns credentials once.
- `PATCH` / `PUT /api/keys/{id}` — Update `name` (Daughter keys only; Master rename returns `403 Forbidden`) and/or `bound_ips` (`null` clears).
- `POST /api/keys/{id}/rotate` — Rotate a Daughter key's raw API bearer token (returns `api_key` and `plaintext_key`; refused with `403` for the Master key).
- `POST /api/keys/{id}/rotate-secret` — Rotate a Daughter key's HMAC signing secret (refused with `403` for the Master key).
- `DELETE /api/keys/{id}?reassign_to=<uuid>` — Atomically delete non-Master key (`403` for Master; `409 Conflict` with `owned_link_count` + `owned_links` summary if links exist and `reassign_to` is omitted).
- `GET /api/keys/{id}/groups` | `POST /api/keys/{id}/groups` | `DELETE /api/keys/{id}/groups/{permission_id}` — Manage Vault `whitelist` group grants for Daughter keys.
