# API Reference (`simply_white_list`)

All `/api/*` endpoints require `CANONICAL_V1` authentication headers:
- `X-API-Key`: bearer token (`swl_...`)
- `X-Timestamp`: Unix epoch seconds (`±300s`)
- `X-Signature-256`: `sha256=<hex>` HMAC-SHA256 over `"METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY"`

---

## Health & Readiness (Unauthenticated)
- `GET /health` | `GET /healthz` -> `200 OK` (`{"status":"ok"}`)
- `GET /ready` | `GET /readyz` -> `200 OK` when DB responds, otherwise `503 Service Unavailable`.

## Public Visitor Endpoints (Unauthenticated)
- `GET /l/{token}` — Serves `static/link.html` (neutral visitor form).
- `GET /public/probe` (also `OPTIONS /public/probe`) — Returns `{ family: "v4"|"v6", normalized_ip, issued_at, expires_at, proof_token }` with CORS headers (`PROBE_ALLOWED_ORIGIN`). Loopback/link-local peers return `400`.
- `GET /public/links/{token}` — Returns non-sensitive status `{ status, active, expires_at, remaining_uses, ipv4_probe_url, ipv6_probe_url }`. Omits `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name`.
- `POST /public/links/{token}/submit` — Body: `{ visitor_name, v4_proof_token?, v6_proof_token? }`.
  - Validates link status/TTL/uses atomically.
  - Verifies optional signed proof tokens + resolves direct client IP fallback.
  - Enforces `link.allow_private_ips` (loopback/link-local always ignored).
  - Pushes IPv4 (`/32`) and/or IPv6 (`/64`) to `simply_ip_vault` `POST /api/white`, inserts `link_usages`, synchronizes compact expiration schedule `(target_address, vault_group_name, expires_at)` in `whitelist_grants` (only for finite retention; infinite grants never insert and clear any pending timer), and returns `200` with `{ status: "whitelisted", visitor_name, detected_ipv4, detected_ipv6, whitelist_duration_days, whitelist_expires_at, applied_cause, welcome_message, warnings }`.

## Identity & Settings
- `GET /api/auth/me` — Returns `{ id, name, prefix, is_master, bound_ips, granted_vault_groups, link_limits }`.
- `GET /api/vault-groups` — Lists available `whitelist` groups from Vault (Master sees all `whitelist` groups; Daughter sees intersection with granted permissions).
- `GET /api/settings` *(Master only)* — Returns non-secret runtime config (`vault_configured`, probe URLs, TTL/use/retention ceilings, cleanup schedule, `encryption_at_rest`, etc.).
- `GET /api/audit-logs` *(Master only)* — Filterable paginated audit trail (`?action=...&limit=...&offset=...`).

## Whitelist Links (`Master` & `Daughter`, scoped by ownership)
- `POST /api/links` — Create link (`{ group_name, cause_note?, welcome_message, allow_private_ips?, whitelist_duration_days?, ttl_hours?, ttl_seconds?, max_uses? }`). Returns `201`.
- `GET /api/links` — List links (`?owner_key_id=...&status=...&limit=...&offset=...`).
- `GET /api/links/{id}` — Link summary + `usages[]`.
- `POST /api/links/{id}/revoke` — Mark link revoked immediately.
- `DELETE /api/links/{id}` — Delete link (any finite `(target_address, vault_group_name)` entries in `whitelist_grants` persist independently until scheduled Vault expiration).

## Scheduled Vault Expirations & Maintenance *(Master Only)*
- `GET /api/grants` — List pending scheduled Vault deletions (`?group_name=...&status=upcoming|due&limit=...&offset=...`). Infinite whitelists and already-cleaned/revoked entries are not retained.
- `POST /api/grants/{id}/revoke` — Immediately delete `(target_address, vault_group_name)` from `simply_ip_vault` and remove the row from `whitelist_grants`.
- `POST /api/maintenance/cleanup` — Run an immediate expiration cleanup sweep and return `{ checked, removed_from_vault, failed }`.

## API Key & Group Permission Management *(Master Only)*
- `GET /api/keys` — List all keys + granted groups + owned link count.
- `POST /api/keys` — Create a Daughter key (`{ name, bound_ips?, allowed_groups? }`). Returns credentials once.
- `PATCH /api/keys/{id}` — Update `name` and/or `bound_ips` (`null` clears).
- `POST /api/keys/{id}/rotate` — Rotate raw API bearer token.
- `POST /api/keys/{id}/rotate-secret` — Rotate HMAC signing secret.
- `DELETE /api/keys/{id}?reassign_to=<uuid>` — Delete non-Master key (`409 Conflict` with `owned_link_count` if links exist and `reassign_to` is omitted).
- `GET /api/keys/{id}/groups` | `POST /api/keys/{id}/groups` | `DELETE /api/keys/{id}/groups/{permission_id}` — Manage Vault `whitelist` group grants for Daughter keys.
