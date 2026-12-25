# RBAC Model (`simply_white_list`)

Defines the role hierarchy, `MasterPin` runtime and schema invariants, `vault_group_permissions` precedence rules, `banlist` prohibition, and route authorization matrix for `simply_white_list`.

---

## 1. Principals & Authentication Boundary

| Principal | Auth Mechanism | Notes |
| :--- | :--- | :--- |
| **`Master`** | `CANONICAL_V1` HMAC-SHA256 (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) | Sole row matching both DB `is_master = true` and immutable runtime `MasterPin`. |
| **`Daughter`** | `CANONICAL_V1` HMAC-SHA256 (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) | Delegated API key created by `Master` with `is_master = false` and optional `vault_group_permissions`. |
| **`public-visitor`** | Unauthenticated (`/l/{token}` and `/public/*` are rate-limited per client IP; `/public/probe` validates a single-use `challenge` and mints an HMAC `proof_token` verified on `POST /public/links/{token}/submit`) | Accesses only health probes, static assets, `/l/{token}`, and `/public/*` (probes and static assets bypass `public_rate_limit_middleware`). |

All `/api/*` callers are additionally checked against:
- `X-Timestamp` replay window (`±300s`) and digest-based single-use `ReplayGuard`.
- Optional per-key `bound_ips` allowlist resolved strictly via `TRUSTED_PROXIES` right-to-left peeling over `X-Forwarded-For` with `X-Real-IP` fallback when all forwarded hops are trusted (`403 Forbidden` on mismatch).
- Strict JSON decoding (`deny_unknown_fields`), preventing `is_master` injection on key creation or update payloads.

---

## 2. `MasterPin` Single-Master Invariant

`simply_white_list` enforces a strict single-Master invariant across both SQL storage and process memory:

1. **Schema guard**: `idx_api_keys_master_marker` (standard `UNIQUE` index over the generated nullable column `master_marker`, defined as `CASE WHEN is_master THEN 1 ELSE NULL END`) guarantees at most one row can hold Master status at the database level. Startup aborts if the index is absent or if more than one row reports `is_master = true`.
2. **Process-lifetime pin**: `MasterPin` wraps an immutable `Arc<OnceLock<Uuid>>` with no runtime re-election or setter. It is initialized once during startup (from the existing Master row or newly bootstrapped Master key).
3. **Silent demotion on mismatch**: If an authenticated row carries `is_master = true` in the database for a UUID that does not match `MasterPin::get()`, `MasterPin::authenticate()` logs a security alert and **silently demotes** `caller.is_master = false` for the request rather than granting privilege or exposing a pre-auth `403` oracle.
4. **Master protection via API**: Even authenticated as `Master`, the API refuses mutations that would rename, rotate, or delete the Master key:
   - Renaming the Master key (`PATCH`/`PUT /api/keys/{master_id}` with a changed `name`) -> `403 Forbidden` (updating `bound_ips` or keeping `name` unchanged succeeds with `200 OK`).
   - Rotating the Master bearer token (`POST /api/keys/{master_id}/rotate`) -> `403 Forbidden`.
   - Rotating the Master signing secret (`POST /api/keys/{master_id}/rotate-secret`) -> `403 Forbidden`.
   - Deleting the Master key (`DELETE /api/keys/{master_id}`) -> `403 Forbidden`.
   - Adding per-group grants to the Master key (`POST /api/keys/{master_id}/groups`) -> `400 Bad Request` (`Master key inherently accesses every Vault whitelist group`). `GET /api/keys/{master_id}/groups` returns `200 []`, and `DELETE /api/keys/{master_id}/groups/{permission_id}` returns `404` when absent.

---

## 3. Route Authorization Matrix

| Route | `public-visitor` | `Daughter` | `Master` | Scoping / Special Rules |
| :--- | :--- | :--- | :--- | :--- |
| `GET /health`, `/healthz` | `200` | `200` | `200` | Unauthenticated liveness probe (not rate-limited). |
| `GET /ready`, `/readyz` | `200` / `503` | `200` / `503` | `200` / `503` | Unauthenticated readiness probe (`MasterPin` + DB check; not rate-limited). |
| `GET /`, `GET /static/*` | `200` | `200` | `200` | Static Breeze Dark SPA assets (not rate-limited; auth enforced when calling `/api/*`). |
| `GET /l/{token}` | `200` / `400` | `200` / `400` | `200` / `400` | Serves neutral visitor portal HTML; validates token syntax (`public_rate_limit_middleware`). |
| `GET /public/links/{token}` | `200` / `400` / `404` | `200` / `400` / `404` | `200` / `400` / `404` | Omits `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name`. |
| `GET` / `OPTIONS /public/probe` | `200` / `204` / `400` | `200` / `204` / `400` | `200` / `204` / `400` | Validates single-use `challenge` and mints HMAC `proof_token`; rejects resolved bogon IPs (loopback, unspecified, link-local, documentation, multicast, broadcast, IPv4-mapped v6) with `400`. |
| `POST /public/links/{token}/submit` | `200` / `400` / `403` / `404` / `410` | `200` / `400` / `403` / `404` / `410` | `200` / `400` / `403` / `404` / `410` | Verifies `proof_token`s and re-checks live `owner_key_id` permission in `vault_group_permissions` (`403` if owner key deleted or group revoked; `502`/`503` on Vault/DB errors). |
| `GET /api/auth/me` | `401` | `200` | `200` | Returns caller tier (`is_master`), `bound_ips`, granted groups, and link limits. |
| `GET /api/vault-groups` | `401` | `200` (scoped) | `200` (all `whitelist`) | Intersection with `vault_group_permissions` (matched by `vault_group_name`) for `Daughter`; `banlist` always excluded. |
| `POST /api/links` | `401` | `201` / `403` / `400` | `201` / `400` | `Daughter` requires grant (`403`); unknown or `banlist` group rejected (`400`); TTL/use/retention ceilings enforced (`MASTER_BYPASS_LINK_LIMITS=true` relaxes configured ceilings for `Master`, while hard bounds of 10-year TTL and `0..=3650` retention days still apply). |
| `GET /api/links` | `401` | `200` (own) / `403` | `200` (all) | `Daughter` querying another `owner_key_id` receives `403 Forbidden`. |
| `GET /api/links/{id}`, `POST .../revoke`, `DELETE ...` | `401` | `200` (own) / `404` | `200` (all) / `404` | Non-owner `Daughter` receives `404 Not Found` (avoids cross-key link existence oracle). |
| `GET /api/grants`, `POST /api/grants/{id}/revoke` | `401` | `403` | `200` / `404` | Master-only pending Vault expiration queue. |
| `POST /api/maintenance/cleanup` | `401` | `403` | `200` | Master-only immediate sweep + aged `audit_logs` purge + `MAINTENANCE_CLEANUP` audit entry. |
| `GET /api/keys`, `POST /api/keys`, `PATCH`/`PUT`/`DELETE /api/keys/{id}`, `rotate`, `rotate-secret` | `401` | `403` | `200`/`201` (`403` on Master rename/rotate/delete, `409` on un-reassigned delete) | Master-only key lifecycle; `PATCH`/`PUT` allows Master `bound_ips` update; `DELETE` with owned links requires `?reassign_to=<uuid>`. |
| `GET`/`POST /api/keys/{id}/groups`, `DELETE /api/keys/{id}/groups/{permission_id}` | `401` | `403` | `200`/`201` (`400` on `POST` Master target, `banlist`, or unknown group; `409` on duplicate; `404` if missing) | Master-only delegation management (`GET` on Master returns `200 []`; `DELETE` returns `200` or `404`). |
| `GET /api/audit-logs` | `401` | `403` | `200` | Master-only paginated audit trail. |
| `GET /api/settings` | `401` | `403` | `200` | Master-only non-secret runtime settings and DB counters. |

---

## 4. `vault_group_permissions` Precedence

Permission checks follow these precedence rules:

1. **Authentication & `MasterPin`**: Caller identity and `is_master` flag are resolved and verified against `MasterPin` before any handler runs.
2. **Handler RBAC gate**: Master-only routes call `require_master()` and immediately return `403 Forbidden` for any `Daughter`.
3. **Group grant check before upstream Vault query (`POST /api/links`)**: For a `Daughter` key, `ensure_can_target_group()` checks `vault_group_permissions` **before** calling `simply_ip_vault`. Missing permission returns `403 Forbidden` immediately without probing Vault group existence.
4. **Live submission re-check (`POST /public/links/{token}/submit`)**:
   - When `link.owner_key_id` is `Some(owner_id)`, redemption verifies the owner row still exists and—when the owner is a `Daughter`—still holds a row in `vault_group_permissions` matching `vault_group_name == link.vault_group_name` **OR** (`vault_group_id IS NOT NULL AND vault_group_id == link.vault_group_id`) via `Condition::any()`. Revoking a `Daughter`'s group grant immediately invalidates unredeemed links owned by that key with `403 Forbidden`. *(Note: because the predicate uses `OR`, recreating a deleted Vault group under the same name with a new UUID would still match an unrevoked grant bearing the old name; `GET /api/vault-groups` matches by `vault_group_name` only.)*
   - Edge case: if `link.owner_key_id` is `None` (reachable only via out-of-band SQL key deletion triggering `ON DELETE SET NULL`, never via `DELETE /api/keys/{id}` which enforces reassignment), the handler currently falls back to `link.owner_key_name` instead of returning `403 Forbidden`.
5. **Ownership isolation on links**: `Daughter` keys see, revoke, and delete only links where `owner_key_id == caller.id`; cross-key access returns `404 Not Found` (`403 Forbidden` when explicitly passing a foreign `owner_key_id` filter).
6. **Reassignment continuity**: Deleting a `Daughter` key with `?reassign_to=<uuid>` atomically transfers link ownership to the target key; subsequent redemptions attribute `applied_cause` and permission checks to the new owner.

---

## 5. Strict `banlist` Prohibition

`simply_white_list` is strictly scoped to Vault `whitelist` groups and **can never** read, list, create links for, grant permissions on, or push entries to `banlist` (or any non-`whitelist`) groups in `simply_ip_vault`:

- `GET /api/vault-groups` filters upstream Vault groups to `group_type == "whitelist"` (case-insensitive) for both `Master` and `Daughter`.
- `require_whitelist_group()` / `resolve_whitelist_group()` reject any unknown group or non-`whitelist` group (including `banlist`) with `400 Bad Request` on `POST /api/links`, `POST /api/keys` (`allowed_groups`), and `POST /api/keys/{id}/groups`.
- Even `Master` cannot bypass the `whitelist`-only invariant (`MASTER_BYPASS_LINK_LIMITS` affects only TTL, `max_uses`, and retention ceilings).
- If a `Daughter` attempts to target an ungranted `banlist` group on `POST /api/links`, step 3 rejects it with `403 Forbidden` before upstream lookup; if a group were somehow present in `vault_group_permissions` and later turned non-`whitelist`, `resolve_whitelist_group()` rejects it with `400 Bad Request`.
- On `POST /public/links/{token}/submit`, the service relies on the `whitelist` validation performed at link creation and Vault's `POST /api/white` enforcement rather than re-listing Vault groups on every submission.
