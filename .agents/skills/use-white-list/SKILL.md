---
name: use-white-list
description: Operate and configure simply_white_list via its CANONICAL_V1 HMAC-SHA256 API, manage invitation links, API keys, Vault group grants, dual-stack probing, and reverse-proxy network boundaries.
---

# `simply_white_list` Operator & Integration Skill

Use this skill when configuring `simply_white_list`, issuing or revoking invitation links, managing Master/Daughter API keys, or integrating with `simply_ip_vault` and a reverse proxy.

---

## 1. Network Boundaries & Ingress (`isolate` vs `ext`)

- **`isolate` (Internal East-West Network):**
  - Connects `simply_white_list` to `simply_ip_vault` (`VAULT_BASE_URL=http://simply-ip-vault:3000`).
  - All Vault reads (`GET /api/groups`), writes (`POST /api/ips`), and expiration deletions (`DELETE /api/ips`) are signed with `CANONICAL_V1` using `VAULT_API_KEY` and `VAULT_SIGNING_SECRET`.
  - Keep `simply_ip_vault` on `isolate` only; never expose Vault directly to visitors.
- **`ext` (Reverse-Proxy Ingress Network):**
  - Routes public visitor paths (`/l/{token}`, `/public/links/{token}`, `/public/links/{token}/submit`, `/public/probe`), optional dual-stack probe hostnames (`IPV4_PROBE_URL`, `IPV6_PROBE_URL`), health endpoints (`/health`, `/ready`), and the admin WebUI/API (`/`, `/static/*`, `/api/*`).
  - Configure `TRUSTED_PROXIES` with the reverse proxy's IP, CIDR (for example `192.0.2.10/32`), or Docker service name so `X-Forwarded-For` / `X-Real-IP` headers are honored only from trusted peers.
  - Note: `simply_white_list` does not act as a Traefik ForwardAuth server itself; it registers visitor IPs into `simply_ip_vault` whitelist groups for downstream firewall consumers (`simply_ip_exporter`, `simply_ip_sync`, `simply_hook_executor`).

---

## 2. `CANONICAL_V1` Authentication & `OriginalUri`

Every `/api/*` request requires three headers:

- `X-API-Key`: Key token (`swl_...` or configured `INITIAL_MASTER_KEY`).
- `X-Timestamp`: Unix epoch seconds as a decimal string (accepted within `±300s`; sign the exact string sent).
- `X-Signature-256`: `sha256=<lowercase_hex>` of HMAC-SHA256 over:

```text
METHOD
PATH_AND_QUERY
TIMESTAMP
RAW_BODY
```

- **`OriginalUri` Rule:** Inside Axum's `.nest("/api", ...)`, `auth_middleware` extracts `OriginalUri`, so `PATH_AND_QUERY` MUST include the `/api` prefix and any query string (for example `/api/links?limit=50`).
- **Reverse-Proxy Subpath:** When mounted under a proxy subpath (for example `https://whitelist.example.com/swl/`), HTTP requests go to `/swl/api/...` (`requestBase()`), while `PATH_AND_QUERY` in the HMAC signature uses `/api/...` (`signingBase()`).
- **Anti-Replay:** `ReplayGuard` tracks binary HMAC digests for `2 * 300s` and unrecords on `5xx` responses so transient server errors can be retried with a fresh timestamp.

Example `CANONICAL_V1` request:

```bash
TS=$(date +%s)
TARGET="/api/auth/me"
SIG=$(printf 'GET\n%s\n%s\n' "$TARGET" "$TS" | openssl dgst -sha256 -hmac "$SWL_SECRET" | sed 's/^.*= //')
curl -sS -H "X-API-Key: $SWL_KEY" -H "X-Timestamp: $TS" -H "X-Signature-256: sha256=$SIG" \
  "https://whitelist.example.com${TARGET}"
```

---

## 3. Invitation Link Lifecycle (Create, List, Revoke, Claim)

### Authenticated Management (`/api/links`)

- **List Vault whitelist groups:** `GET /api/vault-groups` (Daughter keys see only their granted `whitelist` groups; `banlist` groups are never exposed or targetable).
- **Create link:** `POST /api/links`
  ```json
  {
    "group_name": "guests_whitelist",
    "cause_note": "Partner VPN",
    "welcome_message": "Access granted.",
    "ttl_hours": 24,
    "max_uses": 1,
    "whitelist_duration_days": 1,
    "allow_private_ips": false
  }
  ```
- **List / Inspect / Revoke / Delete:**
  - `GET /api/links` (supports `status`, `group_name`, `owner_key_id`, `limit`, `offset`; Daughter keys see only their own links)
  - `GET /api/links/{id}`
  - `POST /api/links/{id}/revoke`
  - `DELETE /api/links/{id}`

### Public Visitor Claim Flow

1. Visitor opens `GET /l/{token}` (HTML page).
2. Frontend calls `GET /public/links/{token}`:
   - Returns link metadata and a single-use `probe_challenge` (plus `ipv4_probe_url` / `ipv6_probe_url` if configured).
   - `welcome_message` and `group_name` stay hidden until submission succeeds.
3. Optional dual-stack probing:
   - Browser fetches `GET https://probe4.example.com/public/probe?challenge=<CHALLENGE>` and `GET https://probe6.example.com/public/probe?challenge=<CHALLENGE>`.
   - Each returns a signed `proof_token` bound to that `challenge` and IP family (`v4` `/32` or `v6` `/64`).
   - `PROBE_ALLOWED_ORIGIN` must be an explicit origin such as `https://whitelist.example.com` (wildcards are ignored).
4. Visitor submits `POST /public/links/{token}/submit`:
   - Payload: `{"visitor_name": "...", "v4_proof_token": "...", "v6_proof_token": "..."}` (proof tokens optional when using direct connection fallback).
   - Atomically reserves a `used_count` slot; rolls back cleanly if `simply_ip_vault` rejects or fails.
   - Normalizes IPv4 to `/32` (for example `198.51.100.10/32`) and IPv6 to `/64` (for example `2001:db8:abcd::/64`).
   - Reveals `welcome_message` and `applied_cause` (`<visitor_name> | <cause_note> | key: <owner_key_name>`) on `200 OK`.

---

## 4. API Keys, Grants & Maintenance (Master-Only)

- **Keys:** `GET /api/keys`, `POST /api/keys`, `PATCH /api/keys/{id}` (update `name` or `bound_ips`), `DELETE /api/keys/{id}?reassign_to=<uuid>` (`409 Conflict` if the key owns links without `reassign_to`).
- **Rotation:** `POST /api/keys/{id}/rotate`, `POST /api/keys/{id}/rotate-secret`.
- **Group Permissions:** `GET /api/keys/{id}/groups`, `POST /api/keys/{id}/groups`, `DELETE /api/keys/{id}/groups/{permission_id}`.
- **Expiring Grants & Cleanup:**
  - `GET /api/grants` lists pending finite expirations (`whitelist_grants`).
  - `POST /api/grants/{id}/revoke` deletes the IP from `simply_ip_vault` (`DELETE /api/ips`) and removes the DB row.
  - `POST /api/maintenance/cleanup` triggers an immediate expiration + audit-log purge sweep.
- **Audit & Settings:** `GET /api/audit-logs`, `GET /api/settings`.

---

## 5. Safety Guardrails

- **Master Key Integrity (`MasterPin`):** Only one `is_master = true` key can exist (enforced by DB `master_marker` unique index and runtime `MasterPin`). Master keys cannot be promoted, renamed, rotated via API, or deleted (`403 Forbidden`).
- **RBAC Precedence:** Daughter `vault_group_permissions` are checked before querying `simply_ip_vault` so Daughter keys cannot probe ungranted group names.
- **Bogon & Private IP Policy:** Loopback, link-local, documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), multicast, unspecified, and broadcast ranges are always rejected. Private ranges (`RFC1918`, `CGNAT`, `ULA`) are allowed only when `allow_private_ips=true` on the link.
- **Encryption at Rest & Rate Limits:** Set `WHITELIST_ENCRYPTION_KEY` (64 hex chars) for `XChaCha20-Poly1305` sealing of signing secrets and link tokens; tune `PUBLIC_RATE_LIMIT_PER_MINUTE` and `API_RATE_LIMIT_PER_MINUTE` for brute-force protection.
