[Documentation index](docs/INDEX.md) | [Project goals and network boundaries](docs/specs/GOALS.md) | [Features & REQs](docs/specs/FEATURES.md)

# Simply White List

A Rust (`axum` + `sea-orm`) invitation-link firewall self-registration service for the `simply_*` ecosystem, backed by [`simply_ip_vault`](../simply_ip_vault).

Operators (or delegated services using Daughter API keys) generate time-limited, usage-bounded invitation links scoped to specific `whitelist` groups in `simply_ip_vault`. When a guest opens a link and enters their name ("What is your name?"), the service detects their IPv4 (as `/32`) and IPv6 (normalized to `/64`), registers the addresses into the linked Vault whitelist group with full audit attribution, reveals the welcome message only after registration succeeds, and automatically removes temporary whitelist entries from the Vault via a daily scheduled cleanup sweep.

---

## Core Features

- **Invitation Links (`/l/{token}`)**
  - Configurable link TTL (`DEFAULT_LINK_TTL_HOURS=24`, `MAX_LINK_TTL_HOURS=72`) and usage limits (`DEFAULT_LINK_MAX_USES=1`, `MAX_LINK_MAX_USES=1`, or `0` for unlimited if enabled).
  - Atomic database reservation on link consumption (`UPDATE ... SET used_count = used_count + 1 WHERE ...`) with automatic slot rollback if Vault communication fails.
  - Welcome message and group identity stay hidden (`GET /public/links/{token}`) until submission actually succeeds (`POST /public/links/{token}/submit`).
- **IPv4 (`/32`) & IPv6 (`/64`) Detection & Local IP Policy**
  - IPv4 addresses are stored in `simply_ip_vault` as explicit `/32` CIDRs (`93.184.216.45/32`).
  - IPv6 addresses are masked and stored as `/64` prefixes (`2606:4700:4700:12::/64`).
  - **Loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), multicast, unspecified, broadcast, and reserved bogon ranges** are **always ignored/rejected** (aligned with `simply_ip_sync`).
  - **Private / local addresses (`RFC1918`, `CGNAT 100.64.0.0/10`, `ULA fc00::/7`)** are governed **per link** via `allow_private_ips` (default `false`; set at link generation time).
- **Optional Challenge-Bound Dual-Stack Probing (`IPV4_PROBE_URL` & `IPV6_PROBE_URL`)**
  - Dual-stack probe endpoints are **completely optional** and not required to run the service.
  - When active, each `GET /public/links/{token}` response mints a single-use `probe_challenge` tied to that link and appended to probe URLs, preventing probe proof replay or cross-session splicing.
  - Without probe URLs, `simply_white_list` detects the visitor's direct connection IP (via `ConnectInfo` / `TrustedProxies`).
  - See [Dual-Stack Setup (Optional)](#dual-stack-setup-optional) below to detect both IPv4 and IPv6 simultaneously.
- **Automatic Daily Vault Expiration Cleanup (Daily `05:00` Sweep) & Audit Log Retention**
  - Each link specifies `whitelist_duration_days` (`0` = permanent/infinite; `N >= 1` = `N` days + remaining window until the next daily cleanup cutoff at `WHITELIST_CLEANUP_HOUR:WHITELIST_CLEANUP_MINUTE`, defaulting to `05:00` UTC).
  - Space-optimized tracking: `whitelist_grants` stores strictly finite `(target_address, vault_group_id, vault_group_name, expires_at)` pairs pending deletion (persisting independently of link deletion and surviving upstream group renames via `group_id`). Infinite grants store zero rows and cancel any pending expiration for the same `(ip, group)`, while overlapping finite submissions extend `expires_at` to the maximum deadline.
  - A background daily cron worker (plus startup catch-up sweep) deletes expired entries from `simply_ip_vault` via `DELETE /api/ips` (using `group_id` when recorded), prunes completed rows from DB, and sweeps aged `audit_logs` past `AUDIT_LOG_RETENTION_DAYS`.
- **Vault Cause Attribution**
  - Vault records receive `cause`: `<visitor_name> | <cause_note> | key: <owner_key_name>` (or `<visitor_name> | key: <owner_key_name>` if `cause_note` is empty).
- **Strict RBAC & `CANONICAL_V1` Authentication**
  - Master-only identity bootstrapped at startup (`MasterPin` backed by immutable `OnceLock` + SQL `master_marker` unique partial index guarantees only one Master key can exist).
  - Master key manages Daughter API keys and grants/revokes per-key `vault_group_permissions` (`whitelist` groups only; `banlist` groups can never be targeted). Master credentials cannot be renamed, rotated via API, or deleted (`403 Forbidden`).
  - All `/api/*` calls require `X-API-Key`, `X-Timestamp` (±300s, raw string signed), and `X-Signature-256` (`sha256=HMAC(secret, "METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY")`) with binary-digest anti-replay (`2 * max_age` retention + `5xx` `unrecord`), per-IP rate limiting, and optional `bound_ips` CIDR/hostname ACLs.
- **SQL-Agnostic Persistence & Encrypted Secrets**
  - Built on `SeaORM` (`sqlite` WAL two-phase startup + `Immediate` write transactions, `postgres`, and `mysql` drivers compiled in).
  - Stored signing secrets and shareable link tokens are encrypted at rest with `XChaCha20-Poly1305` when `WHITELIST_ENCRYPTION_KEY` is configured (`64` hex characters) and verified at boot via `check_key_canary`. Container runs non-root (`UID/GID 1129:1129`).
- **KDE Plasma Dark WebUI (`/`)**
  - Vanilla HTML/CSS/JS administrative console supporting Whitelist Links, Vault Expirations (Master-only manual revocation & cleanup trigger), API Keys, Audit Logs, and Settings, plus reverse-proxy subpath detection.

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env  # or export required env vars
docker compose up -d --build
```

The service listens on port **`3004`** by default:
- Admin WebUI: `http://localhost:3004/`
- Health checks: `GET /health`, `GET /ready`

On first start against an empty database, the container logs the bootstrapped **Master API Key** and **Signing Secret** once. Keep them safe (or supply `INITIAL_MASTER_KEY` / `INITIAL_MASTER_SIGNING_SECRET` only in automated CI/E2E runs).

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BIND_HOST` / `HOST` | `0.0.0.0` | Listen address (`BIND_HOST` takes precedence over `HOST`). |
| `PORT` | `3004` | HTTP listen port. |
| `DATABASE_URL` | `sqlite://simply_white_list.db?mode=rwc` | `SeaORM` database URL (`_FILE` / `/run/secrets/database_url` supported). |
| `STATIC_DIR` | `static` | Directory serving WebUI assets. |
| `WHITELIST_ENCRYPTION_KEY` | *(unset -> plaintext dev mode)* | Strict 64-hex key (`SIGNING_SECRET_KEY`, `_FILE`, `/run/secrets/` supported) enabling `XChaCha20-Poly1305` encryption at rest. Verified against existing DB rows on startup. |
| `VAULT_BASE_URL` | *(unset)* | URL of linked `simply_ip_vault` (e.g. `http://simply-ip-vault:3000`). |
| `VAULT_API_KEY` | *(unset)* | API key in `simply_ip_vault` (`_FILE` / `/run/secrets/` supported). |
| `VAULT_SIGNING_SECRET` | *(unset)* | Matching HMAC signing secret (`_FILE` / `/run/secrets/` supported). |
| `VAULT_TIMEOUT_SECONDS` | `10` | HTTP request timeout for Vault calls (`1..=60`, redirects disabled). |
| `VAULT_DELETE_HARD` | `false` | If `true`, expired/revoked grants send `hard=true` to Vault `DELETE /api/ips`. |
| `DEFAULT_LINK_TTL_HOURS` | `24` | Default link expiration in hours (`>= 1`). |
| `MAX_LINK_TTL_HOURS` | `72` | Maximum link expiration in hours allowed to keys. |
| `DEFAULT_LINK_MAX_USES` | `1` | Default uses per link (`0` = unlimited). |
| `MAX_LINK_MAX_USES` | `1` | Max uses allowed per link (`0` = allow unlimited links). |
| `DEFAULT_WHITELIST_DURATION_DAYS` | `1` | Default visitor IP retention (`0` = infinite, `N >= 1` = `N` days + remaining window until daily cleanup). |
| `MAX_WHITELIST_DURATION_DAYS` | `0` | Max retention days allowed (`0` = allow infinite grants). |
| `WHITELIST_CLEANUP_HOUR` | `5` | Daily cleanup cron hour (`0..=23`, UTC). |
| `WHITELIST_CLEANUP_MINUTE` | `0` | Daily cleanup cron minute (`0..=59`). |
| `AUDIT_LOG_RETENTION_DAYS` | `365` | Audit log retention in days (`0` disables pruning). |
| `MASTER_BYPASS_LINK_LIMITS` | `false` | Allows Master key links to exceed `MAX_LINK_*` / `MAX_WHITELIST_DURATION_DAYS`. |
| `IPV4_PROBE_URL` | *(unset)* | **Optional.** Public IPv4-only URL pointing to `/public/probe`. |
| `IPV6_PROBE_URL` | *(unset)* | **Optional.** Public IPv6-only URL pointing to `/public/probe`. |
| `PROBE_ALLOWED_ORIGIN` | *(unset — CORS off)* | Explicit `http(s)://host[:port]` CORS `Access-Control-Allow-Origin` returned by `/public/probe` (wildcards ignored). |
| `PROBE_TOKEN_TTL_SECONDS` | `120` | Validity window (`15..=900`) for signed probe proof tokens. |
| `PROBE_SIGNING_SECRET` | *(derived from encryption key)* | Optional explicit HMAC secret (`_FILE` / `/run/secrets/` supported). |
| `PUBLIC_RATE_LIMIT_PER_MINUTE` | `180` | Max requests per client IP per minute across `/public/*` and `/l/*`. |
| `API_RATE_LIMIT_PER_MINUTE` | `300` | Max requests per client IP per minute across `/api/*`. |
| `TRUSTED_PROXIES` | *(empty — trust nothing)* | Comma-separated proxy IPs, CIDRs, or Docker hostnames allowed to supply `X-Forwarded-For` / `X-Real-IP`. |
| `BOOTSTRAP_SUBNET` | *(unrestricted)* | Optional `bound_ips` restriction applied to the bootstrapped Master key. |
| `INITIAL_MASTER_KEY` / `INITIAL_MASTER_SIGNING_SECRET` | *(random)* | Deterministic 64-hex bootstrap credentials (`_FILE` / `/run/secrets/` supported) for automated testing/CI only. |

---

## Dual-Stack Setup (Optional)

In standard HTTP, a visitor's browser opens **either** an IPv6 or IPv4 TCP connection to your site, so a single URL only observes one IP family directly.

Deploying dual-stack probing is **completely optional**. If you leave `IPV4_PROBE_URL` and `IPV6_PROBE_URL` unset, `simply_white_list` automatically detects whichever IP family the visitor connects with (IPv4 `/32` or IPv6 `/64`) and displays *"Direct connection fallback"* in the visitor UI.

If you want to capture **both** IPv4 and IPv6 simultaneously:
1. Configure two DNS hostnames routed to this same `simply_white_list` instance:
   - `ipv4.whitelist.example.com` -> **`A` record only** (no `AAAA` record)
   - `ipv6.whitelist.example.com` -> **`AAAA` record only** (no `A` record)
2. Set the environment variables:
   ```env
   IPV4_PROBE_URL=https://ipv4.whitelist.example.com/public/probe
   IPV6_PROBE_URL=https://ipv6.whitelist.example.com/public/probe
   PROBE_ALLOWED_ORIGIN=https://whitelist.example.com
   ```
3. When a visitor opens `/l/{token}`, `link.js` fetches both URLs via `fetch()` in parallel. Each endpoint returns an HMAC-signed proof token bound to the detected family and normalized address (`/32` or `/64`), which the browser submits alongside the visitor's name so spoofed proof tokens are impossible.

---

## Local Development & Verification

```bash
# Lint with pedantic clippy
cargo clippy --all-targets -- -D warnings

# Run unit, source hygiene, JS parse & mock-Vault integration tests
cargo test

# Pre-push checks (enable the Git hook with git config core.hooksPath .githooks)
./scripts/pre_push.sh

# Executable STDD black-box API + headless Chromium CDP suite
./scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 CHROMIUM_NO_SANDBOX=1 python3 -B tests_blackbox/run_blackbox.py --build

# Full live end-to-end suite (compiles & boots real simply_ip_vault + simply_white_list + cargo audit)
./scripts/test_e2e.sh
```

See also:
- [Documentation Index](docs/INDEX.md)
- [Operator Skill](.agents/skills/use-white-list/SKILL.md)
- [FEATURES.md](docs/specs/FEATURES.md)
- [API_REFERENCE.md](docs/contracts/API_REFERENCE.md)
- [SCHEMA.MD](docs/contracts/SCHEMA.MD)
- [UI_CONTRACT.md](docs/contracts/UI_CONTRACT.md)
- [FILE_MAP.MD](docs/architecture/FILE_MAP.MD)
- [AGENT.MD](AGENT.MD)

---

## Last Update
2026-12-15
- Reorganized durable documentation under indexed [`docs/INDEX.md`](docs/INDEX.md) (`docs/specs/`, `docs/contracts/`, `docs/architecture/`) keeping only [`README.md`](README.md) and [`AGENT.MD`](AGENT.MD) at repository root.
- Added STDD v1.3.0 specification ([`docs/specs/FEATURES.md`](docs/specs/FEATURES.md), [`docs/contracts/UI_CONTRACT.md`](docs/contracts/UI_CONTRACT.md)), AST traceability gate ([`scripts/verify_req_traceability.sh`](scripts/verify_req_traceability.sh)), strictly black-box API + Chromium CDP acceptance suite (`tests_blackbox/`), and multi-stage CI workflow (`.github/workflows/ci.yml`).
- Aligned WebUI `.identity-pill`, opacity-only `fadeIn`, and elevated modal/login Breeze Dark surfaces (`#383e45` / `#565b63`).
