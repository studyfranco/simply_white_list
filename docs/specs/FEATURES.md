# `simply_white_list` — Executable Feature Specification (`FEATURES.md`)

Authoritative STDD v1.3.0 specification for `simply_white_list`. Every active `REQ-XXX` below maps bidirectionally (100% coverage, zero orphans) to black-box acceptance tests in `tests_blackbox/` enforced by `scripts/verify_req_traceability.sh`.

---

## 1. Service Health & Authentication Foundation

### REQ-001 Unauthenticated Liveness and Readiness Probes
The HTTP service shall expose unauthenticated `/health`, `/healthz`, `/ready`, and `/readyz` endpoints verifying process liveness and live database + `MasterPin` readiness.
```gherkin
Given simply_white_list is booted with an initialized database and pinned Master key
When an unauthenticated client sends GET /health, GET /healthz, GET /ready, or GET /readyz
Then /health and /healthz return HTTP 200 with {"status":"ok","service":"simply_white_list"}
And /ready and /readyz return HTTP 200 with {"status":"ready","service":"simply_white_list"}
```

### REQ-002 CANONICAL_V1 HMAC-SHA256 Authentication, ReplayGuard, OriginalUri & Strict JSON
All `/api/*` endpoints shall require `X-API-Key`, `X-Timestamp` (UTC Unix seconds within +/-300s), and `X-Signature-256: sha256=<hex>` over `<METHOD>\n<ORIGINAL_URI_PATH_AND_QUERY>\n<TIMESTAMP>\n<RAW_BODY_UTF8>`, enforce single-use replay protection, enforce `bound_ips` with `TRUSTED_PROXIES`, and reject unknown JSON fields.
```gherkin
Given a caller accesses any /api/* endpoint
When authentication headers are missing, expired (>300s skew), replayed with identical (key, timestamp, signature), or invalid
Then the service returns HTTP 401 before invoking any handler
And unknown JSON body fields are rejected cleanly with HTTP 400 or 422
And OriginalUri ensures reverse-proxy mounted prefixes match the canonical signed target
```

### REQ-003 Single MasterPin, Master Immutability & Group-Precedence RBAC
Database and runtime startup shall pin a sole Master API key via `MasterPin`, reject renaming/rotating/deleting the Master key (`403 Forbidden`), reject non-Master access to Master-only routes (`403 Forbidden`), enforce Daughter `vault_group_permissions` before querying Vault, and forbid targeting Vault `banlist` groups.
```gherkin
Given a Master key and a Daughter key granted only one whitelist group
When the Master key attempts to rename, rotate, or delete itself
Then the service rejects with HTTP 403 Forbidden
When the Daughter key accesses GET /api/keys, GET /api/grants, GET /api/settings, GET /api/audit-logs, or creates a link for an ungranted/banlist group
Then the service rejects with HTTP 403 Forbidden before calling simply_ip_vault for ungranted group details
```

---

## 2. API Key & Vault Group Delegation

### REQ-004 Daughter Key CRUD, Rotation, Reassignment & Group Scopes
The Master key shall create, list, update (`PATCH`/`PUT`), rotate key ID, rotate signing secret, manage `vault_group_permissions` (`GET`/`POST`/`DELETE /api/keys/{id}/groups`), and delete Daughter keys (requiring `reassign_to` with `409 Conflict` when links exist).
```gherkin
Given a signed-in Master caller
When they create a Daughter key with bound_ips and allowed_groups, update it, rotate both key and signing secret, and grant/revoke a whitelist group
Then prior credentials fail immediately with 401 and rotated credentials authenticate cleanly
When deleting a Daughter key owning whitelist links without reassign_to
Then HTTP 409 Conflict is returned with owned_link_count
And DELETE /api/keys/{id}?reassign_to={target_id} transfers link ownership and deletes the key
```

### REQ-005 Vault Whitelist Group Discovery Filtering
Authenticated callers (`GET /api/vault-groups`) shall retrieve Vault `whitelist` groups (never `banlist` groups), scoped to all `whitelist` groups for Master or intersection with `vault_group_permissions` for Daughter keys.
```gherkin
Given simply_ip_vault holds both whitelist and banlist groups
When Master and scoped Daughter keys query GET /api/vault-groups
Then banlist groups never appear in either response
And the Daughter key sees only whitelist groups explicitly granted to it
```

---

## 3. Invitation Links & Public Visitor Flows

### REQ-006 Whitelist Link Lifecycle & Cross-Daughter Ownership Isolation
Master and permitted Daughter keys shall create (`201 Created`), list (`GET /api/links`), inspect (`GET /api/links/{id}`), revoke (`POST /api/links/{id}/revoke`), and delete (`DELETE /api/links/{id}`) invitation links respecting TTL/max-use/duration bounds, while isolating Daughter keys to their own links (`404 NotFound` on cross-Daughter access).
```gherkin
Given two Daughter keys authorized on the same whitelist group
When Daughter A creates an invitation link via POST /api/links
Then GET /api/links/{id}, POST /api/links/{id}/revoke, and DELETE /api/links/{id} succeed for Daughter A and Master
And Daughter B receives HTTP 404 Not Found on Daughter A's link (anti-enumeration)
And creating a link with whitelist_duration_days or ttl_hours above system limits returns HTTP 400/422 for non-Master keys
```

### REQ-007 Public Visitor Portal & Non-Leaky Link Status
The service shall serve the public visitor HTML page at `GET /l/{token}` and expose `GET /public/links/{token}` returning non-sensitive status (`status`, `active`, `expires_at`, `remaining_uses`, `allow_private_ips`, optional probe challenge) while keeping `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name` hidden until redemption succeeds.
```gherkin
Given an active whitelist link token
When an unauthenticated visitor requests GET /l/{token} and GET /public/links/{token}
Then HTML 200 is served and public link JSON omits welcome_message, cause_note, vault_group_name, and owner_key_name
And unknown or revoked/expired tokens report non-active or 404/410 status without leaking sensitive configuration
```

### REQ-008 Challenge-Bound Dual-Stack IP Probe & CORS Policy
`GET /public/probe?challenge=<id>` (and `OPTIONS /public/probe`) shall validate the single-use `probe_challenge`, reject loopback/link-local/documentation/bogon peers (`400 Bad Request`), return signed HMAC `proof_token`s for valid IPv4 (`/32`) or IPv6 (`/64`) peers, and emit `Access-Control-Allow-Origin` strictly when `PROBE_ALLOWED_ORIGIN` matches an explicit origin.
```gherkin
Given PROBE_ALLOWED_ORIGIN is configured and GET /public/links/{token} minted a challenge
When a trusted proxy forwards an eligible peer IP (e.g. RFC1918 when testing probe or non-bogon IP) to GET /public/probe?challenge=<id>
Then HTTP 200 returns family, observed_ip, normalized_ip, is_private, and signed proof_token alongside exact Access-Control-Allow-Origin
When peer IP is loopback or RFC 5737 documentation CIDR or challenge is replayed/unknown
Then /public/probe rejects the request with HTTP 400
```

### REQ-009 Public Link Redemption, Normalization, Private-IP Gating & Vault Push
`POST /public/links/{token}/submit` shall normalize direct/probed IPv4 to `/32` and IPv6 to `/64`, always reject loopback/link-local/documentation/bogon addresses, enforce `allow_private_ips` strictly, atomically reserve a usage slot (rolling back on total Vault failure), push entries to `simply_ip_vault` `POST /api/white`, record audit attribution, and return the `welcome_message`.
```gherkin
Given an active link with allow_private_ips=true and finite whitelist_duration_days=1
When a visitor submits their name with detected private IPv4/IPv6 behind TRUSTED_PROXIES
Then POST /public/links/{token}/submit normalizes IPv4 to /32 and IPv6 to /64, pushes to Vault POST /api/white, increments used_count, and reveals welcome_message
When the same link is set to allow_private_ips=false and only private/bogon IPs are present
Then submission is rejected without pushing to Vault and remaining_uses stays intact
And once max_uses is reached, further submissions are rejected cleanly
```

---

## 4. Expiration Queue, Revocation, Maintenance & Audit

### REQ-010 Compact Finite Grant Tracking & Independent Persistence
Redeeming a link with `whitelist_duration_days >= 1` shall insert or extend `(target_address, vault_group_id, vault_group_name, expires_at)` in `whitelist_grants` (persisting after `DELETE /api/links/{id}`), whereas `whitelist_duration_days == 0` (infinite) stores zero pending deletions and clears any prior finite timer for the same `(ip, group)`.
```gherkin
Given a visitor submits on a finite-duration link and the Master deletes that link
When the Master queries GET /api/grants
Then the scheduled deletion row persists independently of the deleted link
When the same IP+group is later redeemed on an infinite-duration (0 days) link
Then GET /api/grants no longer lists a pending expiration for that IP+group
```

### REQ-011 Manual Grant Revocation
Master callers (`POST /api/grants/{id}/revoke`) shall immediately send `DELETE /api/ips` to `simply_ip_vault`, delete the pending grant row from `whitelist_grants`, and write a `GRANT_MANUAL_REVOKE` audit log entry.
```gherkin
Given a pending expiration row in whitelist_grants
When the Master invokes POST /api/grants/{id}/revoke
Then Vault receives signed DELETE /api/ips for that target and group, GET /api/grants no longer contains the row, and audit logs record GRANT_MANUAL_REVOKE
```

### REQ-012 Maintenance Cleanup Sweep (Expired Grants + Aged Audit Purge)
Master callers (`POST /api/maintenance/cleanup`) shall evaluate expired `whitelist_grants`, delete expired targets from `simply_ip_vault`, remove completed rows, prune aged audit logs beyond `AUDIT_LOG_RETENTION_DAYS`, and return `{ checked, removed_from_vault, failed, purged_audit_logs }`.
```gherkin
Given a Master caller invokes POST /api/maintenance/cleanup
When the cleanup sweep executes against Vault
Then HTTP 200 returns structured summary counts (checked, removed_from_vault, failed, purged_audit_logs)
And GET /api/audit-logs records the maintenance execution
```

### REQ-013 Master Settings Introspection & Inclusive Audit Log Queries
Master callers shall inspect non-secret runtime settings and entity counters via `GET /api/settings`, and filter immutable audit logs via `GET /api/audit-logs` supporting `action`, `client_ip`, `api_key`, `since`, `until` (inclusive `timestamp <= until`), `search`, `limit`, and `offset`.
```gherkin
Given multiple audited actions exist in audit_logs
When Master requests GET /api/settings and GET /api/audit-logs with exact since==until timestamp
Then GET /api/settings returns config metadata (never exposing signing secrets) and entity counters
And GET /api/audit-logs returns matching entries including rows whose timestamp equals until
```

---

## 5. Admin & Public WebUI (Breeze Dark Parity)

### REQ-014 Admin WebUI Login, Reverse-Proxy Subpath Override, Role Tabs & `.identity-pill`
The Vanilla HTML/CSS/JS SPA served at `/` shall authenticate using client-side `CANONICAL_V1` signing, support prefix-preserving/stripping reverse-proxy signing overrides via `#api-base-input`, show `#login-error` on bad credentials, display `#caller-tier-badge` using `.identity-pill`, and hide Master-only tabs for Daughter callers.
```gherkin
Given the Admin SPA at / in headless Chromium
When an invalid key submits #login-form
Then #login-error displays without JS errors
When a Daughter key signs in vs a Master key
Then Master-only tabs (#tab-btn-grants, #tab-btn-keys, #tab-btn-audit, #tab-btn-settings) remain hidden for Daughter and visible for Master
And #caller-tier-badge renders with class .identity-pill
```

### REQ-015 Admin & Public Link UI Workflows, Breeze Dark Surfaces & Zero-Overflow Viewports
The Admin SPA (`#app-container`) and Visitor Portal (`/l/{token}`) shall render KDE Breeze Dark surfaces (`#383e45`/`#565b63` modals/login card, opacity-only `fadeIn` and `.container` transitions), support opening/closing Create Link & Create Key modals cleanly, keep `scrollWidth <= innerWidth` across desktop (`1440x900`) and mobile (`390x844`), and emit zero console or page errors.
```gherkin
Given a signed-in Master operator and a public link visitor session in headless Chromium
When navigating all admin tabs, opening/closing #create-link-modal and #create-key-modal, and visiting /l/{token} at 1440x900 and 390x844 viewports
Then modals render with elevated #383e45 background surfaces
And document.documentElement.scrollWidth <= window.innerWidth across desktop and mobile
And zero uncaught page errors or console errors occur during normal workflows
```
