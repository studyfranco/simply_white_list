# Agent Implementation Notes (`simply_white_list`)

## Design Decisions & Gotchas Solved During Build

1. **Axum Nested Router Path Stripping (`OriginalUri`)**:
   - Nesting `/api` via `.nest("/api", api_router)` strips `/api` from `Request::uri()` inside middleware attached to `api_router`.
   - `auth_middleware` resolves `OriginalUri` from request extensions (falling back to `parts.uri` only if unnested) so `CANONICAL_V1` verifies `/api/...` + query string identically to `simply_ip_vault` and `static/app.js`.
2. **Per-Link Private IP Policy (`allow_private_ips`) vs. Probe Endpoint**:
   - `/public/probe` intentionally signs private IPs too (`normalize_for_probe`) because the visitor hits it before a link policy is selected/applied, and `POST /public/links/{token}/submit` rejects or accepts RFC1918/CGNAT/ULA per the link's stored `allow_private_ips` boolean. Loopback (`127.0.0.0/8`, `::1`) and link-local (`169.254.0.0/16`, `fe80::/10`) are unconditionally ignored in both paths.
3. **Daily `05:00` Whitelist Expiration Cleanup (Minimal Storage)**:
   - Rather than tracking arbitrary per-minute timers or retaining full historical grant ledgers, `whitelist_grants` stores solely `(id, target_address, vault_group_name, expires_at)` with a unique constraint on `(target_address, vault_group_name)`.
   - Infinite whitelists (`duration_days == 0`) store zero rows (and delete any prior pending row for that pair); overlapping finite renewals extend `expires_at` in place (`max`); completed/revoked deletions prune rows immediately, while transient Vault failures keep rows in place so the next sweep retries automatically.
4. **Concurrent Single-Use Link Consumption**:
   - Usage slots are claimed atomically via conditional `UPDATE whitelist_links SET used_count = used_count + 1 WHERE id = ? AND is_revoked = false AND expires_at > ? AND (max_uses = 0 OR used_count < max_uses)`.
   - If the upstream Vault `POST /api/white` fails before registering any IP, an automatic compensating decrement restores the usage slot so the visitor isn't locked out by a transient Vault error.
5. **Group RBAC Before Vault Lookup**:
   - `ensure_can_target_group` checks `vault_group_permissions` for Daughter keys *before* fetching groups from Vault, preventing Daughter keys from probing ungranted Vault group names or distinguishing nonexistent vs `banlist` groups.
