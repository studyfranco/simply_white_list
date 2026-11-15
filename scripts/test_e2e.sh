#!/usr/bin/env bash
#
# End-to-end live integration test harness for simply_white_list.
#
# Runs cargo audit, builds BOTH simply_white_list and a real sibling simply_ip_vault instance,
# boots both against throwaway SQLite DBs with XChaCha20-Poly1305 encryption enabled, creates
# real whitelist/banlist groups in Vault, exercises strict RBAC & privilege-escalation boundaries,
# cross-Daughter isolation, compact pending-deletion DB storage (finite vs infinite upgrades),
# bound_ips/rotation/reassignment, upstream disruptions (deleted Vault group + deleted Vault
# access key + recovery), encryption-at-rest canary, and restart persistence.
#
# Usage: ./scripts/test_e2e.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
export PATH="$HOME/.cargo/bin:$PATH"

VAULT_DIR="${SIMPLY_IP_VAULT_DIR:-}"
if [ -z "$VAULT_DIR" ]; then
    if [ -d "$PROJECT_ROOT/example/simply_ip_vault" ]; then
        VAULT_DIR="$PROJECT_ROOT/example/simply_ip_vault"
    elif [ -d "$PROJECT_ROOT/../simply_ip_vault" ]; then
        VAULT_DIR="$(cd "$PROJECT_ROOT/../simply_ip_vault" && pwd)"
    fi
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
DIM='\033[2m'
BOLD='\033[1m'
RESET='\033[0m'

PASS_COUNT=0
FAIL_COUNT=0

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/simply_white_list_e2e.XXXXXX")"
VAULT_DB="$WORK_DIR/vault.db"
VAULT_LOG="$WORK_DIR/vault.log"
SWL_DB="$WORK_DIR/swl.db"
SWL_LOG="$WORK_DIR/swl.log"
RESP_FILE="$WORK_DIR/resp_body"
VAULT_PID=""
SWL_PID=""

VAULT_MASTER_KEY="e2e11111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
VAULT_MASTER_SECRET="e2e_vault_signing_secret_for_testing_987654321"
VAULT_ENC_KEY="0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

SWL_MASTER_KEY="swl_e2e22222aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SWL_MASTER_SECRET="swl_e2e_master_signing_secret_9876543210abcdef"
SWL_ENC_KEY="swl-e2e-xchacha20-encryption-passphrase-1234567890"

declare -A SIGNING_SECRETS=()
SIGNING_SECRETS["$VAULT_MASTER_KEY"]="$VAULT_MASTER_SECRET"
SIGNING_SECRETS["$SWL_MASTER_KEY"]="$SWL_MASTER_SECRET"

declare -A LAST_SIGNED_AT=()

ts() { date +"%H:%M:%S.%3N"; }
log() { echo -e "$(ts) ${CYAN}[INFO]${RESET} $*" >&2; }
warn() { echo -e "$(ts) ${YELLOW}[WARN]${RESET} $*" >&2; }
err() { echo -e "$(ts) ${RED}[ERROR]${RESET} $*" >&2; }
log_section() { echo "" >&2; echo -e "$(ts) ${BOLD}${MAGENTA}=== $* ===${RESET}" >&2; }

cleanup() {
    local code=$?
    if [ -n "$SWL_PID" ] && kill -0 "$SWL_PID" 2>/dev/null; then
        kill "$SWL_PID" 2>/dev/null || true
        wait "$SWL_PID" 2>/dev/null || true
    fi
    if [ -n "$VAULT_PID" ] && kill -0 "$VAULT_PID" 2>/dev/null; then
        kill "$VAULT_PID" 2>/dev/null || true
        wait "$VAULT_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
    exit "$code"
}
trap cleanup EXIT

port_in_use() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

pick_free_port() {
    local start="$1" end="$2" candidate
    for candidate in $(seq "$start" "$end"); do
        if ! port_in_use "$candidate"; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

hmac_sign() {
    local secret="$1" method="$2" target="$3" timestamp="$4" body="${5:-}"
    printf 'sha256=%s' "$(printf '%s\n%s\n%s\n%s' "$method" "$target" "$timestamp" "$body" \
        | openssl dgst -sha256 -hmac "$secret" \
        | sed 's/^.*= //')"
}

NEXT_TS=""
next_ts() {
    local key="$1" now prev
    now=$(date +%s)
    prev="${LAST_SIGNED_AT[$key]:-}"
    if [ -n "$prev" ] && [ "$now" -le "$prev" ]; then
        now=$((prev + 1))
    fi
    LAST_SIGNED_AT["$key"]="$now"
    NEXT_TS="$now"
}

HTTP_STATUS=""
RESP_BODY=""

signed_call() {
    local base_url="$1" method="$2" path="$3" api_key="${4:-}" body="${5:-}" xff="${6:-}"
    local url="${base_url}${path}"
    local -a args=(-sS -o "$RESP_FILE" -w "%{http_code}" -X "$method")

    if [ -n "$xff" ]; then
        args+=(-H "X-Forwarded-For: $xff")
    fi
    if [ -n "$body" ]; then
        args+=(-H "Content-Type: application/json" -d "$body")
    fi
    if [ -n "$api_key" ]; then
        local secret="${SIGNING_SECRETS[$api_key]:-}"
        if [ -n "$secret" ]; then
            local sig
            next_ts "${base_url}|${api_key}|${method}|${path}"
            sig="$(hmac_sign "$secret" "$method" "$path" "$NEXT_TS" "$body")"
            args+=(-H "X-API-Key: $api_key" -H "X-Timestamp: $NEXT_TS" -H "X-Signature-256: $sig")
        else
            args+=(-H "X-API-Key: $api_key")
        fi
    fi

    HTTP_STATUS="$(curl "${args[@]}" "$url" 2>/dev/null || echo "000")"
    RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
}

public_call() {
    local method="$1" path="$2" body="${3:-}" xff="${4:-}"
    signed_call "$SWL_URL" "$method" "$path" "" "$body" "$xff"
}

check_status() {
    local expected="$1" desc="$2"
    if [ "$HTTP_STATUS" = "$expected" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts) ${GREEN}[PASS]${RESET} $desc (HTTP $HTTP_STATUS)" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts) ${RED}[FAIL]${RESET} $desc — expected HTTP $expected, got $HTTP_STATUS" >&2
        echo -e "$(ts)        ${DIM}$RESP_BODY${RESET}" >&2
    fi
}

check_jq() {
    local expr="$1" expected="$2" desc="$3"
    local actual
    actual="$(printf '%s' "$RESP_BODY" | jq -r "$expr" 2>/dev/null || echo "__JQ_ERR__")"
    if [ "$actual" = "$expected" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts) ${GREEN}[PASS]${RESET} $desc ($expr == $expected)" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts) ${RED}[FAIL]${RESET} $desc — expected $expr == '$expected', got '$actual'" >&2
        echo -e "$(ts)        ${DIM}$RESP_BODY${RESET}" >&2
    fi
}

wait_ready() {
    local pid="$1" url="$2" log_file="$3" name="$4"
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid" 2>/dev/null; then
            err "$name exited unexpectedly. Log:"
            cat "$log_file" >&2
            return 1
        fi
        local st
        st="$(curl -s -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || echo "000")"
        case "$st" in
            200|401|404) return 0 ;;
        esac
        sleep 0.25
    done
    err "$name did not respond at $url in time. Log:"
    cat "$log_file" >&2
    return 1
}

stop_swl() {
    if [ -n "$SWL_PID" ] && kill -0 "$SWL_PID" 2>/dev/null; then
        kill "$SWL_PID" 2>/dev/null || true
        wait "$SWL_PID" 2>/dev/null || true
    fi
    SWL_PID=""
}

start_swl() {
    local v_key="${1:-$VAULT_MASTER_KEY}"
    local v_sec="${2:-$VAULT_MASTER_SECRET}"
    local max_uses="${3:-1}"
    PORT="$SWL_PORT" \
    HOST="127.0.0.1" \
    DATABASE_URL="sqlite://$SWL_DB?mode=rwc" \
    STATIC_DIR="$PROJECT_ROOT/static" \
    WHITELIST_ENCRYPTION_KEY="$SWL_ENC_KEY" \
    VAULT_BASE_URL="$VAULT_URL" \
    VAULT_API_KEY="$v_key" \
    VAULT_SIGNING_SECRET="$v_sec" \
    IPV4_PROBE_URL="$SWL_URL/public/probe" \
    IPV6_PROBE_URL="$SWL_URL/public/probe" \
    DEFAULT_WHITELIST_DURATION_DAYS=1 \
    MAX_WHITELIST_DURATION_DAYS=0 \
    MAX_LINK_MAX_USES="$max_uses" \
    WHITELIST_CLEANUP_HOUR=5 \
    WHITELIST_CLEANUP_MINUTE=0 \
    TRUSTED_PROXIES="127.0.0.1" \
    INITIAL_MASTER_KEY="$SWL_MASTER_KEY" \
    INITIAL_MASTER_SIGNING_SECRET="$SWL_MASTER_SECRET" \
    RUST_LOG=info \
    "$PROJECT_ROOT/target/debug/simply_white_list" >"$SWL_LOG" 2>&1 &
    SWL_PID=$!
    wait_ready "$SWL_PID" "$SWL_URL/ready" "$SWL_LOG" "simply_white_list"
}

# ── Preflight ────────────────────────────────────────────────────────────────
log_section "1. Preflight & Dependency Audit"
for bin in curl jq cargo openssl; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        err "Missing required tool: $bin"
        exit 1
    fi
done

if [ -z "$VAULT_DIR" ] || [ ! -f "$VAULT_DIR/Cargo.toml" ]; then
    err "Could not locate simply_ip_vault repository (set SIMPLY_IP_VAULT_DIR)."
    exit 1
fi
log "Using real simply_ip_vault at: $VAULT_DIR"

if command -v cargo-audit >/dev/null 2>&1; then
    if (cd "$PROJECT_ROOT" && cargo audit --ignore RUSTSEC-2026-0459 >/dev/null 2>&1); then
        PASS_COUNT=$((PASS_COUNT + 1))
        log "${GREEN}[PASS]${RESET} cargo audit passed cleanly (with RUSTSEC-2026-0459 ignore)"
    else
        warn "cargo audit returned non-zero (running with --stale check in case offline)..."
        if (cd "$PROJECT_ROOT" && cargo audit --stale --ignore RUSTSEC-2026-0459); then
            PASS_COUNT=$((PASS_COUNT + 1))
            log "${GREEN}[PASS]${RESET} cargo audit (--stale) passed"
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
            err "cargo audit failed!"
        fi
    fi
else
    warn "cargo-audit binary not installed; skipping vulnerability scan."
fi

# ── Build Both Binaries ──────────────────────────────────────────────────────
log_section "2. Building simply_ip_vault & simply_white_list"
(cd "$VAULT_DIR" && cargo build --quiet) || { err "simply_ip_vault build failed"; exit 1; }
(cd "$PROJECT_ROOT" && cargo build --quiet) || { err "simply_white_list build failed"; exit 1; }
log "Both binaries built cleanly."

VAULT_PORT="$(pick_free_port 3800 3850)"
SWL_PORT="$(pick_free_port 3900 3950)"
VAULT_URL="http://127.0.0.1:$VAULT_PORT"
SWL_URL="http://127.0.0.1:$SWL_PORT"

# ── Boot Real simply_ip_vault ───────────────────────────────────────────────
log_section "3. Booting Real simply_ip_vault ($VAULT_URL)"
DATABASE_URL="sqlite://$VAULT_DB?mode=rwc" \
    INITIAL_MASTER_KEY="$VAULT_MASTER_KEY" \
    INITIAL_MASTER_SIGNING_SECRET="$VAULT_MASTER_SECRET" \
    VAULT_ENCRYPTION_KEY="$VAULT_ENC_KEY" \
    TRUSTED_PROXIES="127.0.0.1" \
    PORT="$VAULT_PORT" \
    RUST_LOG=info \
    "$VAULT_DIR/target/debug/simply_ip_vault" >"$VAULT_LOG" 2>&1 &
VAULT_PID=$!
wait_ready "$VAULT_PID" "$VAULT_URL/api/groups" "$VAULT_LOG" "simply_ip_vault" || exit 1

signed_call "$VAULT_URL" POST "/api/groups" "$VAULT_MASTER_KEY" '{"name":"guests_whitelist","group_type":"whitelist"}'; check_status 200 "Vault creates whitelist group guests_whitelist"
GUESTS_GROUP_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
signed_call "$VAULT_URL" POST "/api/groups" "$VAULT_MASTER_KEY" '{"name":"ops_whitelist","group_type":"whitelist"}'; check_status 200 "Vault creates whitelist group ops_whitelist"
signed_call "$VAULT_URL" POST "/api/groups" "$VAULT_MASTER_KEY" '{"name":"temp_whitelist","group_type":"whitelist"}'; check_status 200 "Vault creates whitelist group temp_whitelist"
TEMP_GROUP_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
signed_call "$VAULT_URL" POST "/api/groups" "$VAULT_MASTER_KEY" '{"name":"attackers_banlist","group_type":"banlist"}'; check_status 200 "Vault creates banlist group attackers_banlist"

# ── Boot simply_white_list ───────────────────────────────────────────────────
log_section "4. Booting simply_white_list ($SWL_URL)"
start_swl || exit 1

public_call GET "/health"; check_status 200 "GET /health"
public_call GET "/ready"; check_status 200 "GET /ready"
public_call GET "/"; check_status 200 "GET / serves WebUI index.html"
public_call GET "/static/app.js"; check_status 200 "GET /static/app.js"
public_call GET "/static/link.js"; check_status 200 "GET /static/link.js"

# ── Auth & Exhaustive RBAC / Privilege Escalation Matrix ─────────────────────
log_section "5. Auth, Master Escalation Blocking & Cross-Key Isolation"
signed_call "$SWL_URL" GET "/api/auth/me" ""; check_status 401 "Unauthenticated /api/auth/me rejected"
signed_call "$SWL_URL" GET "/api/auth/me" "$SWL_MASTER_KEY"
check_status 200 "Master authenticates via CANONICAL_V1"
check_jq ".is_master" "true" "Master reports is_master=true"
SWL_MASTER_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"E2E-Support","allowed_groups":["guests_whitelist","temp_whitelist"]}'
check_status 201 "Master creates scoped Daughter key E2E-Support"
SUPPORT_ID="$(printf '%s' "$RESP_BODY" | jq -r '.key.id')"
SUPPORT_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
SUPPORT_SECRET="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$SUPPORT_KEY"]="$SUPPORT_SECRET"

signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"E2E-Ops","allowed_groups":["ops_whitelist"],"bound_ips":"198.51.100.0/24"}'
check_status 201 "Master creates CIDR-bound Daughter key E2E-Ops"
OPS_ID="$(printf '%s' "$RESP_BODY" | jq -r '.key.id')"
OPS_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
OPS_SECRET="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$OPS_KEY"]="$OPS_SECRET"

signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"E2E-NoGroup","allowed_groups":[]}'
check_status 201 "Master creates ungranted Daughter key E2E-NoGroup"
NOGROUP_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
NOGROUP_SECRET="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$NOGROUP_KEY"]="$NOGROUP_SECRET"

# Verify wrong signing secret rejected cleanly
SIGNING_SECRETS["swl_bad_secret_test"]="$SUPPORT_SECRET"
signed_call "$SWL_URL" GET "/api/auth/me" "swl_bad_secret_test"; check_status 401 "Unknown key rejected with 401"

# Bound IP verification
signed_call "$SWL_URL" GET "/api/auth/me" "$OPS_KEY" "" "203.0.113.99"
check_status 403 "E2E-Ops rejected from disallowed IP (bound_ips)"
signed_call "$SWL_URL" GET "/api/auth/me" "$OPS_KEY" "" "198.51.100.25"
check_status 200 "E2E-Ops accepted from permitted CIDR 198.51.100.25"

signed_call "$SWL_URL" POST "/api/links" "$OPS_KEY" '{"group_name":"ops_whitelist","welcome_message":"Ops secret"}' "198.51.100.25"
check_status 201 "E2E-Ops creates private link on ops_whitelist"
OPS_LINK_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

# Exhaustive Daughter escalation blocking (every Master route -> 403)
signed_call "$SWL_URL" GET "/api/keys" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: GET /api/keys"
signed_call "$SWL_URL" POST "/api/keys" "$SUPPORT_KEY" '{"name":"RogueKey","allowed_groups":["guests_whitelist"]}'; check_status 403 "Daughter blocked: POST /api/keys (create subkey)"
signed_call "$SWL_URL" PATCH "/api/keys/$SUPPORT_ID" "$SUPPORT_KEY" '{"name":"Escalated"}'; check_status 403 "Daughter blocked: PATCH self key"
signed_call "$SWL_URL" PATCH "/api/keys/$OPS_ID" "$SUPPORT_KEY" '{"bound_ips":null}'; check_status 403 "Daughter blocked: PATCH sibling key"
signed_call "$SWL_URL" DELETE "/api/keys/$OPS_ID" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: DELETE sibling key"
signed_call "$SWL_URL" DELETE "/api/keys/$SWL_MASTER_ID" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: DELETE master key"
signed_call "$SWL_URL" POST "/api/keys/$SUPPORT_ID/rotate" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: rotate own token"
signed_call "$SWL_URL" POST "/api/keys/$SUPPORT_ID/rotate-secret" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: rotate own secret"
signed_call "$SWL_URL" GET "/api/keys/$SUPPORT_ID/groups" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: GET /api/keys/{id}/groups"
signed_call "$SWL_URL" POST "/api/keys/$SUPPORT_ID/groups" "$SUPPORT_KEY" '{"group_name":"ops_whitelist"}'; check_status 403 "Daughter blocked: self-grant ops_whitelist"
signed_call "$SWL_URL" GET "/api/grants" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: GET /api/grants (Master-only)"
signed_call "$SWL_URL" POST "/api/maintenance/cleanup" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: POST /api/maintenance/cleanup"
signed_call "$SWL_URL" GET "/api/audit-logs" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: GET /api/audit-logs"
signed_call "$SWL_URL" GET "/api/settings" "$SUPPORT_KEY"; check_status 403 "Daughter blocked: GET /api/settings"

# Group scoping + cross-Daughter link ownership isolation
signed_call "$SWL_URL" GET "/api/vault-groups" "$SUPPORT_KEY"
check_status 200 "E2E-Support lists permitted Vault whitelist groups"
check_jq "length" "2" "E2E-Support sees only its 2 granted groups"

signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"ops_whitelist","welcome_message":"denied"}'; check_status 403 "Daughter blocked from ungranted ops_whitelist"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"attackers_banlist","welcome_message":"denied"}'; check_status 403 "Daughter blocked from banlist group"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"does_not_exist","welcome_message":"denied"}'; check_status 403 "Daughter blocked from nonexistent group"
signed_call "$SWL_URL" POST "/api/links" "$NOGROUP_KEY" '{"group_name":"guests_whitelist","welcome_message":"denied"}'; check_status 403 "Zero-group Daughter blocked from guests_whitelist"
signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"attackers_banlist","welcome_message":"denied"}'; check_status 400 "Master blocked from targeting banlist group"
signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"does_not_exist","welcome_message":"denied"}'; check_status 400 "Master blocked from targeting nonexistent group"

signed_call "$SWL_URL" GET "/api/links?owner_key_id=$OPS_ID" "$SUPPORT_KEY"; check_status 403 "Daughter blocked from filtering another owner's links"
signed_call "$SWL_URL" GET "/api/links/$OPS_LINK_ID" "$SUPPORT_KEY"; check_status 404 "Daughter receives 404 inspecting sibling's link"
signed_call "$SWL_URL" POST "/api/links/$OPS_LINK_ID/revoke" "$SUPPORT_KEY"; check_status 404 "Daughter receives 404 revoking sibling's link"
signed_call "$SWL_URL" DELETE "/api/links/$OPS_LINK_ID" "$SUPPORT_KEY"; check_status 404 "Daughter receives 404 deleting sibling's link"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","ttl_hours":999}'; check_status 400 "Link TTL ceiling (72h) enforced"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","max_uses":5}'; check_status 400 "Link max_uses ceiling (1) enforced"

# ── Live Dual-Stack Link Consumption -> Real Vault Check ─────────────────────
log_section "6. Dual-Stack Link + Real Vault Verification"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","cause_note":"Live VPN Guest","welcome_message":"Welcome to bastion host!","max_uses":1,"whitelist_duration_days":1,"allow_private_ips":false}'
check_status 201 "Daughter creates finite single-use link"
LINK_TOKEN="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

public_call GET "/l/$LINK_TOKEN"; check_status 200 "Public link landing page renders HTML"
public_call GET "/public/links/$LINK_TOKEN"; check_status 200 "Public status endpoint succeeds"
check_jq ".active" "true" "Public link reports active=true"
check_jq ".welcome_message // \"HIDDEN\"" "HIDDEN" "welcome_message omitted prior to submit"

public_call POST "/public/links/$LINK_TOKEN/submit" '{"visitor_name":"LanDenied"}' "192.168.5.50"
check_status 400 "Private RFC1918 IP rejected when allow_private_ips=false"

public_call GET "/public/probe" "" "2001:db8:cafe:42::1234"
check_status 200 "IPv6 /public/probe succeeds"
check_jq ".normalized_ip" "2001:db8:cafe:42::/64" "Probe normalizes IPv6 to /64"
V6_PROOF="$(printf '%s' "$RESP_BODY" | jq -r '.proof_token')"

SUBMIT_PAYLOAD="$(jq -nc --arg name "Jean Valjean" --arg v6 "$V6_PROOF" '{visitor_name:$name,v6_proof_token:$v6}')"
public_call POST "/public/links/$LINK_TOKEN/submit" "$SUBMIT_PAYLOAD" "203.0.113.88"
check_status 200 "Visitor dual-stack submission succeeds"
check_jq ".detected_ipv4" "203.0.113.88/32" "Response returns IPv4 /32"
check_jq ".detected_ipv6" "2001:db8:cafe:42::/64" "Response returns IPv6 /64"
check_jq ".welcome_message" "Welcome to bastion host!" "Response reveals welcome_message"
check_jq ".applied_cause" "Jean Valjean | Live VPN Guest | key: E2E-Support" "Response formats composed Vault cause"

public_call POST "/public/links/$LINK_TOKEN/submit" '{"visitor_name":"TooLate"}' "203.0.113.89"
check_status 410 "Exhausted single-use link rejects second visitor with 410"

signed_call "$VAULT_URL" GET "/api/ips?groups=guests_whitelist" "$VAULT_MASTER_KEY"
check_status 200 "Query real simply_ip_vault GET /api/ips?groups=guests_whitelist"
check_jq "length" "2" "Live Vault holds BOTH IPv4 and IPv6/64 records"
check_jq '[.[] | select(.target_address=="203.0.113.88" and .cause=="Jean Valjean | Live VPN Guest | key: E2E-Support")] | length' "1" \
    "Live Vault has canonical IPv4 record with exact cause"
check_jq '[.[] | select(.target_address=="2001:db8:cafe:42::/64" and .cause=="Jean Valjean | Live VPN Guest | key: E2E-Support")] | length' "1" \
    "Live Vault has IPv6 /64 record with exact cause"

# ── Space-Optimized Grant Storage, Infinite Upgrades & Manual Revocation ─────
log_section "7. Compact Grant Storage, Infinite Upgrade & Real Vault Deletion"
signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"ops_whitelist","welcome_message":"Infinite LAN access","allow_private_ips":true,"whitelist_duration_days":0}'
check_status 201 "Master creates infinite LAN link on ops_whitelist"
LAN_TOKEN="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

public_call POST "/public/links/$LAN_TOKEN/submit" '{"visitor_name":"LoopbackTrap"}' "127.0.0.1"
check_status 400 "Loopback still rejected even when allow_private_ips=true"

public_call POST "/public/links/$LAN_TOKEN/submit" '{"visitor_name":"AdminDesktop"}' "10.10.20.30"
check_status 200 "RFC1918 LAN IP accepted when allow_private_ips=true"
check_jq ".whitelist_expires_at" "null" "Infinite duration_days=0 yields null expiry"

# Confirm whitelist_grants stored ONLY the 2 finite pairs, NOT the infinite 10.10.20.30!
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"
check_status 200 "Master inspects pending expiration queue"
check_jq ".total" "2" "Only 2 finite pairs stored in DB (infinite omitted to save space)"
V4_GRANT_ID="$(printf '%s' "$RESP_BODY" | jq -r '.grants[] | select(.target_address=="203.0.113.88/32") | .id')"

# Finite -> infinite upgrade cancels pending finite row for the same (ip, group)
signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"guests_whitelist","welcome_message":"Finite then inf","whitelist_duration_days":1}'
check_status 201 "Master creates 1-day test link"
UPG_FIN_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
public_call POST "/public/links/$UPG_FIN_TOK/submit" '{"visitor_name":"UpgradeUser"}' "203.0.113.155"
check_status 200 "Visitor claims 1-day grant for 203.0.113.155"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "3" "Pending expiration rows grew to 3"

signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"guests_whitelist","welcome_message":"Infinite upgrade","whitelist_duration_days":0}'
UPG_INF_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
public_call POST "/public/links/$UPG_INF_TOK/submit" '{"visitor_name":"UpgradeUserInf"}' "203.0.113.155"
check_status 200 "Same IP submits infinite link"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "2" "Infinite upgrade removed 203.0.113.155 from deletion queue"

# Manual revoke removes IP from Vault AND deletes row from DB immediately
signed_call "$SWL_URL" POST "/api/grants/$V4_GRANT_ID/revoke" "$SWL_MASTER_KEY"
check_status 200 "Master revokes finite IPv4 grant via API"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "1" "Revoked row pruned immediately from DB (total == 1)"

signed_call "$VAULT_URL" GET "/api/ips?groups=guests_whitelist" "$VAULT_MASTER_KEY"
check_status 200 "Re-query live Vault guests_whitelist after grant revocation"
check_jq '[.[] | select(.target_address=="203.0.113.88")] | length' "0" "203.0.113.88 deleted from real simply_ip_vault"
check_jq '[.[] | select(.target_address=="2001:db8:cafe:42::/64")] | length' "1" "2001:db8:cafe:42::/64 untouched in Vault"

# ── Dynamic Permission Revocation, Rotation & Key Deletion Guard ─────────────
log_section "8. Key Rotation, Dynamic Group Revoke & Deletion Guard"
signed_call "$SWL_URL" GET "/api/keys/$OPS_ID/groups" "$SWL_MASTER_KEY"
check_status 200 "Master inspects E2E-Ops group permissions"
OPS_PERM_ID="$(printf '%s' "$RESP_BODY" | jq -r '.[0].id')"
signed_call "$SWL_URL" DELETE "/api/keys/$OPS_ID/groups/$OPS_PERM_ID" "$SWL_MASTER_KEY"
check_status 200 "Master revokes ops_whitelist permission from E2E-Ops"
signed_call "$SWL_URL" POST "/api/links" "$OPS_KEY" '{"group_name":"ops_whitelist","welcome_message":"blocked"}' "198.51.100.25"
check_status 403 "E2E-Ops immediately blocked from ops_whitelist after revocation"

signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"E2E-Disposable","allowed_groups":["guests_whitelist"]}'
check_status 201 "Master creates disposable Daughter key E2E-Disposable"
DISP_ID="$(printf '%s' "$RESP_BODY" | jq -r '.key.id')"
DISP_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
DISP_SEC="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$DISP_KEY"]="$DISP_SEC"

signed_call "$SWL_URL" POST "/api/links" "$DISP_KEY" '{"group_name":"guests_whitelist","welcome_message":"Reassigned link ok"}'
check_status 201 "E2E-Disposable creates link before rotation/deletion"
REASSIGNED_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

signed_call "$SWL_URL" POST "/api/keys/$DISP_ID/rotate" "$SWL_MASTER_KEY"; check_status 200 "Master rotates disposable bearer token"
DISP_KEY_V2="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
SIGNING_SECRETS["$DISP_KEY_V2"]="$DISP_SEC"
signed_call "$SWL_URL" GET "/api/auth/me" "$DISP_KEY"; check_status 401 "Old token rejected after rotation"
signed_call "$SWL_URL" GET "/api/auth/me" "$DISP_KEY_V2"; check_status 200 "New token accepted after rotation"

signed_call "$SWL_URL" POST "/api/keys/$DISP_ID/rotate-secret" "$SWL_MASTER_KEY"; check_status 200 "Master rotates disposable signing secret"
DISP_SEC_V2="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
signed_call "$SWL_URL" GET "/api/auth/me" "$DISP_KEY_V2"; check_status 401 "Old secret rejected immediately after rotation"
SIGNING_SECRETS["$DISP_KEY_V2"]="$DISP_SEC_V2"
signed_call "$SWL_URL" GET "/api/auth/me" "$DISP_KEY_V2"; check_status 200 "New secret accepted after rotation"

signed_call "$SWL_URL" DELETE "/api/keys/$DISP_ID" "$SWL_MASTER_KEY"; check_status 409 "Delete without reassign blocked (409)"
signed_call "$SWL_URL" DELETE "/api/keys/$DISP_ID?reassign_to=$DISP_ID" "$SWL_MASTER_KEY"; check_status 400 "Self-reassign blocked (400)"
signed_call "$SWL_URL" DELETE "/api/keys/$DISP_ID?reassign_to=$SUPPORT_ID" "$SWL_MASTER_KEY"; check_status 200 "Delete succeeds with link reassignment to E2E-Support"
signed_call "$SWL_URL" GET "/api/auth/me" "$DISP_KEY_V2"; check_status 401 "Deleted key immediately rejected on /api/auth/me"

public_call POST "/public/links/$REASSIGNED_TOK/submit" '{"visitor_name":"PostReassignGuest"}' "203.0.113.160"
check_status 200 "Reassigned link stays valid with new owner attribution"
check_jq ".applied_cause" "PostReassignGuest | key: E2E-Support" "Reassigned link attributes cause to E2E-Support"

# ── Upstream Resilience: Vault Group Deleted in Real simply_ip_vault ─────────
log_section "9. Resilience: Vault Group Deleted Upstream"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"temp_whitelist","welcome_message":"Before delete","whitelist_duration_days":1}'
check_status 201 "E2E-Support creates unused link targeting temp_whitelist"
DELETED_GRP_LINK_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
DELETED_GRP_LINK_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

signed_call "$VAULT_URL" DELETE "/api/groups/$TEMP_GROUP_ID" "$VAULT_MASTER_KEY"
check_status 204 "Delete temp_whitelist directly inside real simply_ip_vault"

signed_call "$SWL_URL" GET "/api/vault-groups" "$SUPPORT_KEY"
check_status 200 "E2E-Support GET /api/vault-groups survives deleted Vault group"
check_jq "length" "1" "Deleted temp_whitelist disappears cleanly from visible groups"

signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"temp_whitelist","welcome_message":"fail"}'
check_status 400 "Creating new link for deleted Vault group fails cleanly (400)"

public_call POST "/public/links/$DELETED_GRP_LINK_TOK/submit" '{"visitor_name":"OrphanGroupGuest"}' "203.0.113.170"
check_status 502 "Submitting link for deleted Vault group returns clean 502 (not 500)"
signed_call "$SWL_URL" GET "/api/links/$DELETED_GRP_LINK_ID" "$SUPPORT_KEY"
check_status 200 "Owner can still inspect link after upstream group deletion"
check_jq ".link.used_count" "0" "Failed Vault write rolled back used_count cleanly"
signed_call "$SWL_URL" DELETE "/api/links/$DELETED_GRP_LINK_ID" "$SUPPORT_KEY"
check_status 200 "Owner cleanly deletes obsolete link"

# ── Upstream Resilience: Vault Service Access Key Deleted + Recovery + Restart ─
log_section "10. Resilience: Vault Access Key Deleted Upstream, Recovery & Persistence"
signed_call "$VAULT_URL" POST "/api/keys" "$VAULT_MASTER_KEY" '{"name":"SWL-Vault-Service-Key"}'
check_status 200 "Create dedicated scoped Vault access key for simply_white_list"
VAULT_SVC_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
VAULT_SVC_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.plaintext_key')"
VAULT_SVC_SEC="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$VAULT_SVC_KEY"]="$VAULT_SVC_SEC"

signed_call "$VAULT_URL" POST "/api/keys/$VAULT_SVC_ID/groups" "$VAULT_MASTER_KEY" \
    "{\"group_id\":\"$GUESTS_GROUP_ID\",\"can_read\":true,\"can_write\":true,\"can_delete\":true}"
check_status 200 "Grant scoped Vault key permissions on guests_whitelist"

stop_swl
start_swl "$VAULT_SVC_KEY" "$VAULT_SVC_SEC" 2 || exit 1

signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"Scoped Vault key ok","whitelist_duration_days":1,"max_uses":2}'
check_status 201 "Link creation succeeds using scoped Vault service key"
RESIL_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
RESIL_LINK_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"PreRevokeGuest"}' "203.0.113.180"
check_status 200 "Visitor submission succeeds via scoped Vault service key"

signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"
check_status 200 "Master inspects pending grant for pre-outage IP"
RESIL_GRANT_ID="$(printf '%s' "$RESP_BODY" | jq -r '.grants[] | select(.target_address=="203.0.113.180/32") | .id')"

# Now DELETE the Vault access key itself while simply_white_list is running!
signed_call "$VAULT_URL" DELETE "/api/keys/$VAULT_SVC_ID" "$VAULT_MASTER_KEY"
check_status 204 "Delete simply_white_list's Vault access key upstream in simply_ip_vault"

public_call GET "/health"; check_status 200 "simply_white_list stays healthy even with deleted Vault key"
signed_call "$SWL_URL" GET "/api/vault-groups" "$SUPPORT_KEY"; check_status 502 "Vault groups returns clean 502 when Vault key is deleted"
public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"DuringOutage"}' "203.0.113.181"
check_status 502 "Visitor submission fails gracefully with 502 when Vault key is deleted"
signed_call "$SWL_URL" GET "/api/links/$RESIL_LINK_ID" "$SUPPORT_KEY"
check_status 200 "Admin UI / API remains responsive during Vault credential outage"
check_jq ".link.used_count" "1" "Failed Vault push rolled back slot so remaining slot is preserved"

signed_call "$SWL_URL" POST "/api/grants/$RESIL_GRANT_ID/revoke" "$SWL_MASTER_KEY"
check_status 502 "Manual revoke refuses to drop DB row when Vault deletion returns 401/502"

log "Checking XChaCha20-Poly1305 ciphertext canary & restarting with restored Vault credentials..."
stop_swl
if grep -qa "v1.xchacha20poly1305." "$SWL_DB" 2>/dev/null; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} Encryption-at-rest canary (v1.xchacha20poly1305.) present in SQLite DB" >&2
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} Missing v1.xchacha20poly1305. ciphertext marker in $SWL_DB" >&2
fi

start_swl "$VAULT_MASTER_KEY" "$VAULT_MASTER_SECRET" 2 || exit 1

signed_call "$SWL_URL" POST "/api/grants/$RESIL_GRANT_ID/revoke" "$SWL_MASTER_KEY"
check_status 200 "After credential recovery, preserved pending grant revokes cleanly in Vault"
public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"RecoveredGuest"}' "203.0.113.181"
check_status 200 "After credential recovery, rolled-back slot is still usable"

signed_call "$SWL_URL" GET "/api/links" "$SUPPORT_KEY"
check_status 200 "Persisted Daughter key authenticates after restart"

signed_call "$SWL_URL" GET "/api/audit-logs?action=GRANT_MANUAL_REVOKE" "$SWL_MASTER_KEY"
check_status 200 "Master reads persisted audit logs"
check_jq ".logs | length" "2" "Audit log records both GRANT_MANUAL_REVOKE events"

# ── Summary ──────────────────────────────────────────────────────────────────
log_section "E2E Summary"
log "Passed: $PASS_COUNT | Failed: $FAIL_COUNT"
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
exit 0
