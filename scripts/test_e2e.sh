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

SWL_MASTER_KEY="e2e22222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
SWL_MASTER_SECRET="e2e33333cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
SWL_ENC_KEY="11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"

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

check_uncompiled() {
    local label="$1"; shift
    local out err_file err rc=0
    err_file="$(mktemp)"
    out="$(CARGO_TERM_COLOR=never "$@" 2>"$err_file")" || rc=$?
    err="$(cat "$err_file")"
    rm -f -- "$err_file"
    if [[ "$rc" -eq 0 ]]; then
        if [[ -n "$out" ]]; then
            echo "Forbidden dependency '${label}' detected in dependency tree:" >&2
            echo "$out" >&2
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            echo "Unexpected empty output from '$*' (stderr: $err)" >&2
            exit 1
        fi
    elif [[ "$rc" -ne 101 || "$err" != *"did not match any packages"* ]]; then
        echo "Unexpected '$*' failure (exit ${rc}): $err" >&2
        exit 1
    fi
}
(
    cd "$PROJECT_ROOT" || exit 1
    [ -f Cargo.lock ] || cargo generate-lockfile --quiet
    check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
    check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
    # cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
    cargo audit --deny warnings --ignore RUSTSEC-2026-0543
) || {
    err "cargo tree / cargo audit failed!"
    exit 1
}
PASS_COUNT=$((PASS_COUNT + 1))
log "${GREEN}[PASS]${RESET} cargo audit passed cleanly"

# ── Build Both Binaries ──────────────────────────────────────────────────────
log_section "2. Building simply_ip_vault & simply_white_list"
if [ "${SIMPLY_IP_VAULT_PREBUILT:-0}" = "1" ] && [ -x "$VAULT_DIR/target/debug/simply_ip_vault" ]; then
    log "Using prebuilt simply_ip_vault binary (SIMPLY_IP_VAULT_PREBUILT=1)."
else
    (cd "$VAULT_DIR" && cargo build --quiet) || { err "simply_ip_vault build failed"; exit 1; }
fi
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
signed_call "$SWL_URL" GET "/api/auth/me" "$OPS_KEY" "" "93.184.216.99"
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

# Master protection parity (403 on Master rotate, rotate-secret, rename, and delete)
signed_call "$SWL_URL" POST "/api/keys/$SWL_MASTER_ID/rotate" "$SWL_MASTER_KEY"; check_status 403 "Master rotation blocked via API (403)"
signed_call "$SWL_URL" POST "/api/keys/$SWL_MASTER_ID/rotate-secret" "$SWL_MASTER_KEY"; check_status 403 "Master signing-secret rotation blocked via API (403)"
signed_call "$SWL_URL" PATCH "/api/keys/$SWL_MASTER_ID" "$SWL_MASTER_KEY" '{"name":"RenamedMaster"}'; check_status 403 "Master rename blocked (403)"
signed_call "$SWL_URL" DELETE "/api/keys/$SWL_MASTER_ID" "$SWL_MASTER_KEY"; check_status 403 "Master delete blocked (403)"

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
check_jq ".allow_private_ips" "false" "Public link exposes allow_private_ips=false"
check_jq ".welcome_message // \"HIDDEN\"" "HIDDEN" "welcome_message omitted prior to submit"
PROBE_CHALLENGE="$(printf '%s' "$RESP_BODY" | jq -r '.probe_challenge')"

public_call POST "/public/links/$LINK_TOKEN/submit" '{"visitor_name":"LanDenied"}' "192.168.5.50"
check_status 400 "Private RFC1918 IP rejected when allow_private_ips=false"

public_call GET "/public/probe?challenge=$PROBE_CHALLENGE" "" "2606:4700:4700:42::1234"
check_status 200 "IPv6 /public/probe succeeds with session challenge"
check_jq ".normalized_ip" "2606:4700:4700:42::/64" "Probe normalizes IPv6 to /64"
V6_PROOF="$(printf '%s' "$RESP_BODY" | jq -r '.proof_token')"

SUBMIT_PAYLOAD="$(jq -nc --arg name "Jean Valjean" --arg v6 "$V6_PROOF" '{visitor_name:$name,v6_proof_token:$v6}')"
public_call POST "/public/links/$LINK_TOKEN/submit" "$SUBMIT_PAYLOAD" "93.184.216.88"
check_status 200 "Visitor dual-stack submission succeeds"
check_jq ".detected_ipv4" "93.184.216.88/32" "Response returns IPv4 /32"
check_jq ".detected_ipv6" "2606:4700:4700:42::/64" "Response returns IPv6 /64"
check_jq ".welcome_message" "Welcome to bastion host!" "Response reveals welcome_message"
check_jq ".applied_cause" "Jean Valjean | Live VPN Guest | key: E2E-Support" "Response formats composed Vault cause"

public_call POST "/public/links/$LINK_TOKEN/submit" '{"visitor_name":"TooLate"}' "93.184.216.89"
check_status 410 "Exhausted single-use link rejects second visitor with 410"

signed_call "$VAULT_URL" GET "/api/ips?groups=guests_whitelist" "$VAULT_MASTER_KEY"
check_status 200 "Query real simply_ip_vault GET /api/ips?groups=guests_whitelist"
check_jq "length" "2" "Live Vault holds BOTH IPv4 and IPv6/64 records"
check_jq '[.[] | select(.target_address=="93.184.216.88" and .cause=="Jean Valjean | Live VPN Guest | key: E2E-Support")] | length' "1" \
    "Live Vault has canonical IPv4 record with exact cause"
check_jq '[.[] | select(.target_address=="2606:4700:4700:42::/64" and .cause=="Jean Valjean | Live VPN Guest | key: E2E-Support")] | length' "1" \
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
V4_GRANT_ID="$(printf '%s' "$RESP_BODY" | jq -r '.grants[] | select(.target_address=="93.184.216.88/32") | .id')"

# Finite -> infinite upgrade cancels pending finite row for the same (ip, group)
signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"guests_whitelist","welcome_message":"Finite then inf","whitelist_duration_days":1}'
check_status 201 "Master creates 1-day test link"
UPG_FIN_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
public_call POST "/public/links/$UPG_FIN_TOK/submit" '{"visitor_name":"UpgradeUser"}' "93.184.216.155"
check_status 200 "Visitor claims 1-day grant for 93.184.216.155"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "3" "Pending expiration rows grew to 3"

signed_call "$SWL_URL" POST "/api/links" "$SWL_MASTER_KEY" '{"group_name":"guests_whitelist","welcome_message":"Infinite upgrade","whitelist_duration_days":0}'
UPG_INF_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
public_call POST "/public/links/$UPG_INF_TOK/submit" '{"visitor_name":"UpgradeUserInf"}' "93.184.216.155"
check_status 200 "Same IP submits infinite link"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "2" "Infinite upgrade removed 93.184.216.155 from deletion queue"

# Manual revoke removes IP from Vault AND deletes row from DB immediately
signed_call "$SWL_URL" POST "/api/grants/$V4_GRANT_ID/revoke" "$SWL_MASTER_KEY"
check_status 200 "Master revokes finite IPv4 grant via API"
signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"; check_jq ".total" "1" "Revoked row pruned immediately from DB (total == 1)"

signed_call "$VAULT_URL" GET "/api/ips?groups=guests_whitelist" "$VAULT_MASTER_KEY"
check_status 200 "Re-query live Vault guests_whitelist after grant revocation"
check_jq '[.[] | select(.target_address=="93.184.216.88")] | length' "0" "93.184.216.88 deleted from real simply_ip_vault"
check_jq '[.[] | select(.target_address=="2606:4700:4700:42::/64")] | length' "1" "2606:4700:4700:42::/64 untouched in Vault"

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

public_call POST "/public/links/$REASSIGNED_TOK/submit" '{"visitor_name":"PostReassignGuest"}' "93.184.216.160"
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

public_call POST "/public/links/$DELETED_GRP_LINK_TOK/submit" '{"visitor_name":"OrphanGroupGuest"}' "93.184.216.170"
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

public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"PreRevokeGuest"}' "93.184.216.180"
check_status 200 "Visitor submission succeeds via scoped Vault service key"

signed_call "$SWL_URL" GET "/api/grants" "$SWL_MASTER_KEY"
check_status 200 "Master inspects pending grant for pre-outage IP"
RESIL_GRANT_ID="$(printf '%s' "$RESP_BODY" | jq -r '.grants[] | select(.target_address=="93.184.216.180/32") | .id')"

# Now DELETE the Vault access key itself while simply_white_list is running!
signed_call "$VAULT_URL" DELETE "/api/keys/$VAULT_SVC_ID" "$VAULT_MASTER_KEY"
check_status 204 "Delete simply_white_list's Vault access key upstream in simply_ip_vault"

public_call GET "/health"; check_status 200 "simply_white_list stays healthy even with deleted Vault key"
signed_call "$SWL_URL" GET "/api/vault-groups" "$SUPPORT_KEY"; check_status 502 "Vault groups returns clean 502 when Vault key is deleted"
public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"DuringOutage"}' "93.184.216.181"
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
public_call POST "/public/links/$RESIL_TOK/submit" '{"visitor_name":"RecoveredGuest"}' "93.184.216.181"
check_status 200 "After credential recovery, rolled-back slot is still usable"

signed_call "$SWL_URL" GET "/api/links" "$SUPPORT_KEY"
check_status 200 "Persisted Daughter key authenticates after restart"

signed_call "$SWL_URL" GET "/api/audit-logs?action=GRANT_MANUAL_REVOKE" "$SWL_MASTER_KEY"
check_status 200 "Master reads persisted audit logs"
check_jq ".logs | length" "2" "Audit log records both GRANT_MANUAL_REVOKE events"

# ── 11. Crypto & Anti-Replay Boundaries ──────────────────────────────────────
log_section "11. Crypto & Anti-Replay Boundaries"
next_ts "${SWL_URL}|${SWL_MASTER_KEY}|GET|/api/auth/me|replay"
REPLAY_TS="$NEXT_TS"
REPLAY_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "GET" "/api/auth/me" "$REPLAY_TS" "")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $REPLAY_TS" \
    -H "X-Signature-256: $REPLAY_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 200 "Valid CANONICAL_V1 signature accepted on first presentation"

# Exact replay -> 401
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $REPLAY_TS" \
    -H "X-Signature-256: $REPLAY_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Exact replayed CANONICAL_V1 signature rejected (401)"

# Hex-case-swapped replay (a-f <-> A-F) -> 401 (verifies ReplayGuard is raw digest-based)
REPLAY_HEX="${REPLAY_SIG#sha256=}"
REPLAY_HEX_SWAPPED="$(printf '%s' "$REPLAY_HEX" | tr 'a-fA-F' 'A-Fa-f')"
REPLAY_SIG_SWAPPED="sha256=$REPLAY_HEX_SWAPPED"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $REPLAY_TS" \
    -H "X-Signature-256: $REPLAY_SIG_SWAPPED" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Hex-case-swapped signature replay rejected by digest-based ReplayGuard (401)"

# Out-of-window timestamps: now - 305s and now + 305s
NOW_EPOCH="$(date +%s)"
PAST_TS=$((NOW_EPOCH - 305))
PAST_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "GET" "/api/auth/me" "$PAST_TS" "")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $PAST_TS" \
    -H "X-Signature-256: $PAST_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Timestamp skew now - 305s rejected (401)"

FUTURE_TS=$((NOW_EPOCH + 305))
FUTURE_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "GET" "/api/auth/me" "$FUTURE_TS" "")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $FUTURE_TS" \
    -H "X-Signature-256: $FUTURE_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Timestamp skew now + 305s rejected (401)"

# Non-numeric & empty X-Timestamp
BAD_TS_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "GET" "/api/auth/me" "not-a-timestamp" "")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: not-a-timestamp" \
    -H "X-Signature-256: $BAD_TS_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Non-numeric X-Timestamp rejected (401)"

HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp:   " \
    -H "X-Signature-256: $REPLAY_SIG" \
    "$SWL_URL/api/auth/me" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Empty/whitespace X-Timestamp rejected (401)"

# Body tampering after signing -> 401
next_ts "${SWL_URL}|${SWL_MASTER_KEY}|POST|/api/links|tamper"
TAMPER_TS="$NEXT_TS"
ORIG_BODY='{"group_name":"guests_whitelist","welcome_message":"Original"}'
TAMPERED_BODY='{"group_name":"guests_whitelist","welcome_message":"Tampered!"}'
TAMPER_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "POST" "/api/links" "$TAMPER_TS" "$ORIG_BODY")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X POST \
    -H "Content-Type: application/json" \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $TAMPER_TS" \
    -H "X-Signature-256: $TAMPER_SIG" \
    -d "$TAMPERED_BODY" \
    "$SWL_URL/api/links" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Body tampering after HMAC signing rejected (401)"

# Path/query tampering after signing -> 401
next_ts "${SWL_URL}|${SWL_MASTER_KEY}|GET|/api/links|pathtamper"
PT_TS="$NEXT_TS"
PT_SIG="$(hmac_sign "$SWL_MASTER_SECRET" "GET" "/api/links?limit=10" "$PT_TS" "")"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $PT_TS" \
    -H "X-Signature-256: $PT_SIG" \
    "$SWL_URL/api/links?limit=50" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 401 "Query parameter tampering after signing rejected (401)"

# ── 12. /public/probe CORS, Challenge & Dual-Stack Splicing, Bogon Matrix ────
log_section "12. /public/probe CORS, Challenge Splicing & Unconditional Bogon Rejection"

# Switch simply_white_list to a dedicated Vault service key so its in-memory timestamp tracker
# for GET /api/groups never collides with direct test-script calls to Vault using VAULT_MASTER_KEY
signed_call "$VAULT_URL" POST "/api/keys" "$VAULT_MASTER_KEY" '{"name":"SWL-Vault-Service-Key-v2"}'
check_status 200 "Create dedicated Vault service key v2 for simply_white_list boundary tests"
VAULT_SVC2_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
VAULT_SVC2_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.plaintext_key')"
VAULT_SVC2_SEC="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$VAULT_SVC2_KEY"]="$VAULT_SVC2_SEC"

signed_call "$VAULT_URL" POST "/api/keys/$VAULT_SVC2_ID/groups" "$VAULT_MASTER_KEY" \
    "{\"group_id\":\"$GUESTS_GROUP_ID\",\"can_read\":true,\"can_write\":true,\"can_delete\":true}"
check_status 200 "Grant Vault service key v2 permissions on guests_whitelist"

stop_swl
start_swl "$VAULT_SVC2_KEY" "$VAULT_SVC2_SEC" 10 || exit 1

# Create two active links (Link A and Link B) with allow_private_ips=true
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"Link A","allow_private_ips":true,"max_uses":2}'
check_status 201 "Create Link A (allow_private_ips=true) for probe/splicing tests"
LINK_A_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"Link B","allow_private_ips":true,"max_uses":2}'
check_status 201 "Create Link B (allow_private_ips=true) for cross-link token rejection"
LINK_B_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

# Default CORS absence / rejection of arbitrary Origin: https://evil.example
public_call GET "/public/links/$LINK_A_TOK"
check_status 200 "Fetch challenge 1 from Link A"
CHAL_A1="$(printf '%s' "$RESP_BODY" | jq -r '.probe_challenge')"

CORS_HDR_FILE="$WORK_DIR/cors_headers.txt"
HTTP_STATUS="$(curl -sS -D "$CORS_HDR_FILE" -o "$RESP_FILE" -w "%{http_code}" -X GET \
    -H "Origin: https://evil.example" \
    -H "X-Forwarded-For: 93.184.216.201" \
    "$SWL_URL/public/probe?challenge=$CHAL_A1" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 200 "GET /public/probe with Origin: https://evil.example returns 200 payload"
PROOF_A1_V4="$(printf '%s' "$RESP_BODY" | jq -r '.proof_token')"
if grep -qi "^access-control-allow-origin:" "$CORS_HDR_FILE" 2>/dev/null; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} /public/probe emitted unexpected Access-Control-Allow-Origin header" >&2
else
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} /public/probe omits Access-Control-Allow-Origin by default for https://evil.example" >&2
fi

HTTP_STATUS="$(curl -sS -D "$CORS_HDR_FILE" -o "$RESP_FILE" -w "%{http_code}" -X OPTIONS \
    -H "Origin: https://evil.example" \
    "$SWL_URL/public/probe" 2>/dev/null || echo "000")"
check_status 204 "OPTIONS /public/probe returns 204 No Content"
if grep -qi "^access-control-allow-origin:" "$CORS_HDR_FILE" 2>/dev/null; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} OPTIONS /public/probe emitted unexpected Access-Control-Allow-Origin header" >&2
else
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} OPTIONS /public/probe omits Access-Control-Allow-Origin by default" >&2
fi

# Replaying the same challenge on /public/probe for the same IPv4 slot -> 400
public_call GET "/public/probe?challenge=$CHAL_A1" "" "93.184.216.201"
check_status 400 "Re-probing already-claimed IPv4 slot on same challenge rejected (400)"

# Missing challenge on /public/probe -> 400
public_call GET "/public/probe" "" "93.184.216.201"
check_status 400 "GET /public/probe without challenge parameter rejected (400)"

# Reusing proof_token from Link A on Link B -> 400
CROSS_LINK_PAYLOAD="$(jq -nc --arg v4 "$PROOF_A1_V4" '{visitor_name:"CrossLinkAttacker",v4_proof_token:$v4}')"
public_call POST "/public/links/$LINK_B_TOK/submit" "$CROSS_LINK_PAYLOAD" "93.184.216.201"
check_status 400 "Reusing Link A proof_token on Link B rejected (400)"

# Splicing v4_proof_token from challenge 1 with v6_proof_token from challenge 2 on Link A -> 400
public_call GET "/public/links/$LINK_A_TOK"
check_status 200 "Fetch challenge 2 from Link A"
CHAL_A2="$(printf '%s' "$RESP_BODY" | jq -r '.probe_challenge')"
public_call GET "/public/probe?challenge=$CHAL_A2" "" "2606:4700:4700:99::1"
check_status 200 "Probe IPv6 on challenge 2"
PROOF_A2_V6="$(printf '%s' "$RESP_BODY" | jq -r '.proof_token')"

SPLICED_PAYLOAD="$(jq -nc --arg v4 "$PROOF_A1_V4" --arg v6 "$PROOF_A2_V6" '{visitor_name:"SpliceAttacker",v4_proof_token:$v4,v6_proof_token:$v6}')"
public_call POST "/public/links/$LINK_A_TOK/submit" "$SPLICED_PAYLOAD" "93.184.216.201"
check_status 400 "Splicing v4_proof_token (challenge 1) + v6_proof_token (challenge 2) rejected (400)"

# Valid submit consuming PROOF_A1_V4 succeeds once, then replaying PROOF_A1_V4 again fails with 400
VALID_A1_PAYLOAD="$(jq -nc --arg v4 "$PROOF_A1_V4" '{visitor_name:"ValidProbeUser",v4_proof_token:$v4}')"
public_call POST "/public/links/$LINK_A_TOK/submit" "$VALID_A1_PAYLOAD" "93.184.216.201"
check_status 200 "First submission with valid proof_token succeeds (200)"

public_call POST "/public/links/$LINK_A_TOK/submit" "$VALID_A1_PAYLOAD" "93.184.216.201"
check_status 400 "Replaying consumed proof_token a second time rejected (400)"

# Unconditional rejection of loopback, unspecified, link-local, documentation, and multicast IPs
# even when allow_private_ips=true and forwarded by trusted proxy (127.0.0.1)
for bogon_ip in \
    "127.0.0.1" \
    "0.0.0.0" \
    "169.254.0.1" \
    "::1" \
    "fe80::1" \
    "2001:db8::1" \
    "ff00::1"
do
    public_call POST "/public/links/$LINK_B_TOK/submit" '{"visitor_name":"BogonTest"}' "$bogon_ip"
    check_status 400 "Unconditional bogon rejection on submit (allow_private_ips=true): $bogon_ip"

    public_call GET "/public/links/$LINK_B_TOK"
    BOGON_CHAL="$(printf '%s' "$RESP_BODY" | jq -r '.probe_challenge')"
    public_call GET "/public/probe?challenge=$BOGON_CHAL" "" "$bogon_ip"
    check_status 400 "Unconditional bogon rejection on /public/probe: $bogon_ip"
done

# ── 13. Concurrency & max_uses Atomicity ─────────────────────────────────────
log_section "13. Concurrency & max_uses Atomicity (max_uses=1x10 & max_uses=3x8)"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"Race-1","max_uses":1,"whitelist_duration_days":1}'
check_status 201 "Create max_uses=1 link for 10-way concurrent race"
RACE1_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
RACE1_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

RACE1_DIR="$WORK_DIR/race1"
mkdir -p "$RACE1_DIR"
declare -a RACE1_PIDS=()
for i in $(seq 1 10); do
    (
        ch_json="$(curl -sS -H "X-Forwarded-For: 93.184.217.$i" "$SWL_URL/public/links/$RACE1_TOK" 2>/dev/null || true)"
        ch="$(printf '%s' "$ch_json" | jq -r '.probe_challenge // empty' 2>/dev/null || true)"
        v4_tok=""
        if [ -n "$ch" ]; then
            pr_json="$(curl -sS -H "X-Forwarded-For: 93.184.217.$i" "$SWL_URL/public/probe?challenge=$ch" 2>/dev/null || true)"
            v4_tok="$(printf '%s' "$pr_json" | jq -r '.proof_token // empty' 2>/dev/null || true)"
        fi
        if [ -n "$v4_tok" ]; then
            body="$(jq -nc --arg n "Racer1-$i" --arg t "$v4_tok" '{visitor_name:$n,v4_proof_token:$t}')"
        else
            body="$(jq -nc --arg n "Racer1-$i" '{visitor_name:$n}')"
        fi
        st="$(curl -sS -o "$RACE1_DIR/body_$i" -w "%{http_code}" -X POST \
            -H "Content-Type: application/json" \
            -H "X-Forwarded-For: 93.184.217.$i" \
            -d "$body" \
            "$SWL_URL/public/links/$RACE1_TOK/submit" 2>/dev/null || echo "000")"
        printf '%s\n' "$st" >"$RACE1_DIR/status_$i"
    ) &
    RACE1_PIDS+=("$!")
done
for rpid in "${RACE1_PIDS[@]}"; do
    wait "$rpid" 2>/dev/null || true
done

RACE1_OK=0
RACE1_FAIL=0
for i in $(seq 1 10); do
    st="$(cat "$RACE1_DIR/status_$i" 2>/dev/null || echo "000")"
    case "$st" in
        200) RACE1_OK=$((RACE1_OK + 1)) ;;
        400|409|410) RACE1_FAIL=$((RACE1_FAIL + 1)) ;;
    esac
done
if [ "$RACE1_OK" -eq 1 ] && [ "$RACE1_FAIL" -eq 9 ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} 10-way concurrent submit on max_uses=1: exactly 1 succeeded (200) and 9 rejected ($RACE1_FAIL)" >&2
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} 10-way concurrent submit on max_uses=1: expected 1 ok / 9 fail, got ok=$RACE1_OK fail=$RACE1_FAIL" >&2
fi

signed_call "$SWL_URL" GET "/api/links/$RACE1_ID" "$SUPPORT_KEY"
check_status 200 "Inspect max_uses=1 link after 10-way concurrent burst"
check_jq ".link.used_count" "1" "max_uses=1 link used_count == 1"
check_jq ".usages | length" "1" "max_uses=1 link recorded exactly 1 usage row"

# Repeat with max_uses=3 across 8 concurrent submits -> assert used_count == 3
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"Race-3","max_uses":3,"whitelist_duration_days":1}'
check_status 201 "Create max_uses=3 link for 8-way concurrent race"
RACE3_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
RACE3_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

RACE3_DIR="$WORK_DIR/race3"
mkdir -p "$RACE3_DIR"
declare -a RACE3_PIDS=()
for i in $(seq 1 8); do
    (
        ch_json="$(curl -sS -H "X-Forwarded-For: 93.184.218.$i" "$SWL_URL/public/links/$RACE3_TOK" 2>/dev/null || true)"
        ch="$(printf '%s' "$ch_json" | jq -r '.probe_challenge // empty' 2>/dev/null || true)"
        v4_tok=""
        if [ -n "$ch" ]; then
            pr_json="$(curl -sS -H "X-Forwarded-For: 93.184.218.$i" "$SWL_URL/public/probe?challenge=$ch" 2>/dev/null || true)"
            v4_tok="$(printf '%s' "$pr_json" | jq -r '.proof_token // empty' 2>/dev/null || true)"
        fi
        if [ -n "$v4_tok" ]; then
            body="$(jq -nc --arg n "Racer3-$i" --arg t "$v4_tok" '{visitor_name:$n,v4_proof_token:$t}')"
        else
            body="$(jq -nc --arg n "Racer3-$i" '{visitor_name:$n}')"
        fi
        st="$(curl -sS -o "$RACE3_DIR/body_$i" -w "%{http_code}" -X POST \
            -H "Content-Type: application/json" \
            -H "X-Forwarded-For: 93.184.218.$i" \
            -d "$body" \
            "$SWL_URL/public/links/$RACE3_TOK/submit" 2>/dev/null || echo "000")"
        printf '%s\n' "$st" >"$RACE3_DIR/status_$i"
    ) &
    RACE3_PIDS+=("$!")
done
for rpid in "${RACE3_PIDS[@]}"; do
    wait "$rpid" 2>/dev/null || true
done

RACE3_OK=0
RACE3_FAIL=0
for i in $(seq 1 8); do
    st="$(cat "$RACE3_DIR/status_$i" 2>/dev/null || echo "000")"
    case "$st" in
        200) RACE3_OK=$((RACE3_OK + 1)) ;;
        400|409|410) RACE3_FAIL=$((RACE3_FAIL + 1)) ;;
    esac
done
if [ "$RACE3_OK" -eq 3 ] && [ "$RACE3_FAIL" -eq 5 ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} 8-way concurrent submit on max_uses=3: exactly 3 succeeded (200) and 5 rejected ($RACE3_FAIL)" >&2
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} 8-way concurrent submit on max_uses=3: expected 3 ok / 5 fail, got ok=$RACE3_OK fail=$RACE3_FAIL" >&2
fi

signed_call "$SWL_URL" GET "/api/links/$RACE3_ID" "$SUPPORT_KEY"
check_status 200 "Inspect max_uses=3 link after 8-way concurrent burst"
check_jq ".link.used_count" "3" "max_uses=3 link used_count == 3"
check_jq ".usages | length" "3" "max_uses=3 link recorded exactly 3 usage rows"

# ── 14. Vault Lifecycle: Real-Time Permission Revocation & Group Rename ──────
log_section "14. Real-Time Daughter Permission Revocation on Submit & Group Rename Cascade Cleanup"

# Create a dedicated Vault whitelist group for lifecycle & rename testing
signed_call "$VAULT_URL" POST "/api/groups" "$VAULT_MASTER_KEY" '{"name":"rename_me_whitelist","group_type":"whitelist"}'
check_status 200 "Vault creates whitelist group rename_me_whitelist"
RENAME_GRP_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

signed_call "$VAULT_URL" POST "/api/keys/$VAULT_SVC2_ID/groups" "$VAULT_MASTER_KEY" \
    "{\"group_id\":\"$RENAME_GRP_ID\",\"can_read\":true,\"can_write\":true,\"can_delete\":true}"
check_status 200 "Grant Vault service key v2 permissions on rename_me_whitelist"

# Grant rename_me_whitelist to E2E-Support
signed_call "$SWL_URL" POST "/api/keys/$SUPPORT_ID/groups" "$SWL_MASTER_KEY" '{"group_name":"rename_me_whitelist"}'
check_status 201 "Master grants rename_me_whitelist to E2E-Support"
RENAME_PERM_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

# Daughter creates two links on rename_me_whitelist
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"rename_me_whitelist","welcome_message":"Before perm revoke","max_uses":1,"whitelist_duration_days":1}'
check_status 201 "Daughter creates link 1 on rename_me_whitelist (for real-time perm revocation check)"
REV_SUBMIT_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"rename_me_whitelist","welcome_message":"Before group rename","max_uses":1,"whitelist_duration_days":1}'
check_status 201 "Daughter creates link 2 on rename_me_whitelist (for Vault group rename cleanup check)"
REN_CLEAN_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"

# Visitor consumes link 2 first so finite IP 93.184.219.50 is registered in Vault and queued in whitelist_grants
public_call POST "/public/links/$REN_CLEAN_TOK/submit" '{"visitor_name":"RenameSurvivor"}' "93.184.219.50"
check_status 200 "Visitor registers 93.184.219.50 in rename_me_whitelist"

# Now Master revokes Daughter's permission on rename_me_whitelist BEFORE visitor submits link 1
signed_call "$SWL_URL" DELETE "/api/keys/$SUPPORT_ID/groups/$RENAME_PERM_ID" "$SWL_MASTER_KEY"
check_status 200 "Master revokes rename_me_whitelist permission from E2E-Support"

# Visitor attempts POST /public/links/{token}/submit on already-created link 1 -> must fail with 403!
public_call POST "/public/links/$REV_SUBMIT_TOK/submit" '{"visitor_name":"BlockedByRevoke"}' "93.184.219.51"
check_status 403 "Visitor submit blocked with 403 after Daughter's group permission was revoked"

# Rename group in simply_ip_vault (and verify whether PUT /api/groups/{id} exists or update via SQLite, handling BLOB/TEXT UUID storage)
signed_call "$VAULT_URL" PUT "/api/groups/$RENAME_GRP_ID" "$VAULT_MASTER_KEY" '{"name":"renamed_in_vault_whitelist"}'
if [ "$HTTP_STATUS" != "200" ]; then
    python3 -c '
import sqlite3, sys, uuid
conn = sqlite3.connect(sys.argv[1])
uid = uuid.UUID(sys.argv[2])
cur = conn.execute("UPDATE ip_groups SET name = ? WHERE id = ? OR id = ?", ("renamed_in_vault_whitelist", str(uid), uid.bytes))
assert cur.rowcount == 1, f"Expected 1 ip_groups row updated, got {cur.rowcount}"
conn.commit()
' "$VAULT_DB" "$RENAME_GRP_ID"
fi
signed_call "$VAULT_URL" GET "/api/ip_groups" "$VAULT_MASTER_KEY"
check_status 200 "Query Vault groups after rename"
check_jq "[.[] | select(.id==\"$RENAME_GRP_ID\" and .name==\"renamed_in_vault_whitelist\")] | length" "1" \
    "Vault group $RENAME_GRP_ID is now named renamed_in_vault_whitelist"

# Mark the pending grant for 93.184.219.50/32 as due (expires_at in the past) and trigger /api/maintenance/cleanup
python3 -c '
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
cur = conn.execute("UPDATE whitelist_grants SET expires_at = ? WHERE target_address = ?", ("2020-01-01T00:00:00Z", "93.184.219.50/32"))
assert cur.rowcount == 1, f"Expected 1 row updated, got {cur.rowcount}"
conn.commit()
' "$SWL_DB"

signed_call "$SWL_URL" POST "/api/maintenance/cleanup" "$SWL_MASTER_KEY"
check_status 200 "Trigger /api/maintenance/cleanup after upstream Vault group rename"
check_jq ".checked" "1" "Maintenance cleanup inspected 1 due grant"
check_jq ".removed_from_vault" "1" "Maintenance cleanup removed 1 grant from Vault using vault_group_id despite rename"
check_jq ".failed" "0" "Maintenance cleanup had 0 failures"

signed_call "$VAULT_URL" GET "/api/ips?groups=renamed_in_vault_whitelist" "$VAULT_MASTER_KEY"
check_status 200 "Query Vault IPs in renamed_in_vault_whitelist after cleanup"
check_jq '[.[] | select(.target_address=="93.184.219.50")] | length' "0" \
    "93.184.219.50 removed from Vault renamed_in_vault_whitelist via vault_group_id"

# ── 15. Size Limits, Numeric Bounds, Special Payloads, Master Immutability & Rate Limit ─
log_section "15. Payload Size Limits, Bounds, Special Payloads, Key Reassign Details & Rate Limiting"

# Oversized body (> 1 MiB default max_body_bytes) -> 413 Payload Too Large
OVERSIZED_FILE="$WORK_DIR/oversized.json"
python3 -c '
import sys
with open(sys.argv[1], "w") as f:
    f.write("{\"group_name\":\"guests_whitelist\",\"welcome_message\":\"" + ("A" * 1100000) + "\"}")
' "$OVERSIZED_FILE"
HTTP_STATUS="$(curl -sS -o "$RESP_FILE" -w "%{http_code}" -X POST \
    -H "Content-Type: application/json" \
    -H "X-API-Key: $SWL_MASTER_KEY" \
    -H "X-Timestamp: $(date +%s)" \
    -H "X-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000" \
    --data-binary "@$OVERSIZED_FILE" \
    "$SWL_URL/api/links" 2>/dev/null || echo "000")"
RESP_BODY="$(cat "$RESP_FILE" 2>/dev/null || true)"
check_status 413 "Oversized >1MiB request body rejected with 413 Payload Too Large"

# Out-of-range ttl_hours (0, -1, > max) and max_uses (0 when cap > 0, -1)
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","ttl_hours":0}'
check_status 400 "ttl_hours=0 rejected (400)"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","ttl_hours":-1}'
check_status 400 "ttl_hours=-1 rejected (400)"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","ttl_hours":73}'
check_status 400 "ttl_hours=73 (> 72h max) rejected (400)"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","max_uses":0}'
check_status 400 "max_uses=0 rejected when MAX_LINK_MAX_USES > 0 (400)"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","max_uses":-1}'
check_status 400 "max_uses=-1 rejected (400)"

# Unknown JSON fields (deny_unknown_fields) on links, keys, and public submit
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" '{"group_name":"guests_whitelist","welcome_message":"x","unexpected_field":123}'
check_status 400 "Unknown JSON field on POST /api/links rejected (deny_unknown_fields -> 400)"
signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"BadFieldKey","is_master":true}'
check_status 400 "POST /api/keys with \"is_master\":true rejected (deny_unknown_fields -> 400)"
public_call POST "/public/links/$LINK_B_TOK/submit" '{"visitor_name":"ExtraField","is_admin":true}' "93.184.219.99"
check_status 400 "Unknown JSON field on public submit rejected (deny_unknown_fields -> 400)"

# Malformed UUID path parameter -> 400
signed_call "$SWL_URL" GET "/api/links/not-a-valid-uuid" "$SWL_MASTER_KEY"
check_status 400 "Malformed UUID path on GET /api/links/{id} returns 400 JSON"
signed_call "$SWL_URL" DELETE "/api/keys/not-a-valid-uuid" "$SWL_MASTER_KEY"
check_status 400 "Malformed UUID path on DELETE /api/keys/{id} returns 400 JSON"

# Special / Unicode / HTML strings in visitor_name, cause_note, and welcome_message safely round-tripped
UNICODE_CAUSE='Ops & "Bastion" < Café > — 東京 🚀'
UNICODE_WELCOME=$'Welcome <script>alert("xss")</script> & "friends"!\nLine 2: こんにちは 🌐'
UNICODE_VISITOR='Élodie O'\''Connor <Dev & QA> 🛡️'
CREATE_UNI_BODY="$(jq -nc --arg g "guests_whitelist" --arg c "$UNICODE_CAUSE" --arg w "$UNICODE_WELCOME" \
    '{group_name:$g,cause_note:$c,welcome_message:$w,max_uses:1,whitelist_duration_days:1}')"
signed_call "$SWL_URL" POST "/api/links" "$SUPPORT_KEY" "$CREATE_UNI_BODY"
check_status 201 "Create link with Unicode/HTML/special characters in cause_note & welcome_message"
UNI_LINK_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"
UNI_LINK_TOK="$(printf '%s' "$RESP_BODY" | jq -r '.token')"
check_jq ".cause_note" "$UNICODE_CAUSE" "cause_note round-trips Unicode/HTML intact"
check_jq ".welcome_message" "$UNICODE_WELCOME" "welcome_message round-trips multiline Unicode/HTML intact"

SUBMIT_UNI_BODY="$(jq -nc --arg v "$UNICODE_VISITOR" '{visitor_name:$v}')"
public_call POST "/public/links/$UNI_LINK_TOK/submit" "$SUBMIT_UNI_BODY" "93.184.219.123"
check_status 200 "Submit visitor_name with Unicode/HTML/quotes succeeds"
check_jq ".visitor_name" "$UNICODE_VISITOR" "visitor_name round-trips Unicode/HTML intact"
check_jq ".welcome_message" "$UNICODE_WELCOME" "welcome_message revealed intact on submit"
check_jq ".applied_cause" "$UNICODE_VISITOR | $UNICODE_CAUSE | key: E2E-Support" "applied_cause composes Unicode strings cleanly"

# Verify DELETE /api/keys/{id} with owned links returns 409 including owned_link_count + owned_links array, then atomic ?reassign_to=
signed_call "$SWL_URL" POST "/api/keys" "$SWL_MASTER_KEY" '{"name":"E2E-TransferOwner","allowed_groups":["guests_whitelist"]}'
check_status 201 "Create E2E-TransferOwner key"
XFER_ID="$(printf '%s' "$RESP_BODY" | jq -r '.key.id')"
XFER_KEY="$(printf '%s' "$RESP_BODY" | jq -r '.api_key')"
XFER_SEC="$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')"
SIGNING_SECRETS["$XFER_KEY"]="$XFER_SEC"

signed_call "$SWL_URL" POST "/api/links" "$XFER_KEY" '{"group_name":"guests_whitelist","welcome_message":"Owned Link 1"}'
check_status 201 "E2E-TransferOwner creates link"
XFER_LINK_ID="$(printf '%s' "$RESP_BODY" | jq -r '.id')"

signed_call "$SWL_URL" DELETE "/api/keys/$XFER_ID" "$SWL_MASTER_KEY"
check_status 409 "DELETE /api/keys/{id} with owned links returns 409 Conflict"
check_jq ".owned_link_count" "1" "409 response includes owned_link_count == 1"
check_jq ".owned_links | length" "1" "409 response includes owned_links array of length 1"
check_jq ".owned_links[0].id" "$XFER_LINK_ID" "409 owned_links[0].id matches owned link UUID"

signed_call "$SWL_URL" DELETE "/api/keys/$XFER_ID?reassign_to=$SUPPORT_ID" "$SWL_MASTER_KEY"
check_status 200 "Atomic key deletion with ?reassign_to= succeeds (200)"
signed_call "$SWL_URL" GET "/api/links/$XFER_LINK_ID" "$SUPPORT_KEY"
check_status 200 "Recipient key E2E-Support now owns reassigned link"
check_jq ".link.owner_key_id" "$SUPPORT_ID" "Reassigned link owner_key_id updated to E2E-Support"

# Public per-IP rate limiting burst -> 429 Too Many Requests (isolated source IP via X-Forwarded-For so 127.0.0.1 is unaffected)
RATE_TEST_IP="198.51.100.250"
HIT_429=0
for _ in $(seq 1 190); do
    public_call GET "/public/links/$LINK_B_TOK" "" "$RATE_TEST_IP"
    if [ "$HTTP_STATUS" = "429" ]; then
        HIT_429=1
        break
    fi
done
if [ "$HIT_429" -eq 1 ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts) ${GREEN}[PASS]${RESET} Public rate limiter enforces 429 Too Many Requests on burst from $RATE_TEST_IP" >&2
    check_jq ".error | length > 0" "true" "429 response returns structured JSON error message"
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts) ${RED}[FAIL]${RESET} Expected 429 Too Many Requests after 190 public requests from $RATE_TEST_IP (last status: $HTTP_STATUS)" >&2
fi

# Confirm different client IP remains completely unblocked after rate-limit burst
public_call GET "/public/links/$LINK_B_TOK" "" "198.51.100.251"
check_status 200 "Distinct client IP remains unblocked by rate limiter (200)"

# ── Summary ──────────────────────────────────────────────────────────────────
log_section "E2E Summary"
log "Passed: $PASS_COUNT | Failed: $FAIL_COUNT"
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
exit 0
