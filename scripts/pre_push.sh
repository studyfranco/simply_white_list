#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

test_output=$(mktemp)
trap 'rm -f -- "$test_output"' EXIT
cargo test | tee "$test_output"
if ! awk '
    /^test result:/ {
        summaries++
        if ($0 !~ /; 0 failed; 0 ignored;/) bad = 1
    }
    END { exit (!summaries || bad) }
' "$test_output"; then
    echo "Expected every test suite to report zero failures and zero ignored tests." >&2
    exit 1
fi

[ -f Cargo.lock ] || cargo generate-lockfile --quiet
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
check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
check_uncompiled chrono-tz cargo tree --prefix none --format '{p}' --target all -i chrono-tz
check_uncompiled sea-orm-migration cargo tree --prefix none --format '{p}' --target all -i sea-orm-migration
check_uncompiled tokio-cron-scheduler cargo tree --prefix none --format '{p}' --target all -i tokio-cron-scheduler
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
bash -n scripts/test_e2e.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
