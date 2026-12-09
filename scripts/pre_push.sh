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
cargo audit --deny warnings
bash -n scripts/test_e2e.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh

# Cargo reports an unmatched package ID when the lockfile omits the crate entirely.
if tree=$(cargo tree -i chrono 2>"$test_output"); then
    [[ -z "$tree" ]] || { echo "$tree" >&2; exit 1; }
elif ! grep -Fq 'package ID specification `chrono` did not match any packages' "$test_output"; then
    cat "$test_output" >&2
    exit 1
fi
