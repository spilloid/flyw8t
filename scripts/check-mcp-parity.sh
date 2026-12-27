#!/usr/bin/env bash
# Run on Linux with disposable PostgreSQL and headless Chrome.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${FLYW8T_TEST_DATABASE_URL:?Set a disposable PostgreSQL URL with CREATEDB}"
export CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu
export FLYW8T_TEST_MCP_BINARY="${CARGO_TARGET_DIR:-$PWD/target}/$CARGO_BUILD_TARGET/debug/flyw8t-mcp"
export FLYW8T_TEST_SYNTHETIC_CAPTURE=1

python3 -B scripts/mcp_parity.py --base "${1:-HEAD}"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
python3 -B -m unittest discover -s scripts -p 'test_mcp*.py' -v 2>&1 | tee "$log"
grep -Eq '^Ran [1-9][0-9]* tests' "$log"
cargo build --locked -p flyw8t-mcp
test -x "$FLYW8T_TEST_MCP_BINARY"
cargo test --locked -p flyw8t-mcp

check_one() {
  local suite=$1 case_name=$2
  shift 2
  cargo test --locked -p flyw8t-server --test "$suite" "$@" -- --ignored --exact "$case_name" --show-output | tee "$log"
  grep -Fq "test $case_name ... ok" "$log"
  grep -Fq 'test result: ok. 1 passed' "$log"
}
check_one mcp_parity stdio_mcp_parity
grep -Fq 'MCP device calls verified' "$log"
check_one mcp_boundaries stdio_denies_private_browser_actions
check_one mcp_parity stdio_mcp_parity --features desktop-pilot
grep -Fq 'MCP device calls verified' "$log"
check_one support_browser two_browsers_pair_consent_and_share_a_tab
grep -Fq 'MCP browser calls verified' "$log"
check_one desktop_admission enrolled_desktop_admission_binds_scope_passkey_target_and_one_time_socket
grep -Fq 'MCP rejected all native desktop receipt IDs' "$log"
