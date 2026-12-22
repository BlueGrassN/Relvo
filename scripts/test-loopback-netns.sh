#!/usr/bin/env bash
# Run Rust suites from Relvo/ with a dedicated CARGO_TARGET_DIR.
#   bash scripts/test-loopback-netns.sh udp    # established UDP suites
#   bash scripts/test-loopback-netns.sh engine # rule-manager suite
#   bash scripts/test-loopback-netns.sh ca-handover # live traffic through a restored CA rotation
#   bash scripts/test-loopback-netns.sh cli    # standalone binary
# Run 'bash scripts/test-loopback-netns.sh bench [driver options]' in isolation.
# Warm the matching Cargo dependencies with the regular locked tests first. This
# launcher is offline and never changes the parent namespace or its firewall.
set -euo pipefail

suite=${1:-}
package=relvo-core
case $suite in
  udp) targets=(udp_test udp_reload_test udp_drain_test udp_limits proxy_proto) ;;
  engine) targets=(engine_test) ;;
  mtls-chain) targets=(mtls_chain) ;;
  socket-budget) targets=(socket_budget_test) ;;
  w4-tcp) targets=(tcp_direct tcp_splice_linux tcp_rst) ;;
  w4-udp) targets=(udp_direct port_ranges) ;;
  w4-dual) targets=(dual_stack) ;;
  ca-handover) package=relvo-panel; targets=(private_control) ;;
  agent-memory) package=relvo-agent; targets=(managed_tunnel_test) ;;
  agent-retire) package=relvo-agent; targets=(runtime_test) ;;
  cli) package=relvo-cli; targets=(cli_test) ;;
  bench) targets=() ;;
  *) printf 'Usage: bash scripts/test-loopback-netns.sh {udp|engine|mtls-chain|socket-budget|w4-tcp|w4-udp|w4-dual|cli|agent-retire|agent-memory|ca-handover|bench [options]}\n' >&2; exit 2 ;;
esac
shift
if [[ ! -f Cargo.lock || ! -f crates/$package/Cargo.toml ]]; then
  printf 'Run from the Community repository root.\n' >&2
  exit 2
fi
if [[ $suite == bench ]]; then
  [[ -f bench/compare.py ]] || { printf 'Missing benchmark driver.\n' >&2; exit 2; }
else
  [[ -n ${CARGO_TARGET_DIR:-} ]] || { printf 'Set CARGO_TARGET_DIR for Rust tests.\n' >&2; exit 2; }
  (( $# == 0 )) || { printf 'Test suites take no additional arguments.\n' >&2; exit 2; }
  for target in "${targets[@]}"; do
    [[ -f crates/$package/tests/$target.rs ]] || { printf 'Missing test target: %s\n' "$target" >&2; exit 2; }
  done
  set -- "${targets[@]}"
fi

parent=$(readlink /proc/self/ns/net)
# Losing the launcher kills PID 1, so the kernel also reaps its test descendants.
exec unshare --net --pid --fork --kill-child=KILL --mount-proc -- bash -s -- "$parent" "$suite" "$package" "$@" <<'NETNS'
set -euo pipefail
parent=$1 suite=$2 package=$3
shift 3
source scripts/loopback-fixture.sh
profile=ipv4
case $suite in
  cli|ca-handover) profile=direct ;;
  w4-dual) profile=dual ;;
esac
prepare_loopback "$parent" "$profile"
if [[ $suite == bench ]]; then
  export PYTHONDONTWRITEBYTECODE=1
  exec python3 bench/compare.py "$@"
fi
# Run the dedicated W4 and mTLS suites in full, including namespace-only cases.
selection=--ignored
case $suite in mtls-chain|w4-tcp|w4-udp|w4-dual) selection=--include-ignored ;; esac
args=()
if [[ $suite == agent-memory ]]; then args+=(--nocapture); fi
for target in "$@"; do
  run_loopback_test "$package" "$target" "$selection" "${args[@]}"
done
NETNS
