#!/usr/bin/env bash
# Run Rust suites from Relvo/ with a dedicated CARGO_TARGET_DIR.
#   bash scripts/test-loopback-netns.sh udp    # established UDP suites
#   bash scripts/test-loopback-netns.sh engine # rule-manager suite
#   bash scripts/test-loopback-netns.sh cli    # standalone binary
# Run 'bash scripts/test-loopback-netns.sh bench [driver options]' in isolation.
# Warm the matching Cargo dependencies with the regular locked tests first. This
# launcher is offline and never changes the parent namespace or its firewall.
set -euo pipefail

suite=${1:-}
package=relvo-core
crate_root=crates
case $suite in
  udp) targets=(udp_test udp_reload_test udp_drain_test udp_limits proxy_proto) ;;
  direct-targets|managed-transport)
    cd ../Relvo-Pro
    crate_root=pro-crates
    package=relvo-agent-pro
    targets=("${suite//-/_}")
    ;;
  fed-grant|panel-transport|panel-failover|port-retry)
    # Optional sibling checkout only. Leave community-only suites independent.
    cd ../Relvo-Pro
    crate_root=pro-crates
    package=relvo-panel-pro
    case $suite in
      panel-transport) targets=(managed_transport) ;;
      panel-failover) targets=(failover) ;;
      port-retry) targets=(port_retry) ;;
      *) targets=(grant_distribution) ;;
    esac
    ;;
  engine) targets=(engine_test) ;;
  mtls-chain) targets=(mtls_chain) ;;
  socket-budget) targets=(socket_budget_test) ;;
  w4-tcp) targets=(tcp_direct tcp_splice_linux tcp_rst) ;;
  w4-udp) targets=(udp_direct port_ranges) ;;
  w4-dual) targets=(dual_stack) ;;
  agent-retire) package=relvo-agent; targets=(runtime_test) ;;
  cli) package=relvo-cli; targets=(cli_test) ;;
  bench) targets=() ;;
  *) printf 'Usage: bash scripts/test-loopback-netns.sh {udp|engine|direct-targets|managed-transport|fed-grant|panel-transport|panel-failover|port-retry|mtls-chain|socket-budget|w4-tcp|w4-udp|w4-dual|cli|agent-retire|bench [options]}\n' >&2; exit 2 ;;
esac
shift
if [[ ! -f Cargo.lock || ! -f $crate_root/$package/Cargo.toml ]]; then
  printf 'Run from the Community repository root.\n' >&2
  exit 2
fi
if [[ $suite == bench ]]; then
  [[ -f bench/compare.py ]] || { printf 'Missing benchmark driver.\n' >&2; exit 2; }
else
  [[ -n ${CARGO_TARGET_DIR:-} ]] || { printf 'Set CARGO_TARGET_DIR for Rust tests.\n' >&2; exit 2; }
  (( $# == 0 )) || { printf 'Test suites take no additional arguments.\n' >&2; exit 2; }
  for target in "${targets[@]}"; do
    [[ -f $crate_root/$package/tests/$target.rs ]] || { printf 'Missing test target: %s\n' "$target" >&2; exit 2; }
  done
  set -- "${targets[@]}"
fi

parent=$(readlink /proc/self/ns/net)
# Losing the launcher kills PID 1, so the kernel also reaps its test descendants.
exec unshare --net --pid --fork --kill-child=KILL --mount-proc -- bash -s -- "$parent" "$suite" "$package" "$@" <<'NETNS'
set -euo pipefail
parent=$1 suite=$2 package=$3
shift 3
child=$(readlink /proc/self/ns/net)
links=$(ip -o link show)
if [[ $$ != 1 || -z $child || -z $parent || $child == "$parent" || $links == *$'\n'* || ! $links =~ ^1:[[:space:]]+lo: ]]; then
  printf 'Refusing to configure anything outside a fresh loopback-only namespace.\n' >&2
  exit 1
fi
export RELVO_TEST_NETNS=$child
test_args=()
if [[ $suite == port-retry || $suite == fed-grant || $suite == panel-failover ]]; then
  # Only change ephemeral allocation inside this fresh namespace. The
  # allocator excludes 32768-60999, and the fixture binds loopback:0.
  printf '21000 31000\n' > /proc/sys/net/ipv4/ip_local_port_range
  test_args+=(--nocapture)
fi
if [[ $suite == fed-grant ]]; then
  # Reserve a test-selected TLS port on loopback:0, then move the isolated
  # ephemeral range away. The real managed allocator excludes both the
  # current ephemeral range and 32768..60999 even on test installations.
  RELVO_TEST_PAIR_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  export RELVO_TEST_PAIR_PORT
  printf '32768 60999\n' > /proc/sys/net/ipv4/ip_local_port_range
fi
# SSRF coordination: 198.18.0.1 below (and 2606:4700:4700::1111 for
# w4-dual) are local fake-public fixtures DNAT'd to loopback inside this
# namespace only. SSRF blocks 198.18.0.0/15 (LAN-gated) when
# allow_private_lan=false, so every suite borrowing it as a rule target
# MUST build its rules with allow_private_lan=true (see the rule()
# helpers in engine_test.rs, port_ranges.rs, socket_budget_test.rs and
# dual_stack.rs). The v6 fixture deliberately avoids 2001:db8::/32
# documentation space, which SSRF blocks unconditionally regardless of
# allow_private_lan; a routable global unicast prefix is used instead and
# every packet to it stays inside this namespace via the local route and
# DNAT below. This script carries no inline relvo config: it only installs
# the routes/DNAT above and then runs cargo test, so the flag lives in
# those test fixtures.
fixture=198.18.0.1
ip link set lo up
ip route add local "$fixture/32" dev lo src 127.0.0.1
route=$(ip -4 -o route get "$fixture")
if [[ ! " $route " =~ [[:space:]]dev[[:space:]]+lo[[:space:]] || ! " $route " =~ [[:space:]]src[[:space:]]+127\.0\.0\.1[[:space:]] ]]; then
  printf 'Unexpected local route: %s\n' "$route" >&2
  exit 1
fi
nft_usable=0
if command -v nft >/dev/null 2>&1; then
  # Presence of the nft binary does not prove the kernel has nf_tables;
  # probe it and fall back to iptables loudly instead of failing obscurely.
  if nft list tables >/dev/null 2>&1; then
    nft_usable=1
  else
    printf 'nft is installed but kernel nf_tables is unavailable; falling back to iptables DNAT.\n' >&2
  fi
fi
if [[ $nft_usable == 1 ]]; then
  nft add table ip relvo_fixture
  nft 'add chain ip relvo_fixture output { type nat hook output priority dstnat; }'
  for proto in udp tcp; do
    nft add rule ip relvo_fixture output ip daddr "$fixture" "$proto" dport 1-65535 dnat to 127.0.0.1
  done
else
  command -v iptables >/dev/null 2>&1 || { printf 'Neither kernel nf_tables (via nft) nor iptables is available for DNAT.\n' >&2; exit 1; }
  for proto in udp tcp; do
    iptables -t nat -A OUTPUT -d "$fixture/32" -p "$proto" --dport 1:65535 -j DNAT --to-destination 127.0.0.1
  done
fi

if [[ $suite == w4-dual ]]; then
  fixture6=2606:4700:4700::1111
  ip -6 route add local "$fixture6/128" dev lo src ::1
  route6=$(ip -6 -o route get "$fixture6")
  if [[ ! " $route6 " =~ [[:space:]]dev[[:space:]]+lo[[:space:]] || ! " $route6 " =~ [[:space:]]src[[:space:]]+::1[[:space:]] ]]; then
    printf 'Unexpected local IPv6 route: %s\n' "$route6" >&2
    exit 1
  fi
  if [[ $nft_usable == 1 ]]; then
    nft add table ip6 relvo_fixture
    nft 'add chain ip6 relvo_fixture output { type nat hook output priority dstnat; }'
    for proto in udp tcp; do
      nft add rule ip6 relvo_fixture output ip6 daddr "$fixture6" "$proto" dport 1-65535 dnat to ::1
    done
  else
    command -v ip6tables >/dev/null 2>&1 || { printf 'Neither kernel nf_tables (via nft) nor ip6tables is available for IPv6 DNAT.\n' >&2; exit 1; }
    for proto in udp tcp; do
      ip6tables -t nat -A OUTPUT -d "$fixture6/128" -p "$proto" --dport 1:65535 -j DNAT --to-destination ::1
    done
  fi
fi

if [[ $suite == cli || $suite == fed-grant ]]; then
  # cli_test exchange cases dial the public-literal DIRECT fixture
  # (93.184.216.34, crates/relvo-cli/tests/cli_test.rs) expecting it to
  # reach their loopback origin listeners; route+DNAT it like the
  # 198.18.0.1 fixture above, inside this namespace only.
  direct=93.184.216.34
  ip route add local "$direct/32" dev lo src 127.0.0.1
  route=$(ip -4 -o route get "$direct")
  if [[ ! " $route " =~ [[:space:]]dev[[:space:]]+lo[[:space:]] || ! " $route " =~ [[:space:]]src[[:space:]]+127\.0\.0\.1[[:space:]] ]]; then
    printf 'Unexpected local route for DIRECT fixture\n' >&2
    exit 1
  fi
  if [[ $nft_usable == 1 ]]; then
    for proto in udp tcp; do
      nft add rule ip relvo_fixture output ip daddr "$direct" "$proto" dport 1-65535 dnat to 127.0.0.1
    done
  else
    for proto in udp tcp; do
      iptables -t nat -A OUTPUT -d "$direct/32" -p "$proto" --dport 1:65535 -j DNAT --to-destination 127.0.0.1
    done
  fi
fi

if [[ $suite == bench ]]; then
  export PYTHONDONTWRITEBYTECODE=1
  exec python3 bench/compare.py "$@"
fi
# Run the dedicated W4 and mTLS suites in full, including namespace-only cases.
selection=--ignored
case $suite in direct-targets|managed-transport|fed-grant|panel-transport|panel-failover|port-retry|mtls-chain|w4-tcp|w4-udp|w4-dual) selection=--include-ignored ;; esac
for target in "$@"; do
  printf 'Isolated loopback: %s\n' "$target"
  status=0
  result=$(RUSTC_WRAPPER= cargo test -q --offline --locked -p "$package" --test "$target" -- "$selection" --test-threads=1 "${test_args[@]}") || status=$?
  printf '%s\n' "$result"
  (( status == 0 )) || exit "$status"
  if ! grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;' <<<"$result"; then
    printf 'No verified nonempty isolated test result for %s.\n' "$target" >&2
    exit 1
  fi
done
NETNS
