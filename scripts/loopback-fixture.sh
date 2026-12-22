#!/usr/bin/env bash
# Shared by test launchers after unshare. Never modify the parent namespace.
prepare_loopback() {
  local parent=$1 profile=$2 child links fixture route nft_usable proto fixture6 route6 direct
  child=$(readlink /proc/self/ns/net)
  links=$(ip -o link show)
  if [[ $$ != 1 || -z $child || -z $parent || $child == "$parent" || $links == *$'\n'* || ! $links =~ ^1:[[:space:]]+lo: ]]; then
    printf 'Refusing to configure anything outside a fresh loopback-only namespace.\n' >&2
    exit 1
  fi
  export RELVO_TEST_NETNS=$child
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

  if [[ $profile == dual ]]; then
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

  if [[ $profile == direct ]]; then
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
}

run_loopback_test() {
  local package=$1 target=$2 selection=$3 status result
  local -a profile_args=()
  if [[ $target == managed_tunnel_test && $selection == --ignored ]]; then
    # Resident memory is a release-binary budget. Use the shipping profile.
    profile_args+=(--release)
  fi
  shift 3
  printf 'Isolated loopback: %s\n' "$target"
  status=0
  result=$(RUSTC_WRAPPER='' cargo test -q "${profile_args[@]}" --offline --locked -p "$package" --test "$target" -- "$selection" --test-threads=1 "$@") || status=$?
  printf '%s\n' "$result"
  (( status == 0 )) || exit "$status"
  if ! grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;' <<<"$result"; then
    printf 'No verified nonempty isolated test result for %s.\n' "$target" >&2
    exit 1
  fi
}
