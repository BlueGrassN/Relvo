#!/usr/bin/env bash
# Run from Relvo/ after sourcing build-env.sh. This launcher holds both slots.
set -euo pipefail
: "${CARGO_TARGET_DIR:?Set the task target directory first}"
[[ -f bench/capacity.py && -f Cargo.lock ]] || { echo 'Run from Relvo/' >&2; exit 2; }
locks=/root/relvo-builds/locks
exec 7>>"$locks/slot-0.lock" 8>>"$locks/slot-1.lock"
flock -x 7
flock -x 8

parent=$(readlink /proc/self/ns/net)
exec unshare --net --pid --fork --kill-child=KILL --mount-proc -- bash -s -- "$parent" "$@" <<'NETNS'
set -euo pipefail
parent=$1
shift
child=$(readlink /proc/self/ns/net)
links=$(ip -o link show)
if [[ $$ != 1 || -z $child || -z $parent || $child == "$parent" || $links == *$'\n'* || ! $links =~ ^1:[[:space:]]+lo: ]]; then
    echo 'Refusing to configure anything outside a new loopback-only namespace' >&2
    exit 1
fi
# Same private destination fixture as scripts/test-loopback-netns.sh. All
# listeners are bound to dynamically reserved ports on 127.0.0.1.
ip link set lo up
ip route add local 198.18.0.1/32 dev lo src 127.0.0.1
if command -v nft >/dev/null && nft list tables >/dev/null 2>&1; then
    nft add table ip relvo_load
    nft 'add chain ip relvo_load output { type nat hook output priority dstnat; }'
    for proto in tcp udp; do
        nft add rule ip relvo_load output ip daddr 198.18.0.1 "$proto" dport 1-65535 dnat to 127.0.0.1
    done
else
    for proto in tcp udp; do
        iptables -t nat -A OUTPUT -d 198.18.0.1 -p "$proto" -j DNAT --to-destination 127.0.0.1
    done
fi
export RELVO_TEST_NETNS=$child
exec python3 -B bench/capacity.py "$@"
NETNS
