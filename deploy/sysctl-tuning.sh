#!/bin/sh
# Optional host sysctl tuning for high-concurrency Relvo deployments.
#
# OPT-IN ONLY: install.sh applies this solely with --sysctl, and
# running this script directly is an explicit operator decision.
# Every value below is a starting point for a busy commercial host,
# not a correctness requirement: Relvo runs fine on stock defaults,
# and small hosts should lower fs.file-max / backlogs to fit RAM.
#
# apply  writes /etc/sysctl.d/99-relvo.conf (0644, idempotent
#        overwrite) and applies it with `sysctl -p <file>` when
#        sysctl(8) is available; otherwise it warns and leaves the
#        drop-in for the next boot / `sysctl --system`.
# remove deletes the drop-in. NOTE: removing the file does not lower
#        limits already raised in the RUNNING kernel; reboot, run
#        `sysctl --system` after restoring distro defaults, or reset
#        the individual keys by hand to fully revert.
# --dry-run prints the drop-in and the target path; no writes.
#
# POSIX sh, set -eu. Never executed by repo gates (sh -n/shellcheck).
set -eu
prog=${0##*/}
target=/etc/sysctl.d/99-relvo.conf
action=

die() { printf '%s: error: %s\n' "$prog" "$*" >&2; exit 1; }
warn() { printf '%s: warning: %s\n' "$prog" "$*" >&2; }
log() { printf '%s: %s\n' "$prog" "$*"; }

usage() {
    cat <<EOF
Usage: sh sysctl-tuning.sh <apply|remove> [--dry-run]
  apply   write $target and apply it (root; idempotent)
  remove  delete $target (root; running kernel unaffected, see header)
EOF
}

write_dropin() {
    # $1 = destination path. Values are commented at the point of
    # use so an operator can audit/revert line by line.
    cat >"$1" <<'EOF'
# Relvo optional high-concurrency tuning (deploy/sysctl-tuning.sh).
# Opt-in only: delete this file (or run sysctl-tuning.sh remove)
# and reboot / run `sysctl --system` to revert to distro defaults.
# Raise the open-file ceiling for large numbers of proxied conns.
fs.file-max = 1048576
# Accept-queue/backlog headroom for bursty connection storms.
net.core.somaxconn = 16384
net.ipv4.tcp_max_syn_backlog = 16384
# Widen the ephemeral port range available to outbound conns.
net.ipv4.ip_local_port_range = 1024 65535
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        apply | remove)
            [ -z "$action" ] || die "only one of apply/remove may be given"
            action=$1
            shift
            ;;
        --dry-run) dry_run=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
dry_run=${dry_run:-0}
[ -n "$action" ] || { usage >&2; exit 2; }

if [ "$dry_run" -eq 1 ]; then
    printf 'dry-run: action=%s target=%s (no writes)\n' "$action" "$target"
    if [ "$action" = apply ]; then
        printf 'dry-run: would write drop-in and run: sysctl -p %s\n' "$target"
        write_dropin /dev/stdout
    else
        printf 'dry-run: would remove %s\n' "$target"
    fi
    exit 0
fi

[ "$(id -u)" -eq 0 ] || die "must run as root for apply/remove (use --dry-run to preview)"

case "$action" in
    apply)
        mkdir -p /etc/sysctl.d || die "cannot create /etc/sysctl.d"
        write_dropin "$target" || die "cannot write $target"
        chmod 0644 "$target"
        log "wrote $target"
        if command -v sysctl >/dev/null 2>&1; then
            if sysctl -p "$target" >/dev/null; then
                log "applied $target"
            else
                warn "sysctl -p $target failed; drop-in applies at next boot"
            fi
        else
            warn "sysctl(8) not found; drop-in will apply at next boot or via sysctl --system"
        fi
        ;;
    remove)
        if [ -f "$target" ]; then
            rm -f -- "$target" || die "cannot remove $target"
            log "removed $target"
        else
            log "$target already absent; nothing to do"
        fi
        warn "running kernel keeps raised values until reboot or manual reset"
        ;;
esac
