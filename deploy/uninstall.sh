#!/bin/sh
# Relvo uninstaller (POSIX sh). Calls `<bin> service uninstall
# [--purge]` before removing a service binary. When a binary is
# missing, stop and remove its orphaned unit through the local init.
# Only fixed service paths are removed.
#
# Without --purge, configuration and service data stay in place.
# Purge deletes the selected service's active working directory and
# the panel config for a panel purge. Agent config is preserved.
# SQLite database, node identity and (panel) CA material in them
# are NOT recoverable without an encrypted backup. Purge
# therefore requires the explicit env confirmation
# RELVO_CONFIRM_PURGE=purge-data.
# The CLI is binary-only unless it has a native service unit. In that
# case its own uninstaller checks the unit before removing it. CLI purge
# also removes /etc/relvo/rules.toml and the standalone working directory
# (/etc/relvo/relvo for procd, /var/lib/relvo/relvo for systemd or OpenRC).
# --dry-run prints the plan and touches nothing.
set -eu
prog=${0##*/}
component=all; purge=0; sysctl_flag=0; dry_run=0; init=unknown
usage() { cat <<EOF
Usage: sh uninstall.sh [--component <all|panel|agent|cli>] [--purge] [--sysctl] [--dry-run]
  --component    default all (relvo + relvo-panel + relvo-agent)
  --purge        also delete the selected service working directory under /etc/relvo
                 for procd or /var/lib/relvo for systemd and OpenRC.
                 Panel purge also deletes /etc/relvo/relvo-panel.toml.
                 (RELVO_CONFIRM_PURGE=purge-data; data loss!)
                 For an installed CLI service, delete /etc/relvo/rules.toml and its working directory
                 (/etc/relvo/relvo for procd, /var/lib/relvo/relvo for systemd or OpenRC).
                 The separate Agent configuration /etc/relvo/agent.toml is preserved.
  --sysctl       also remove the opt-in sysctl drop-in
  --dry-run      print plan only; no writes, no confirmation needed
EOF
}
die() { printf '%s: error: %s\n' "$prog" "$*" >&2; exit 1; }
warn() { printf '%s: warning: %s\n' "$prog" "$*" >&2; }
log() { printf '%s: %s\n' "$prog" "$*"; }
while [ $# -gt 0 ]; do case "$1" in
  --component) [ $# -ge 2 ] || die "--component needs a value"; component=$2; shift 2;;
  --component=*) component=${1#*=}; shift;;
  --purge) purge=1; shift;; --sysctl) sysctl_flag=1; shift;; --dry-run) dry_run=1; shift;;
  -h|--help) usage; exit 0;;
  *) die "unknown option: $1";;
esac; done
case "$component" in all|panel|agent|cli) ;; *) die "invalid --component: $component";; esac
detect_init() {
  _comm=$(cat /proc/1/comm 2>/dev/null || true)
  case "$_comm" in systemd) init=systemd; return;; openrc-init) init=openrc; return;; procd) init=procd; return;; esac
  if [ -d /run/systemd/system ]; then init=systemd
  elif [ -x /sbin/openrc-run ]; then init=openrc
  elif [ -x /sbin/procd ] || [ -f /etc/rc.common ] || [ -f /etc/openwrt_release ]; then init=procd; fi
}
script_dir=$(dirname -- "$0"); case "$script_dir" in /*) ;; *) script_dir=$PWD/$script_dir;; esac
detect_init
case "$init" in
  procd) state_root=/etc/relvo;;
  systemd|openrc) state_root=/var/lib/relvo;;
  *) state_root=;;
esac
selected() { case "$component" in all) return 0;; panel) [ "$1" = relvo-panel ];; agent) [ "$1" = relvo-agent ];; cli) [ "$1" = relvo ];; esac; }
has_service_cli() { _out=$("$1" --help 2>&1 || true); printf '%s\n' "$_out" | grep -Eq '^[[:space:]]*service([[:space:]]|$)' 2>/dev/null; }
unit_path_for() { # $1=name; prints the unit path for the detected init
  case "$init" in
    systemd) printf '/etc/systemd/system/%s.service' "$1";;
    openrc|procd) printf '/etc/init.d/%s' "$1";;
    *) printf '/etc/systemd/system/%s.service' "$1";;
  esac
}
disable_orphan() { # $1=name $2=unit (absent unit = success; idempotent)
  _name=$1
  [ -e "$2" ] || [ -L "$2" ] || return 0
  # A failed stop must leave the unit and state available for recovery.
  case "$init" in
    systemd) systemctl disable --now "$_name" || die "cannot stop and disable $_name";;
    openrc) rc-service "$_name" stop || die "cannot stop $_name"
      rc-update del "$_name" default || die "cannot disable $_name";;
    procd) "$2" stop || die "cannot stop $_name"
      "$2" disable || die "cannot disable $_name";;
    *) die "cannot stop $_name with an unknown init system";;
  esac
}
if [ "$dry_run" -eq 1 ]; then
  printf 'dry-run: no writes; component=%s init=%s purge=%s sysctl=%s\n' "$component" "$init" "$purge" "$sysctl_flag"
  for _bin in relvo-panel relvo-agent relvo; do if selected "$_bin"; then
    case "$_bin" in
      relvo)
        printf 'dry-run: if a CLI unit exists, would run /usr/local/bin/relvo service uninstall%s before removing the binary\n' "$([ "$purge" -eq 1 ] && printf ' --purge')"
        if [ "$purge" -eq 1 ]; then
          case "$init" in
            procd) _cli_state=/etc/relvo/relvo;;
            *) _cli_state=/var/lib/relvo/relvo;;
          esac
          printf 'dry-run: CLI service purge would delete /etc/relvo/rules.toml and %s\n' "$_cli_state"
        fi
        printf 'dry-run: would remove binary /usr/local/bin/relvo\n';;
      *) printf 'dry-run: would run /usr/local/bin/%s service uninstall%s (or remove orphaned unit), remove unit %s, remove binary\n' "$_bin" "$([ "$purge" -eq 1 ] && printf ' --purge')" "$(unit_path_for "$_bin")"
         if [ "$purge" -eq 1 ]; then
           if [ -z "$state_root" ]; then
             printf 'dry-run: cannot purge %s without a known init system\n' "$_bin"
             continue
           fi
           printf 'dry-run: would delete %s/%s\n' "$state_root" "$_bin"
           case "$_bin" in
             relvo-panel) printf 'dry-run: would delete /etc/relvo/relvo-panel.toml\n';;
             relvo-agent) printf 'dry-run: would preserve /etc/relvo/agent.toml\n';;
           esac
         fi;;
    esac
  fi; done
  [ "$sysctl_flag" -eq 1 ] && printf 'dry-run: would run: sh %s/sysctl-tuning.sh remove\n' "$script_dir"
  exit 0
fi
[ "$(id -u)" -eq 0 ] || die "must run as root"
if [ "$purge" -eq 1 ] && [ "${RELVO_CONFIRM_PURGE:-}" != purge-data ]; then
  die "--purge deletes config/state (incl. panel CA material, unrecoverable without backup); re-run with RELVO_CONFIRM_PURGE=purge-data"
fi
if [ "$purge" -eq 1 ] && [ "$component" != cli ] && [ -z "$state_root" ]; then
  die "cannot determine the service working directory for purge"
fi
# Service components first (binary must exist for service uninstall),
# then the standalone CLI binary.
for _bin in relvo-panel relvo-agent relvo; do if selected "$_bin"; then
  _installed=/usr/local/bin/$_bin
  case "$_bin" in
    relvo)
       # A binary-only install needs no init system. If a unit exists,
       # require the matching supervisor and a CLI that can verify ownership.
       _unit=
       for _candidate in /etc/systemd/system/relvo.service /etc/init.d/relvo; do
         if [ -e "$_candidate" ] || [ -L "$_candidate" ]; then
           if [ "$init" = unknown ] || [ "$_candidate" != "$(unit_path_for relvo)" ]; then
             die "cannot manage $_candidate with detected init $init"
           fi
           _unit=$_candidate
         fi
       done
       if [ -n "$_unit" ]; then
         if [ ! -x "$_installed" ] || ! has_service_cli "$_installed"; then
           die "CLI unit found but no compatible relvo service command"
         fi
         if [ "$purge" -eq 1 ]; then "$_installed" service uninstall --purge || die "CLI service purge failed"
         else "$_installed" service uninstall || die "CLI service uninstall failed"; fi
         if [ -e "$_unit" ] || [ -L "$_unit" ]; then die "CLI unit still present"; fi
       fi
       ;;
    *) _unit=$(unit_path_for "$_bin")
       for _candidate in "/etc/systemd/system/$_bin.service" "/etc/init.d/$_bin"; do
         if [ -e "$_candidate" ] || [ -L "$_candidate" ]; then
           if [ "$init" = unknown ] || [ "$_candidate" != "$_unit" ]; then
             die "cannot manage $_candidate with detected init $init"
           fi
         fi
       done
       if [ -e "$_installed" ] || [ -L "$_installed" ]; then
         log "uninstalling $_bin service via binary"
         if [ "$purge" -eq 1 ]; then "$_installed" service uninstall --purge || die "$_installed service uninstall --purge failed"
         else "$_installed" service uninstall || die "$_installed service uninstall failed"; fi
       else
         warn "$_bin: binary absent; checking for an orphaned service"
         disable_orphan "$_bin" "$_unit"
       fi
       if [ -e "$_unit" ] || [ -L "$_unit" ]; then
         rm -f -- "$_unit" || die "cannot remove $_unit"
         log "removed $_unit"
         if [ "$init" = systemd ]; then systemctl daemon-reload || die "systemctl daemon-reload failed"; fi
       fi
       ;;
  esac
  if [ -e "$_installed" ]; then rm -f -- "$_installed" || die "cannot remove $_installed"; log "removed $_installed"; else log "$_installed already absent"; fi
  case "$_bin" in relvo-panel|relvo-agent)
    if [ "$purge" -eq 1 ]; then
      case "$_bin" in relvo-panel|relvo-agent) ;; *) die "internal: refusing purge of unexpected name $_bin";; esac
      rm -rf -- "${state_root:?}/$_bin"
      if [ "$_bin" = relvo-panel ]; then rm -f -- /etc/relvo/relvo-panel.toml; fi
      log "purged $_bin service data"
    fi;;
  esac
fi; done
if [ "$sysctl_flag" -eq 1 ]; then
  [ -f "$script_dir/sysctl-tuning.sh" ] || die "sysctl-tuning.sh not found next to uninstall.sh"
  sh "$script_dir/sysctl-tuning.sh" remove || die "sysctl remove failed"
fi
log "done. System users and /etc/relvo + /var/lib/relvo roots are left in place (remove manually only if certain)."
