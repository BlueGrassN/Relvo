#!/bin/sh
# Relvo one-key installer (POSIX sh for dash/busybox). Downloads or
# copies pinned linux-musl binaries, verifies SHA-256 BEFORE touching
# /usr/local/bin, then registers panel/agent services. Registration
# uses the staged binary's native service command on every supported init.
#
# Trust: --mirror/--offline require one matching SHA256SUMS.txt entry
# for each selected archive. Use a trusted HTTPS mirror or offline copy.
# Anyone replacing both the manifest and archives can replace the release.
# --panel requires a checksum of the binary from the authenticated panel.
# --enroll selects an architecture-specific artifact and runs the real
# stdin enrollment CLI before registering the native service.
# Tokens come from stdin or RELVO_INSTALL_TOKEN and are sent only to --panel.
# tests/fixtures use --verify-only for artifact checks; never install on the host.
# Parse the entire script before starting a piped installation.
relvo_install() {
set +x
set -eu
unset install_token
install_token=${RELVO_INSTALL_TOKEN:-}
unset RELVO_INSTALL_TOKEN
prog=${0##*/}
component=all; mirror=; panel_base=; offline_dir=; tls_listen=
sysctl_flag=0; dry_run=0; verify_only=0; enroll=0; token_stdin=0; arch=unknown; init=unknown
workdir=; header_file=; staged_bin=; _cfg=
usage() { cat <<EOF
Usage: sh install.sh [--dry-run|--verify-only]  (latest stable panel)
       sh install.sh --component <all|panel|agent|cli> (--mirror URL|--panel URL|--offline DIR) [--sysctl] [--dry-run|--verify-only] [--enroll] [--token-stdin] [--tunnel-tls-listen ADDR]
  panel=relvo-panel service, agent=relvo-agent service, cli=relvo CLI only.
  --mirror URL   relvo-linux-<arch>.tar.gz + SHA256SUMS.txt (legacy role archives supported)
  --panel URL    panel cache base https://panel/<secret>; use --token-stdin or RELVO_INSTALL_TOKEN
  --offline DIR  same release layout from a local directory (air-gapped)
  --sysctl       also run sysctl-tuning.sh apply (opt-in)
  --dry-run      print plan only; no network, no writes
  --verify-only  fetch and verify all selected packages in a private temp dir, no installation
  --enroll       fresh agent only: obtain panel identity, enroll, then register service
                 without --enroll or /etc/relvo/agent.toml only the agent binary is installed
  --tunnel-tls-listen ADDR   fresh enrollment only, bind TLS to 0.0.0.0:PORT or [::]:PORT
  --token-stdin  read temporary panel token from stdin instead of the environment
  Use a trusted mirror or offline copy. SHA-256 checks integrity only.
EOF
}
die() { printf '%s: error: %s\n' "$prog" "$*" >&2; exit 1; }
warn() { printf '%s: warning: %s\n' "$prog" "$*" >&2; }
log() { printf '%s: %s\n' "$prog" "$*"; }
cleanup() {
  if [ -n "$_cfg" ]; then rm -f -- "$_cfg"; fi
  if [ -n "$workdir" ] && [ -d "$workdir" ]; then rm -rf -- "$workdir"; fi
}
trap cleanup EXIT; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM

# Explicit component and source options must still form a complete request.
case "$#:${1-}" in
  0:|1:--dry-run|1:--verify-only)
    component=panel
    mirror=https://github.com/BlueGrassN/Relvo/releases/latest/download
    ;;
esac
while [ $# -gt 0 ]; do case "$1" in
  --component) [ $# -ge 2 ] || die "--component needs a value"; component=$2; shift 2;;
  --component=*) component=${1#*=}; shift;;
  --mirror) [ $# -ge 2 ] || die "--mirror needs a value"; mirror=$2; shift 2;;
  --mirror=*) mirror=${1#*=}; shift;;
  --panel) [ $# -ge 2 ] || die "--panel needs a value"; panel_base=$2; shift 2;;
  --panel=*) panel_base=${1#*=}; shift;;
  --offline) [ $# -ge 2 ] || die "--offline needs a value"; offline_dir=$2; shift 2;;
  --offline=*) offline_dir=${1#*=}; shift;;
  --tunnel-tls-listen)
    [ $# -ge 2 ] && [ -n "$2" ] && [ -z "$tls_listen" ] || die 'expected a single TLS listener'
    tls_listen=$2; shift 2;;
  --enroll) enroll=1; shift;; --token-stdin) token_stdin=1; shift;;
  --verify-only) verify_only=1; shift;; --sysctl) sysctl_flag=1; shift;; --dry-run) dry_run=1; shift;;
  -h|--help) usage; exit 0;;
  *) die "unknown option: $1 (tokens are never options; set RELVO_INSTALL_TOKEN)";;
esac; done
case "$component" in all|panel|agent|cli) ;; *) die "invalid --component: $component";; esac
source_count=0
[ -n "$mirror" ] && source_count=$((source_count+1))
[ -n "$panel_base" ] && source_count=$((source_count+1))
[ -n "$offline_dir" ] && source_count=$((source_count+1))
[ "$source_count" -eq 1 ] || die "exactly one source required: --mirror URL, --panel URL, or --offline DIR"
strip_slashes() { _v=$1; while [ "${_v%"/"}" != "$_v" ]; do _v=${_v%/}; done; printf '%s' "$_v"; }
[ -n "$mirror" ] && mirror=$(strip_slashes "$mirror")
[ -n "$panel_base" ] && panel_base=$(strip_slashes "$panel_base")
url_label() { # $1=url; prints scheme://host[:port], path elided (secret base paths stay out of logs)
  _rest=${1#*://}; _scheme=${1%%://*}; _host=${_rest%%/*}; printf '%s://%s' "$_scheme" "$_host"
}
# Accept only literal HTTPS authorities and ordinary URL-path characters.
# Check the full authority before permitting HTTP on a test loopback host.
check_url() {
  case "$1" in https://*) _scheme=https;; http://*) _scheme=http;; *) die 'invalid source URL scheme';; esac
  _tail=${1#*://}; _auth=${_tail%%/*}; _path=${_tail#"$_auth"}
  case "$_auth" in ''|*[!a-zA-Z0-9.:[\]-]*) die 'invalid source authority';; esac
  case "$_path" in *[!a-zA-Z0-9_./+-]*|*//*|*/../*|*/..|*/./*|*/.) die 'invalid source path';; esac
  if [ "$_scheme" = http ]; then
    case "$_auth" in
      localhost|127.0.0.1|'[::1]') ;;
      localhost:*|127.0.0.1:*|'[::1]':*) _p=${_auth##*:}; case "$_p" in ''|*[!0-9]*) die 'invalid loopback port';; esac;;
      *) die 'HTTP is restricted to exact loopback hosts';;
    esac
  fi
}
[ -n "$mirror" ] && check_url "$mirror"
[ -n "$panel_base" ] && check_url "$panel_base"
if [ "$enroll" -eq 1 ]; then
  [ "$component" = agent ] || die '--enroll requires --component agent'
  case "$panel_base" in https://*) ;; *) die '--enroll requires an HTTPS --panel';; esac
fi
if [ -n "$tls_listen" ]; then
  [ "$enroll" -eq 1 ] || die '--tunnel-tls-listen requires fresh enrollment'
  _port=${tls_listen##*:}
  case "$tls_listen" in "0.0.0.0:$_port"|"[::]:$_port") ;; *) die 'invalid TLS listener address';; esac
  case "$_port" in ''|0*|*[!0-9]*|??????*) die 'invalid TLS listener port';; esac
  [ "$_port" -ge 1024 ] && [ "$_port" -le 65535 ] || die 'invalid TLS listener port'
  if [ "$_port" -ge 32768 ] && [ "$_port" -le 60999 ]; then die 'ephemeral TLS listener port'; fi
fi
[ "$token_stdin" -eq 0 ] || [ -n "$panel_base" ] || die '--token-stdin requires --panel'
[ "$verify_only" -eq 0 ] || [ "$dry_run" -eq 0 ] || die 'choose one of --dry-run or --verify-only'

detect_arch() { case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) arch=unknown;; esac; }
detect_init() {
  _comm=$(cat /proc/1/comm 2>/dev/null || true)
  case "$_comm" in systemd) init=systemd; return;; openrc-init) init=openrc; return;; procd) init=procd; return;; esac
  if [ -d /run/systemd/system ]; then init=systemd
  elif [ -x /sbin/openrc-run ]; then init=openrc
  elif [ -x /sbin/procd ] || [ -f /etc/rc.common ] || [ -f /etc/openwrt_release ]; then init=procd; fi
}
script_dir=$(dirname -- "$0"); case "$script_dir" in /*) ;; *) script_dir=$PWD/$script_dir;; esac
detect_arch; detect_init
selected() { # $1 = binary name; true if the component filter selects it
  case "$component" in
    all) return 0;; panel) [ "$1" = relvo-panel ];; agent) [ "$1" = relvo-agent ];; cli) [ "$1" = relvo ];;
  esac
}
state_root=/var/lib/relvo
if [ "$init" = procd ]; then state_root=/etc/relvo; fi
source_desc() {
  if [ -n "$mirror" ]; then printf 'mirror %s' "$(url_label "$mirror")"
  elif [ -n "$panel_base" ]; then printf 'panel %s' "$(url_label "$panel_base")"
  else printf 'offline directory %s' "$offline_dir"; fi
}
if [ "$dry_run" -eq 1 ]; then
  printf 'dry-run: no network, no writes\n'
  printf 'dry-run: component=%s arch=%s (uname -m: %s) init=%s source=%s\n' "$component" "$arch" "$(uname -m)" "$init" "$(source_desc)"
  [ "$arch" = unknown ] && printf 'dry-run: warning: unsupported arch; a real run would fail\n'
  [ "$init" = unknown ] && printf 'dry-run: warning: init not detected; a real run would fail\n'
  if [ -n "$panel_base" ] && [ -z "$install_token" ] && [ "$token_stdin" -eq 0 ]; then printf 'dry-run: warning: RELVO_INSTALL_TOKEN unset; a real --panel run would fail\n'; fi
  for _bin in relvo relvo-panel relvo-agent; do if selected "$_bin"; then
    printf 'dry-run: would obtain %s, verify sha256, install /usr/local/bin/%s\n' "$_bin" "$_bin"
    if [ "$_bin" = relvo-panel ] && [ -z "$panel_base" ]; then
      printf 'dry-run: would stage bundled amd64 and arm64 Agents in %s/relvo-panel/pkg-cache\n' "$state_root"
    fi
    if [ "$_bin" = relvo-agent ] && [ "$enroll" -eq 0 ] && [ ! -f /etc/relvo/agent.toml ]; then
      printf 'dry-run: would leave agent service unregistered until enrollment (https://relvo.boot.im/docs/community/#agent)\n'
    else
      case "$_bin" in relvo-panel|relvo-agent) printf 'dry-run: would register service %s via <bin> service install\n' "$_bin";; esac
    fi
  fi; done
  [ "$sysctl_flag" -eq 1 ] && printf 'dry-run: would run: sh %s/sysctl-tuning.sh apply\n' "$script_dir"
  exit 0
fi

[ "$arch" != unknown ] || die "unsupported architecture: $(uname -m)"
if [ "$verify_only" -eq 0 ]; then
  [ "$(id -u)" -eq 0 ] || die "must run as root (or use --verify-only)"
  case "$component" in cli) ;; *) [ "$init" != unknown ] || die "init system not detected (expected systemd, OpenRC, or procd)";; esac
  if [ "$init" = procd ]; then
    for _bin in relvo-panel relvo-agent; do
      _alternate=/var/lib/relvo/$_bin
      if selected "$_bin" && [ -e "$_alternate" ]; then
        [ -d "$_alternate" ] && _entries=$(ls -A "$_alternate") && [ -z "$_entries" ] ||
          die "OpenWrt state conflict at $_alternate (deploy/UPGRADING.md)"
      fi
    done
  fi
  if [ "$enroll" -eq 1 ]; then
    [ ! -e /etc/relvo/agent.toml ] && [ ! -L /etc/relvo/agent.toml ] || die 'agent.toml already exists: refusing to overwrite an installed agent'
    if [ -d "$state_root/relvo-agent" ] && [ -n "$(ls -A "$state_root/relvo-agent")" ]; then die 'agent state already exists: refusing to replace an identity'; fi
    [ "$init" = procd ] || command -v su >/dev/null 2>&1 || die 'su required to enroll as relvo-agent'
  fi
fi
[ -n "$offline_dir" ] || command -v curl >/dev/null 2>&1 || die "curl required for --mirror/--panel (or use --offline)"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v awk >/dev/null 2>&1 || die "awk is required"
command -v wc >/dev/null 2>&1 || die "wc is required for file size checks"
command -v od >/dev/null 2>&1 || command -v hexdump >/dev/null 2>&1 ||
  die "od or hexdump is required for the native architecture check"
[ -n "$panel_base" ] || command -v tar >/dev/null 2>&1 || die "tar is required for release tarballs"
if [ "$verify_only" -eq 0 ] && [ -z "$panel_base" ] && [ "$init" != procd ] && selected relvo-panel; then
  command -v su >/dev/null 2>&1 || die 'su required to populate the panel cache as relvo-panel'
fi
if [ "$token_stdin" -eq 1 ]; then IFS= read -r install_token || die 'token stdin is empty'; fi
if [ -n "$panel_base" ]; then
  case "$install_token" in ''|*[!a-zA-Z0-9_-]*) die 'valid install token required for --panel';; esac
fi
if [ "$sysctl_flag" -eq 1 ] && [ ! -f "$script_dir/sysctl-tuning.sh" ]; then die "sysctl-tuning.sh not found next to install.sh"; fi

# Enrollment needs the service identity before service install runs.
# procd runs as root by convention: skip there.
ensure_user() {
  # Use a matching primary group even when USERGROUPS_ENAB is disabled.
  _user=$1
  id "$_user" >/dev/null 2>&1 && return 0
  if command -v useradd >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
      groupadd -r "$_user" 2>/dev/null || true
      set -- -g "$_user"
    else
      set -- -U
    fi
    useradd --system --no-create-home --shell /usr/sbin/nologin "$@" "$_user" 2>/dev/null ||
      useradd -r -M -s /sbin/nologin "$@" "$_user" || die "useradd $_user failed"
  elif command -v adduser >/dev/null 2>&1; then
    command -v addgroup >/dev/null 2>&1 && { addgroup -S "$_user" 2>/dev/null || true; }
    adduser -S -D -H -s /sbin/nologin -G "$_user" "$_user" || die "adduser $_user failed"
  else die "create the system user and group $_user manually and re-run"; fi
}
ensure_dirs() {
  (umask 022; mkdir -p /etc/relvo "$state_root") || die "cannot create service directories"
  if [ "$init" != procd ]; then
    chown root:root "$state_root" || die "cannot chown $state_root"
    chmod 0755 "$state_root"
  fi
  for _role in relvo-panel relvo-agent; do
    selected "$_role" || continue
    if [ "$init" != procd ]; then ensure_user "$_role"; fi
    _dir=$state_root/$_role
    mkdir -p "$_dir" || die "cannot create $_dir"
    chmod 0700 "$_dir"
    if [ "$init" != procd ]; then
      chown "$_role:$_role" "$_dir" || die "cannot chown $_dir"
    fi
  done
}

write_header_file() {
  [ -n "$panel_base" ] || return 0
  [ -n "$install_token" ] || return 0
  header_file=$workdir/.token-header
  (umask 077; printf 'Authorization: Bearer %s\n' "$install_token" >"$header_file") || die "cannot write token header file"
  chmod 0600 "$header_file"
}
# Never follow redirects with credentials, ignore per-host curlrc. Any
# redirect (including an empty 3xx body) is an unsuccessful download.
download() ( # URL, output path, optional cap
  _limit=${3:-268435456}
  # Bound the output even with streaming responses on older curl versions.
  # POSIX sh expresses the file limit in blocks of 512 bytes.
  _blocks=$(( (_limit + 511) / 512 ))
  _current=$(ulimit -f) || return 1
  if [ "$_current" = unlimited ] || [ "$_current" -gt "$_blocks" ]; then
    ulimit -f "$_blocks" || return 1
  fi
  case "$1" in https://*) _proto='=https';; *) _proto='=http';; esac
  if [ -n "$header_file" ]; then
    _status=$(curl -qfsS --globoff --proto "$_proto" --max-time 120 --max-filesize "$_limit" -H "@$header_file" -w '%{http_code}' -o "$2" -- "$1") || return 1
  else
    _status=$(curl -qfsSL --globoff --proto "$_proto" --proto-redir '=https' --max-time 120 --max-filesize "$_limit" -w '%{http_code}' -o "$2" -- "$1") || return 1
  fi
  [ "$_status" = 200 ] && [ "$(wc -c < "$2")" -le "$_limit" ]
)
fetch() { download "$@" || die "download failed: ${1##*/}"; }
release_file() { # $1=release filename $2=size limit
  if [ -n "$mirror" ]; then
    fetch "$mirror/$1" "$workdir/$1" "$2"
  else
    _src=$offline_dir/$1
    [ -f "$_src" ] && [ ! -L "$_src" ] || die "offline $1 missing or not a regular file"
    [ "$(wc -c < "$_src")" -le "$2" ] || die "offline $1 exceeds size limit"
    cp -- "$_src" "$workdir/$1" || die "cannot copy offline $1"
  fi
}
lower() { printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'; }
verify_digest() { # $1=file $2=expected hex
  _actual=$(sha256sum < "$1") || die "cannot checksum $1"
  _actual=${_actual%% *}
  [ -n "$_actual" ] || die "sha256sum produced no output for $1"
  [ "$(lower "$_actual")" = "$(lower "$2")" ] || die "sha256 mismatch for $1 (refusing to install)"
}
manifest_digest() { # Check every record, including ones after the requested entry.
  LC_ALL=C awk -v archive="$1" '
    { sub(/\r$/, "") }
    NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ { exit 1 }
    {
      sub(/^\*/, "", $2)
      if ($2 !~ /^relvo(-panel|-agent)?-linux-(amd64|arm64)\.tar\.gz$/ || seen[$2]++) exit 1
      if ($2 == archive) digest = $1
    }
    END { if (length(digest) != 64) exit 1; print digest }
  ' "$workdir/SHA256SUMS.txt"
}
verify_sidecar() { # $1=file $2=sidecar (first token = hex digest)
  _side=$(awk -v file="${1##*/}" -v bundled="${3-}" '
    bundled == "normalize" && (NR > 1 || NF > 2 || (NF == 2 && $2 != file && $2 != "*" file)) { exit 1 }
    NR == 1 { print $1 }
  ' "$2") || die "invalid checksum sidecar: $2"
  [ -n "$_side" ] || die "empty checksum sidecar: $2"
  verify_digest "$1" "$_side"
  # Publish a canonical digest from the verified bytes, including when
  # the bundled sidecar was a two-column sha256sum record.
  if [ "${3-}" = normalize ]; then printf '%s\n' "$_actual" > "$2"; fi
  log "verified $1 against sidecar $(basename -- "$2")"
}
check_archive() { # Reject duplicate members and links before tar can overwrite a file.
  LC_ALL=C tar -tvzf "$1" > "$workdir/members" || die "cannot inspect archive $1"
  LC_ALL=C awk -v bin="$2" -v strict="${3-}" '
    {
      name = $NF
      sub(/^\.\//, "", name)
      if (seen[name]++) exit 1
      if (strict == "" && $1 ~ /^d/ && (name == "" || (bin == "relvo-panel" && name == "packages/"))) next
      if ($1 !~ /^-/) exit 1
      if (name == bin) next
      if (bin != "relvo-panel" || name !~ /^packages\/relvo-agent-linux-(amd64|arm64)(\.sha256)?$/) exit 1
    }
    END { if (!seen[bin]) exit 1 }
  ' "$workdir/members" || die "invalid or duplicate archive member in $1"
}

obtain_binary() { # $1=binary name; sets staged_bin
  _bin=$1
  if [ -n "$panel_base" ]; then
    # Keep existing explicitly staged single-architecture caches for general
    # --panel installs; newly generated joins always name their architecture.
    _name=$_bin
    [ "$enroll" -eq 0 ] || _name=$_bin-linux-$arch
    staged_bin=$workdir/$_bin
    fetch "$panel_base/install/$_name.sha256" "$workdir/$_bin.sha256" 8192
    fetch "$panel_base/install/$_name" "$staged_bin"
    verify_sidecar "$staged_bin" "$workdir/$_bin.sha256"
    return 0
  fi
  _archive=$_bin-linux-$arch.tar.gz; _dest=$workdir/$_archive
  _exp=$(manifest_digest "$_archive") || die "invalid, duplicate or missing SHA256SUMS.txt entry for $_archive"
  release_file "$_archive" 268435456
  verify_digest "$_dest" "$_exp"
  log "verified $_archive against SHA256SUMS.txt"
  check_archive "$_dest" "$_bin" "${2-}"
  _extract=$workdir/extract-$_bin; mkdir -p "$_extract" || die "cannot create extract dir"
  tar -xzf "$_dest" -C "$_extract" || die "cannot extract $_archive"
  staged_bin=$_extract/$_bin
  if [ ! -f "$staged_bin" ] || [ -L "$staged_bin" ]; then die "archive $_archive lacks a regular binary file $_bin"; fi
  if [ "$_bin" = relvo-panel ]; then
    cache_src=$_extract/packages
    for _target in amd64 arm64; do
      _agent=$cache_src/relvo-agent-linux-$_target
      for _file in "$_agent" "$_agent.sha256"; do
        [ -f "$_file" ] && [ ! -L "$_file" ] || die "missing bundled Agent or checksum for $_target"
      done
      verify_sidecar "$_agent" "$_agent.sha256" normalize
      verify_native_header "$_agent" "$_target"
    done
  fi
}
# All native artifacts for these releases are 64-bit little-endian Linux
# ELF (ET_EXEC or ET_DYN). Check bytes without executing staged packages.
verify_native_header() {
  _expected_arch=${2:-$arch}
  if command -v od >/dev/null 2>&1; then
    _h=$(od -An -v -t u1 -N 20 < "$1") || die 'cannot inspect staged binary'
  else
    # Small BusyBox installations often provide hexdump without od.
    _h=$(hexdump -v -n 20 -e '1/1 "%u "' < "$1") || die 'cannot inspect staged binary'
  fi
  # Both readers emit decimal octets (intentional field splitting).
  # shellcheck disable=SC2086
  set -- $_h
  [ "$#" -eq 20 ] || die 'invalid native executable header'
  [ "$1:$2:$3:$4:$5:$6:$7" = "127:69:76:70:2:1:1" ] || die 'expected a 64-bit little-endian ELF executable'
  case "${17}:${18}" in 2:0|3:0) ;; *) die 'invalid ELF executable type';; esac
  case "$_expected_arch:${19}:${20}" in amd64:62:0|arm64:183:0) ;; *) die 'native executable architecture mismatch';; esac
}
# The two public archives carry both native Agents in a fixed suffix. Read
# and verify it without executing any downloaded program (also on ARM64
# verification-only runs on an AMD64 host). The full archive was already
# SHA-256 checked against the selected release manifest.
extract_unified_agents() {
  _carrier=$1
  _size=$(wc -c < "$_carrier")
  [ "$_size" -le 268435456 ] && [ "$_size" -ge 280 ] || die 'invalid unified release size'
  tail -c 88 "$_carrier" > "$workdir/bundle-footer" || die 'cannot read embedded Agent footer'
  if command -v od >/dev/null 2>&1; then
    _footer=$(od -An -v -t u1 "$workdir/bundle-footer") || die 'cannot inspect Agent footer'
  else
    _footer=$(hexdump -v -e '1/1 "%u "' "$workdir/bundle-footer") || die 'cannot inspect Agent footer'
  fi
  # 8-byte magic, two bounded little-endian u64 lengths and two 32-byte
  # digests. For the 256 MiB cap any nonzero high word is invalid.
  _metadata=$(printf '%s\n' "$_footer" | LC_ALL=C awk '
    { for (i=1;i<=NF;i++) { if ($i !~ /^[0-9]+$/ || $i > 255) exit 1; b[++n]=$i } }
    END {
      if (n != 88 || b[1]!=82 || b[2]!=86 || b[3]!=80 || b[4]!=75 || b[5]!=71 || b[6]!=48 || b[7]!=50 || b[8]!=0) exit 1
      for (i=13;i<=16;i++) if (b[i]) exit 1
      for (i=21;i<=24;i++) if (b[i]) exit 1
      a=b[9]+256*b[10]+65536*b[11]+16777216*b[12]
      c=b[17]+256*b[18]+65536*b[19]+16777216*b[20]
      if (a<64 || c<64 || a>268435456 || c>268435456) exit 1
      printf "%.0f %.0f ", a,c
      for (i=25;i<=56;i++) printf "%02x",b[i]
      printf " "
      for (i=57;i<=88;i++) printf "%02x",b[i]
      printf "\n"
    }') || die 'invalid embedded Agent footer'
  # shellcheck disable=SC2086
  set -- $_metadata
  [ "$#" -eq 4 ] || die 'invalid embedded Agent metadata'
  _len_a=$1; _len_b=$2; _hash_a=$3; _hash_b=$4
  [ "$((_size - 88 - _len_a - _len_b))" -ge 64 ] || die 'invalid embedded Agent offsets'
  cache_src=$workdir/unified-agents
  mkdir "$cache_src" || die 'cannot create embedded Agent staging'
  _a=$cache_src/relvo-agent-linux-amd64; _b=$cache_src/relvo-agent-linux-arm64
  tail -c "$((_len_a + _len_b + 88))" "$_carrier" | head -c "$_len_a" > "$_a" || die 'cannot extract amd64 Agent'
  tail -c "$((_len_b + 88))" "$_carrier" | head -c "$_len_b" > "$_b" || die 'cannot extract arm64 Agent'
  [ "$(wc -c < "$_a")" -eq "$_len_a" ] && [ "$(wc -c < "$_b")" -eq "$_len_b" ] || die 'truncated embedded Agent'
  verify_digest "$_a" "$_hash_a"; verify_native_header "$_a" amd64
  verify_digest "$_b" "$_hash_b"; verify_native_header "$_b" arm64
  printf '%s\n' "$_hash_a" > "$_a.sha256"
  printf '%s\n' "$_hash_b" > "$_b.sha256"
  log 'verified both embedded native Agents'
}
deploy_panel_cache() {
  # The panel owns its state directory. Publish as that account, so even
  # during upgrades root never writes through paths controlled by a service.
  # shellcheck disable=SC2016  # Expanded by the child shell.
  _publish='set -eu
    umask 077
    [ ! -L pkg-cache ] && mkdir -p pkg-cache || exit 1
    cd pkg-cache
    tmp=$(mktemp -d .agents.XXXXXX)
    trap "rm -rf -- $tmp" EXIT
    tar -xf - -C "$tmp"
    for arch in amd64 arm64; do
      name=relvo-agent-linux-$arch
      sum=$(sha256sum "$tmp/$name")
      [ "${sum%% *}" = "$(cat "$tmp/$name.sha256")" ] || exit 1
    done
    for artifact in "$tmp"/*; do mv -f -- "$artifact" .; done'
  (cd "$cache_src" && tar -cf - relvo-agent-linux-amd64 relvo-agent-linux-amd64.sha256 \
      relvo-agent-linux-arm64 relvo-agent-linux-arm64.sha256) |
    (cd "$state_root/relvo-panel" || exit 1
     if [ "$init" = procd ]; then sh -c "$_publish"; else su -s /bin/sh -c "$_publish" relvo-panel; fi) ||
    die 'cannot stage Agent packages in the panel cache'
  log "staged amd64 and arm64 Agents in $state_root/relvo-panel/pkg-cache"
}
install_binary() { # $1=name $2=staged
  _tmp=$(mktemp /usr/local/bin/.relvo-install.XXXXXX) || die "cannot create temp install file for $1"
  cp -- "$2" "$_tmp" || { rm -f -- "$_tmp"; die "cannot install $1"; }
  chmod 0755 "$_tmp" || { rm -f -- "$_tmp"; die "cannot chmod $1"; }
  mv -- "$_tmp" "/usr/local/bin/$1" || die "cannot move $1 into place"; log "installed /usr/local/bin/$1"
}
workdir=$(mktemp -d "${TMPDIR:-/tmp}/relvo-install.XXXXXX") || die "mktemp -d failed"
write_header_file
if [ -z "$panel_base" ]; then
  release_file SHA256SUMS.txt 1048576
fi
mkdir "$workdir/ready"
# Old manifests retain explicit relvo-panel/relvo-agent entries. Do not
# infer a legacy layout from a failed unified download or integrity check.
if [ -z "$panel_base" ] && [ "$component" != cli ] &&
    ! LC_ALL=C awk '{ name=$2; sub(/^\*/, "", name); if (name ~ /^relvo-(panel|agent)-linux-/) legacy=1 } END { exit !legacy }' "$workdir/SHA256SUMS.txt"; then
  obtain_binary relvo strict
  command -v head >/dev/null 2>&1 || die 'head is required for unified releases'
  command -v tail >/dev/null 2>&1 || die 'tail is required for unified releases'
  carrier=$staged_bin
  verify_native_header "$carrier"
  extract_unified_agents "$carrier"
  # The installed service names are stable: a Panel copy dispatches by
  # argv[0], and the node is the small native Agent (signed updater stays
  # independent of the host carrier and is not recursively embedded).
  if selected relvo; then cp -- "$carrier" "$workdir/ready/relvo"; fi
  if selected relvo-panel; then cp -- "$carrier" "$workdir/ready/relvo-panel"; fi
  if selected relvo-agent; then cp -- "$cache_src/relvo-agent-linux-$arch" "$workdir/ready/relvo-agent"; fi
else
  for _bin in relvo relvo-panel relvo-agent; do if selected "$_bin"; then
    obtain_binary "$_bin"; verify_native_header "$staged_bin"; mv -- "$staged_bin" "$workdir/ready/$_bin"
  fi; done
fi
if [ "$enroll" -eq 1 ]; then
  fetch "$panel_base/install/panel-ed25519.pub" "$workdir/panel.pub" 256
  panel_key=$(cat "$workdir/panel.pub")
  case "$panel_key" in ''|*[!0-9a-f]*) die 'invalid panel verification key';; esac
  [ "${#panel_key}" -eq 64 ] || die 'invalid panel verification key length'
  # check_url allows only literal root/mount characters suitable for TOML.
  # Publish the same configuration for first enrollment, retry and runtime.
  printf 'panel_public_key_hex = "%s"\n[enroll]\nbase_url = "%s"\n[identity]\nstate_dir = "%s/relvo-agent"\n' "$panel_key" "$panel_base" "$state_root" > "$workdir/agent.toml"
  if [ -n "$tls_listen" ]; then
    printf '\n[[tunnel_listens]]\nscheme = "tls"\nlisten_addr = "%s"\n' "$tls_listen" >> "$workdir/agent.toml"
  fi
fi
if [ -n "$header_file" ]; then rm -f -- "$header_file"; header_file=; fi
[ "$enroll" -ne 0 ] || unset install_token
[ "$verify_only" -eq 0 ] || { log 'verified all selected artifacts; no installation performed'; exit 0; }
if [ "$enroll" -eq 1 ]; then
  chmod 0700 "$workdir/ready/relvo-agent"
  "$workdir/ready/relvo-agent" --self-test --config "$workdir/agent.toml" || die 'verified agent cannot read bootstrap config'
fi
# Require native lifecycle support before replacing any installed binary.
for _role in relvo-panel relvo-agent; do
  selected "$_role" || continue
  chmod 0700 "$workdir/ready/$_role"
  _help=$("$workdir/ready/$_role" --help) || die "cannot inspect $_role"
  printf '%s\n' "$_help" | grep -Eq '^[[:space:]]*service[[:space:]]' || die "$_role lacks native service support"
  if [ "$enroll" -eq 1 ]; then
    printf '%s\n' "$_help" | grep -Eq '^[[:space:]]*enroll[[:space:]]' || die 'agent release lacks stdin enrollment'
  fi
done
# All downloads and integrity checks complete before creating users,
# writing outside the temporary staging directory or restarting services.
(umask 022; mkdir -p /usr/local/bin) || die "cannot create /usr/local/bin"
case "$component" in panel|agent|all) ensure_dirs;; esac
if [ -z "$panel_base" ] && selected relvo-panel; then deploy_panel_cache; fi
for _bin in relvo relvo-panel relvo-agent; do if selected "$_bin"; then
  install_binary "$_bin" "$workdir/ready/$_bin"
  if [ "$enroll" -eq 1 ]; then
    _cfg=$(mktemp /etc/relvo/.agent.toml.XXXXXX)
    cp -- "$workdir/agent.toml" "$_cfg"
    if [ "$init" = procd ]; then chmod 0600 "$_cfg"; else chgrp relvo-agent "$_cfg"; chmod 0640 "$_cfg"; fi
    if ! ln -- "$_cfg" /etc/relvo/agent.toml; then rm -f -- "$_cfg"; die 'cannot publish fresh agent config'; fi
    rm -f -- "$_cfg"; _cfg=
    if [ "$init" = procd ]; then
      printf '%s\n' "$install_token" | /usr/local/bin/relvo-agent enroll --config /etc/relvo/agent.toml --token-stdin || die 'enrollment failed; service not started (see https://relvo.boot.im/docs/community/#agent for recovery)'
    else
      printf '%s\n' "$install_token" | su -s /bin/sh -c '/usr/local/bin/relvo-agent enroll --config /etc/relvo/agent.toml --token-stdin' relvo-agent || die 'enrollment failed; service not started (see https://relvo.boot.im/docs/community/#agent for recovery)'
    fi
    [ -s "$state_root/relvo-agent/agent_endpoints.txt" ] || die 'agent did not persist a control endpoint'
  fi
  if [ "$_bin" = relvo-agent ] && [ ! -f /etc/relvo/agent.toml ]; then
    warn 'agent binary installed only: no /etc/relvo/agent.toml. Enroll before starting the service (https://relvo.boot.im/docs/community/#agent).'
  else
    case "$_bin" in relvo-panel|relvo-agent)
      "/usr/local/bin/$_bin" service install || die "$_bin service install failed";;
    esac
  fi
fi; done
if [ "$sysctl_flag" -eq 1 ]; then sh "$script_dir/sysctl-tuning.sh" apply || die "sysctl tuning failed (base install ok; revert: sysctl-tuning.sh remove)"; fi
log 'done. If selected, the panel service starts automatically (config: /etc/relvo/relvo-panel.toml). For a newly initialized panel, check relvo-panel service logs privately on the panel host for the generated admin password; change it on first login and do not share the logs. Manual init-token setup is only for an uninitialized database (https://relvo.boot.im/docs/community/#install).'
if [ "$enroll" -eq 1 ]; then log "Agent identity enrolled; verify a connected control session in the panel (https://relvo.boot.im/docs/community/#agent)."
else log "Agent enrollment and uninstall instructions: https://relvo.boot.im/docs/community/#agent and deploy/uninstall.sh."; fi
}
relvo_install "$@"
