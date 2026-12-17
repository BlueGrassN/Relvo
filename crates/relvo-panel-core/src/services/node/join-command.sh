( set +x; set -eu; umask 077
base='__BASE__'; expected='__SHA256__'
unset token RELVO_INSTALL_TOKEN RELVO_ENROLL_TOKEN
exec 3<>/dev/tty
saved=$(stty -g <&3)
trap 'stty "$saved" <&3' EXIT
trap 'exit 1' HUP INT TERM
stty -echo <&3
printf 'Enrollment token: ' >&3
IFS= read -r token <&3
stty "$saved" <&3
printf '\n' >&3
trap - EXIT HUP INT TERM
exec 3>&-
case "$token" in ''|*[!0-9a-f]*) exit 1;; esac
tls_listen='{{TLS_LISTEN}}'
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
printf 'Authorization: Bearer %s\n' "$token" | curl -qfsS --globoff --proto '=https' --max-time 60 --max-filesize 524288 --header @- --output "$d/install.sh" "$base/install.sh"
printf '%s  %s\n' "$expected" "$d/install.sh" | sha256sum -c - >/dev/null || exit 1
set -- --component agent --enroll --token-stdin --panel "$base"
if [ -n "$tls_listen" ]; then set -- "$@" --tunnel-tls-listen "$tls_listen"; fi
case "${RELVO_INSTALL_VERIFY_ONLY:-0}" in 0) ;; 1) set -- "$@" --verify-only;; *) exit 1;; esac
printf '%s\n' "$token" | sh "$d/install.sh" "$@"
)
