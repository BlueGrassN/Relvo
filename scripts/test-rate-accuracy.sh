#!/usr/bin/env bash
# E2E-12 on Linux. Run from Relvo/ with the normal build environment loaded.
set -euo pipefail

locks=${RELVO_LOCK_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/relvo/locks}
slots=${RELVO_MAX_SLOTS:-2}
[[ $slots =~ ^[1-9][0-9]*$ ]] || { echo "Expected a positive RELVO_MAX_SLOTS" >&2; exit 2; }
mkdir -p -- "$locks"
suite=(cargo test --locked -p relvo-core --test ratelimit_cutoff)

# Compile under a single slot. Hold all slots in ascending order for timing.
flock "$locks/slot-0.lock" "${suite[@]}" --no-run
for ((slot=0; slot<slots; slot++)); do
    exec {fd}>>"$locks/slot-$slot.lock"
    flock "$fd"
done

status=0
result=$("${suite[@]}" -- --ignored --exact accuracy::live_splice_rate_accuracy --nocapture) || status=$?
printf '%s\n' "$result"
(( status == 0 )) || exit "$status"
grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<<"$result" || {
    echo "Missing E2E-12 rate accuracy result" >&2
    exit 1
}
