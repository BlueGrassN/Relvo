#!/usr/bin/env bash
# Build, package and verify Linux releases. This script never installs or publishes.
set -euo pipefail
set +x
umask 077
cd -P -- "$(dirname -- "$0")/.."
die() { printf '%s\n' "$1" >&2; exit 1; }
usage() {
    die 'Use build, or package BUILD_COMMIT REPORT_SHA256 FRESH_OUTPUT_DIRECTORY'
}
[[ "$(uname -s)" = Linux && "$(uname -m)" = x86_64 ]] || die 'Use an amd64 Linux build host'
[[ ${CARGO_TARGET_DIR:-} = /* ]] || die 'Set an absolute, task-specific CARGO_TARGET_DIR'
status=$(git status --porcelain -- .)
[[ -z $status ]] || die 'Use a clean release checkout'
revision=$(git rev-parse --verify HEAD)
verify=(python3 -I -B "$PWD/scripts/package_local/verify.py")
case ${1:-} in
    build)
        [[ $# -eq 1 ]] || usage
        mkdir -p -- "$CARGO_TARGET_DIR"
        "${verify[@]}" check "$revision"
        cargo=$(rustup which cargo)
        export CARGO="$cargo" CARGO_BUILD_JOBS=6
        PATH="$(dirname "$cargo"):$PATH"
        export PATH
        [[ "$(command -v cargo)" = "$cargo" ]] || die 'Official Cargo required'
        # Reject stale or foreign inputs before Vite cleans its output,
        # including untracked dotenv overrides.
        [[ ! -L web/dist && -f web/dist/.gitkeep && ! -L web/dist/.gitkeep && ! -s web/dist/.gitkeep ]] ||
            die 'Use the clean tracked web/dist directory'
        [[ -z "$(find web/dist -mindepth 1 ! -name .gitkeep -print -quit)" ]] ||
            die 'Use a fresh web/dist directory'
        if compgen -G 'web/.env*' >/dev/null || compgen -e | grep '^VITE_' >/dev/null; then
            die 'Local web overrides are not supported in release builds'
        fi
        python3 -B scripts/test-agent-gate.py
        python3 -B scripts/test-local-assets.py
        python3 -B scripts/test-local-release.py
        python3 -B scripts/test-release-preflight.py
        bash scripts/agent-gate.sh release
        (cd web && npm ci --no-audit --no-fund && npm run build -- --manifest vite-manifest.json)
        web_digest=$("${verify[@]}" web)
        # Keep build metadata out of the embedded public files.
        rm -- web/dist/vite-manifest.json
        for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
            for pkg in relvo-cli relvo-agent relvo-panel; do
                binary=${pkg%-cli}
                "$cargo" zigbuild --release --locked --target "$triple" \
                    -p "$pkg" --bin "$binary" --features mimalloc
            done
            if [[ -n ${RELVO_RELEASE_PUBKEY:-} ]]; then
                "$cargo" run --locked -p relvo-crypto --example verify-release-key -- \
                    "$CARGO_TARGET_DIR/$triple/release"
            fi
        done
        [[ "$revision" = "$(git rev-parse HEAD)" && -z "$(git status --porcelain -- .)" ]] ||
            die 'The checkout changed during the release build'
        "${verify[@]}" build "$revision" "$web_digest"
        ;;
    package)
        [[ $# -eq 4 && $2 =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ && $3 =~ ^[0-9a-f]{64}$ &&
            $4 = /* ]] || usage
        [[ "$2" = "$revision" ]] || die 'Check out the exact build commit before packaging'
        "${verify[@]}" package "$revision" "$3" "$4"
        ;;
    *) usage ;;
esac
