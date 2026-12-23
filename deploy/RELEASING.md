# Package and verify a Relvo release

Keep the Rust workspace version, the web package version and both lockfiles in sync. Add the user-facing changes and upgrade instructions to `docs/releases/v<version>.md`. Run the release workflow manually on the intended commit and check the two Linux builds before pushing the matching `v<version>` tag. A tag publishes the notes together with the verification record. Check that the tag, source commit, installer and archive digests match the release you tested.

## Download and install

Use the installer from the current release and a trusted HTTPS mirror or offline copy. Obtain the archive for your CPU architecture and its matching `SHA256SUMS.txt`. A panel archive already includes both Linux Agent architectures. Older installers that expect a detached signature must be updated together with the release.

The installer verifies each selected archive against its SHA-256 entry. A checksum detects a mismatch with the manifest. Anyone able to replace both the manifest and the download can also replace the program. When using a third-party mirror, check the manifest digest through an independent trusted channel.

To verify just the panel on the current host without installing it, run this from the source directory.

```sh
sh deploy/install.sh --component panel --offline /path/to/archives --verify-only
```

For an HTTPS mirror, replace `--offline /path/to/archives` with `--mirror https://mirror.example/releases`. To verify the complete release, download both unified archives and the manifest into a dedicated directory. From the source directory run the following checks.

```sh
python3 -B scripts/release-preflight.py verify --release-dir /path/to/archives
python3 -B scripts/test-install-preflight.py --release-dir /path/to/archives
(cd /path/to/archives && sha256sum -c SHA256SUMS.txt)
```

The installer test serves the actual archives on a temporary loopback-only HTTPS mirror and repeats the offline checks for both architecture branches. It does not install or execute a downloaded program. Stop if a check fails. Match the installer, manifest and archives to the same build. Keep the manifest together with the installed binary digests for rollback.

## Verify managed upgrade builds

For a tagged release, set the repository variable `RELVO_RELEASE_PUBKEY` to the trusted Ed25519 **public** key as 64 lowercase hexadecimal characters. Never provide the signing key to the build. Keep the public key and the source revision with the release record. Both Linux jobs check the key with the same parser the panel and Agent use and check its presence in both executables before packaging. A manual workflow run without that variable produces a preview that rejects remote upgrades.

To repeat this check locally, export the public key before building and run the following from the same checkout. The host verifier reads each binary without executing it.

```sh
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    cargo run --locked -p relvo-crypto --example verify-release-key -- "$CARGO_TARGET_DIR/$target/release"
done
```

The release publisher signs a task for the raw Agent executable, including its digest, size, platform, version, download URL and validity window. The local administrator can authorize a single pending task with `relvo-agent service authorize-upgrade --config <file> --task <task.pb>` or install a verified local candidate with `relvo-agent service upgrade --config <file> --task <task.pb> --package <binary>`. Use absolute paths and the installed service executable. Task verification is separate from the archive checks above.

The release notes include the source commit and SHA-256 digests for both lockfiles, the installer, the manifest, the two unified archives and the raw public key. To reproduce that record from the same clean checkout, set `RELVO_RELEASE_PUBKEY` as above and write the report outside the archive directory.

```sh
RELEASE_REVISION="$(git rev-parse --verify HEAD)" python3 -B scripts/release-preflight.py verify \
    --release-dir /path/to/archives --record release-summary.md
```

Keep the same public key setting for the local build and packaging steps. The approval report includes its fingerprint. For an independent verification, compare the fingerprint with the public key received through a trusted channel.

## Build locally

Use a clean checkout on Linux amd64. Install the Rust musl targets for amd64 and arm64, cargo-zigbuild, Zig, Node.js, npm, Python 3.11+ and the tools used by the installer. No publisher key or signing service is required.

```bash
set -euo pipefail
work="$(mktemp -d)"
export CARGO_TARGET_DIR="$work/target"
bash scripts/package-local.sh build
revision="$(git rev-parse HEAD)"
report="$CARGO_TARGET_DIR/verified-$revision.json"
digest="$(sha256sum "$report")"
bash scripts/package-local.sh package "$revision" "${digest%% *}" "$work/release"
echo "$work/release"
```

The build records the commit, lockfiles, installer, web assets and six Linux executables. The packaging step rechecks these inputs and prepares a new output directory. If approval and packaging happen separately, supply the commit and report digest recorded at approval time.

- `archives/` contains the two final archives `relvo-linux-amd64.tar.gz` and `relvo-linux-arm64.tar.gz`, each extracting only `relvo`, with `SHA256SUMS.txt`. Each native host carries both signed-upgrade-compatible standalone Agents internally.
- `deploy/install.sh` is the verified copy of the installer.
- `verification.json` records the build inputs and the checks performed on the archives.

The lower-level `package` and `package-all` commands in `release-preflight.py` create intermediate archives. Run `prepare` to embed both Agents and their digests under `packages/` in each panel archive and generate the final checksums. Distribute the prepared files. The release checker compares both embedded Agents against the standalone ones.

## Agent delivery

Panel installation populates the default `pkg-cache` directory with the two Agent binaries and their `.sha256` files. If you override `pkg_cache_dir`, copy these four verified files to that location after each update. Node enrollment via `--panel` uses the authenticated panel and its download checksums.

Manual package replacement follows the [upgrade and rollback guide](UPGRADING.md). Remote commands to replace a running Agent are separately authorized. They require a signed task and a build configured with the corresponding public key as described in [Section 5 of the technical reference](../docs/reference_en.md). A standard build without that optional key rejects remote upgrade tasks.

## Check node alerts using an isolated panel archive

For a temporary native installation, use an isolated Linux host, an empty private directory and a verified archive matching the host architecture. These steps check the installed programs independently of the system service manager.

1. Verify the manifest through a trusted channel. Match the SHA-256 of the panel archive against its entry. Check that the archive contains a regular `relvo-panel` executable and both Agent binaries with their matching checksum files under `packages/`. Extract only those files.
2. Use `install -m 0755` to place the panel in a private binary directory. Verify each Agent digest and copy both binaries and their checksum files to an empty `pkg-cache/` in the panel working directory. Keep the panel and node state directories separate.
3. Configure HTTPS with a certificate trusted by the test client and Agent. Prepare a fresh configuration and a private initial password file. Start the installed panel with `relvo-panel serve --config panel.toml --init-token-file init`. See the [configuration reference](../docs/reference_en.md) for paths and access controls.
4. Register a dedicated test node, check the control address and obtain its one-time enrollment token. Use the node installation instructions from the panel. For a manually managed process, install the matching verified Agent in the private binary directory and configure the panel verification key, HTTPS enrollment URL and empty identity directory. Run `relvo-agent enroll --config agent.toml --token-stdin` once, then start `relvo-agent --config agent.toml`. Do not put the token in the command line or log it.
5. Use [the node alert and recovery procedure](../docs/reference_en.md#confirming-node-failure-and-recovery) to confirm actual delivery, retries and bidirectional traffic after reconnect. Disable the test channel and confirm the setting and test audit records survive a panel restart. Stop the Agent and panel cleanly before taking the offline backup below.

### Restore a stopped SQLite installation on the same host

Use this exercise on the isolated installation above. Record the node and route IDs, applied version, listener, last successful test receipt and both program digests. Keep the recovery point in a private directory outside the installation. It contains private keys and may contain credentials. Retain the verified release archive and manifest separately.

The example uses Bash and the test layout. Adapt every path to the effective configuration. Include the complete panel secret directory, Agent identity and pending usage records. Back up external service credentials separately according to the installation policy.

```bash
set -eu
umask 077
recovery=$(mktemp -d)
state=(panel.toml panel.db private https.pem https.key agent.toml identity)
for file in panel.db-wal panel.db-shm panel.db-journal; do
    if [[ -f "$file" ]]; then state+=("$file"); fi
done
tar -cf "$recovery/state.tar" -- "${state[@]}"
(cd "$recovery" && sha256sum state.tar > SHA256SUMS)
```

1. With both services stopped, set aside the old programs, cache and state. Keep this copy until verification succeeds. Reinstall the same panel archive and both cached Agent packages into empty paths. Install the matching Agent from the verified cache and compare the program digests.
2. Verify the backup against its independently retained digest. Use `(cd "$recovery" && sha256sum -c SHA256SUMS)` and restore only the trusted backup with `tar -xpf "$recovery/state.tar"` from the original working directory. Check the owners and modes. Restore any credentials supplied by the service manager.
3. Start the panel with its restored configuration and the existing administrator password. Omit the initialization flag. Start the Agent with the restored identity and its original configuration. Do not issue a new enrollment token. Check the original workspace, alert audit records, disabled test channel, node ID, rule ID, applied version and actual listener. Send a fresh payload in both directions before returning traffic to the service. Remove the disposable test environment when done.
