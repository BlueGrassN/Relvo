# Package and verify a Relvo release

## Download and install

Use the installer from the current release and a trusted HTTPS mirror or offline copy. Obtain the archive for your CPU architecture and its matching `SHA256SUMS.txt`. A panel archive already includes both Linux Agent architectures. Older installers that expect a detached signature must be updated together with the release.

The installer verifies each selected archive against its SHA-256 entry. A checksum detects a mismatch with the manifest. Anyone able to replace both the manifest and the download can also replace the program. When using a third-party mirror, check the manifest digest through an independent trusted channel.

To verify just the panel on the current host without installing it, run this from the source directory.

```sh
sh deploy/install.sh --component panel --offline /path/to/archives --verify-only
```

For an HTTPS mirror, replace `--offline /path/to/archives` with `--mirror https://mirror.example/releases`. To verify the complete release, download all six archives and the manifest into a dedicated directory. From the source directory run the following checks.

```sh
python3 -B scripts/release-preflight.py verify --release-dir /path/to/archives
(cd /path/to/archives && sha256sum -c SHA256SUMS.txt)
```

Stop if a check fails. Match the installer, manifest and archives to the same build. Keep the manifest together with the installed binary digests for rollback.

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

- `archives/` contains the six final archives for `relvo`, `relvo-agent` and `relvo-panel` on amd64 and arm64, with `SHA256SUMS.txt`.
- `deploy/install.sh` is the verified copy of the installer.
- `verification.json` records the build inputs and the checks performed on the archives.

The lower-level `package` and `package-all` commands in `release-preflight.py` create intermediate archives. Run `prepare` to embed both Agents and their digests under `packages/` in each panel archive and generate the final checksums. Distribute the prepared files. The release checker compares both embedded Agents against the standalone ones.

## Agent delivery

Panel installation populates the default `pkg-cache` directory with the two Agent binaries and their `.sha256` files. If you override `pkg_cache_dir`, copy these four verified files to that location after each update. Node enrollment via `--panel` uses the authenticated panel and its download checksums.

Manual package replacement follows the [upgrade and rollback guide](UPGRADING.md). Remote commands to replace a running Agent are separately authorized. They require a signed task and a build configured with the corresponding public key as described in [Section 5 of the technical reference](../docs/reference_en.md). A standard build without that optional key rejects remote upgrade tasks.
