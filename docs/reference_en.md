# Relvo technical reference

Relvo runs directly on Linux hosts. Its panel (`relvo-panel`), node agent (`relvo-agent`) and standalone forwarding CLI (`relvo`) are static Rust executables built for Linux musl.

[Community guide](https://relvo.boot.im/docs/community/) · [中文技术参考](reference.md) · [License AGPL-3.0-only](../LICENSE) · [Contributor agreement](../CLA.md)

## 1. Features

- **Forwarding** supports TCP/UDP, static paths of up to three hops and `via_endpoint`. Local TLS or WSS tunnels support TCP. Shared UDP tunnels require support on every node along the path and must meet the [protocol requirements](protocol.md). Combined TCP/UDP routes require direct forwarding. The final egress resolves the destination and checks the address and port before connecting. First-packet inspection leaves TLS encrypted.
- **Reverse connections** let a private egress reach a public ingress without opening a tunnel listener on the private network. Select an ingress group and pin a node with a registered public TLS tunnel endpoint. A different node enrolled on the same panel initiates the connection from the private network. Use one TLS hop, port matching and one TCP or UDP target. The egress still checks the target address and port.
- Independent ingress nodes can **reuse a port**. Within one workspace, distinct exact TLS SNI names can also share the same ingress IP and port. Each rule must use direct TCP with one target and inbound PROXY disabled. You can set **separate upload and download limits**. With graceful drain, agents apply new, changed or removed limits to existing TCP connections as soon as they sync. See the [forwarding guide](forwarding-guide.md).
- **Panel control plane**: login brute-force rate limiting, Secret Base Path (root-path disguise), dual-track billing with real-NIC traffic melt, node/rule/session management, real-time event push.
- **Node enrollment** uses a single-use token valid for up to 15 minutes and mutual TLS certificates. Agents keep forwarding from a local signed snapshot while offline and replay a compacted WAL on reconnect. They provide no remote shell.
- **Encrypted backup (service layer)**: SQLite hot backup with CA-private-key re-encryption wrapping, scheduled push to Telegram / S3 (incl. R2) / WebDAV; restore verifies CA decryptability and bumps `cluster_epoch` to trigger re-sync.
- **Import** previews realm TOML, gost v3 YAML (a `services[]` subset), generic JSON/CSV and [direct forwarding templates](import-examples.md). Section 6.3 covers the text formats.
- **Service management** works with systemd, OpenRC and procd. All three binaries offer `service install/uninstall/status/logs/restart`. Section 4 covers registration for the standalone CLI.
- **Node installation**. Each panel release includes the amd64 and arm64 Agents. Run the installation command on the node, then copy and paste the enrollment token when prompted. The installer downloads the matching Agent, enrolls it and starts its service.

## 2. Architecture

```mermaid
flowchart LR
    U[User clients] --> E[Entry node relvo-agent]
    E --> R[Relay node relvo-agent]
    R --> X[Egress node relvo-agent]
    X --> T[Target service]
    A[Admin browser] -->|HTTPS| W[Web domain · optional CDN]
    N[New node] -->|Download and enroll| W
    W --> P[relvo-panel]
    P --> C[Local Agent packages]
    E -->|Direct WSS / mTLS| P
    R -->|Direct WSS / mTLS| P
    X -->|Direct WSS / mTLS| P
    S[Standalone CLI relvo] --> T
```

- The web UI, downloads and initial enrollment use HTTPS on `panel_domain`. An administrator sets a separate direct Agent address in the web UI. Enrolled Agents use that address for heartbeats, usage reports, configuration and certificate renewal, bypassing the web CDN.
- While disconnected, agents can forward under the local signed snapshot and offline policy. They replay WAL records on reconnect and retain each sequence until fully acknowledged. Offline compaction combines only unsent records with disjoint billing keys. See [traffic reporting and recovery](protocol.md#流量采样和离线补报).
- Agents report live TCP connections in `NodeMetrics.active_tcp_conns` and UDP ingress sessions in `NodeMetrics.active_udp_sessions`. Direct and tunneled UDP sessions count while draining. Flushing a billing batch leaves session counts intact.

## 3. Quickstart

### 3.1 Download and verify

Download the [installer](https://github.com/BlueGrassN/Relvo/releases/latest/download/install.sh), the panel archive for the host CPU and the matching `SHA256SUMS.txt` from the [latest stable Relvo release](https://github.com/BlueGrassN/Relvo/releases/latest). Both panel archives include Agents for both architectures. The installer compares each selected archive with its SHA-256 entry.

| Binary | Purpose | Tarball |
| :--- | :--- | :--- |
| `relvo-panel` | Panel and bundled amd64 and arm64 Agents | `relvo-panel-linux-<arch>.tar.gz` |
| `relvo-agent` | Separately distributed node executable | `relvo-agent-linux-<arch>.tar.gz` |
| `relvo` | Standalone CLI data plane (single-host forwarding) | `relvo-linux-<arch>.tar.gz` |

To check all six archives, run the following in the download directory. Stop if any check fails.

```bash
sha256sum -c SHA256SUMS.txt
```

### 3.2 Install on the panel host

Run these commands in the directory containing the downloaded `install.sh`. If using the [installer in the source tree](../deploy/install.sh), use `deploy/install.sh` in both commands.

```bash
release=https://github.com/BlueGrassN/Relvo/releases/latest/download
sh install.sh --dry-run --component panel --mirror "$release"
sh install.sh --component panel --mirror "$release"
```

Select one source for panel installation.

- `--mirror URL` uses a trusted HTTPS directory containing the archives and `SHA256SUMS.txt`. Plain HTTP is restricted to loopback tests.
- `--offline DIR` uses a local directory with the same layout.

The installer checks the panel archive and both bundled Agents, then places the two executables and their `.sha256` sidecars in `pkg-cache/` under the panel working directory. If you set a custom `pkg_cache_dir`, copy the four verified files there on each installation or upgrade. For source builds, see the [release guide](../deploy/RELEASING.md).

The installer creates `/etc/relvo/relvo-panel.toml` if missing and preserves existing configuration. Empty TOML selects built-in defaults. Restart after editing TOML. See Section 7 for service registration and optional `--sysctl` tuning.

### 3.3 First-run bootstrap

**Default installation (recommended):** The installer in Section 3.2 registers and starts the panel service automatically. When the panel creates the first admin in an empty database, it generates a random password and prints it once in that startup log. There is no fixed default password. In a private terminal on the panel host, run `/usr/local/bin/relvo-panel service logs` and find the `FIRST-RUN ADMIN CREATED` entry. The logs come from the panel's journal on systemd, `/var/log/relvo-panel.log` on OpenRC, or the local system log on OpenWrt procd. Sign in with the configured `admin_email` and the generated password, then change it immediately. Do not echo credentials in commands or share or forward logs containing them. Restarting an initialized panel does not print the password again.

**Manual init token (uninitialized databases only):** To supply the initial password yourself, bootstrap the panel before the service starts automatically. Use the same TOML configuration, database, and dedicated working directory as the service (default: `/var/lib/relvo/relvo-panel/`). Make sure the service is not running. Relative `database_path`, `secret_dir`, and `pkg_cache_dir` are resolved from the working directory; use absolute paths in TOML to avoid ambiguity. See Section 6 for configuration fields.

First create a `0600` file readable only by the service account and put a random password of at least 32 ASCII characters in it. Run the following from the working directory as the service account (`relvo-panel` by default on systemd/OpenRC; keep the service's configured identity on OpenWrt procd):

```bash
/usr/local/bin/relvo-panel --config /etc/relvo/relvo-panel.toml serve --init-token-file /etc/relvo/init-token.txt
```

The file contents are the initial login password. The password is not passed on the command line or printed. Change it immediately after signing in. Bootstrap does not reset passwords when the database already contains users; do not create another database to repeat it. Once manual bootstrap is complete, stop the foreground process before starting the panel through the service manager.

The panel can terminate TLS using a manually managed certificate or built-in ACME, or run as a loopback backend behind a TLS-terminating reverse proxy. With built-in ACME, a successful renewal updates the certificate for new handshakes without restarting the panel. See [panel domains and HTTPS](panel-https.md) for configuration and port requirements.

### 3.4 Node enrollment

1. **Check the web HTTPS address.** If a local reverse proxy terminates TLS, set `tls_termination = "external"` and keep the panel listener on loopback. The HTTPS `public_base_url` must match `panel_domain` and `secret_base_path`. For example, `https://panel.example/hidden` uses `panel.example` and `/hidden`.
2. **Save the Agent connection in Settings.** Confirm the panel server’s public IP, or enter another IPv4 address, IPv6 address or separate hostname your nodes can reach directly. The default port is TCP `9443`. Choose a port distinct from the web port. Disable CDN proxying on the Agent hostname and allow inbound connections from your nodes. The configuration check validates local settings, port availability and certificates. Check reachability from the node separately.
3. **Create a node and copy its installation command.** Run the command in a private root terminal on a fresh Linux node. When prompted, return to the panel, click **Copy token**, paste it into the terminal and press Enter. The installer reads the token from `/dev/tty` without echoing it. The token lasts up to 15 minutes. Downloads leave it valid. Successful enrollment or issuing a new token invalidates the previous one. **Keep both the command and the token private. The command still contains the panel’s Secret Base Path.**
4. **Wait for the node to appear online.** The installer uses the web HTTPS address, checks the script, executable digest and CPU architecture, then enrolls the node and starts the service. The Agent stores the returned control address, cluster CA and node certificate locally and connects directly over mutual TLS. The cluster CA stays outside the Linux system trust store. The panel reports the node online after authenticating its control session.

#### Web and Agent addresses

| Purpose | Example address | TLS |
| --- | --- | --- |
| UI, downloads and enrollment | `https://panel.example/hidden` | Web certificate trusted by the node OS, optional CDN |
| Agent control | `wss://203.0.113.10:9443/hidden/agent-ws` | Internal cluster CA, direct TCP or TLS passthrough |

If using a CDN, allow `GET /install.sh`, `GET /install/*` and `POST /enroll` under the panel base path. Preserve authentication headers and request bodies. Disable caching and browser challenges on these endpoints. A CDN terminating HTTPS is a trusted party in enrollment. Exclude credentials and request headers containing them from logs. The installer sends credentials to the configured HTTPS origin and refuses credentialed redirects.

Before changing the control address, allow the new port through host and cloud firewalls. The panel notifies online nodes of the change. Check offline nodes and any local `agent_endpoints` overrides. If needed, set this top-level override in `/etc/relvo/agent.toml`, adjust the host, port and base path, then restart the Agent. Keep `[enroll].base_url`, the panel verification key and the enrolled identity intact. The override takes precedence over the stored endpoint.

```toml
agent_endpoints = ["wss://agent.example:9443/hidden/agent-ws"]
```

#### Preflight and retries

To verify downloads, run `export RELVO_INSTALL_VERIFY_ONLY=1` before pasting the issued command. This does not execute the downloaded Agent, install a service or consume the token. Run `unset RELVO_INSTALL_VERIFY_ONLY` before a real install.

When using a reviewed local installer you can supply `RELVO_INSTALL_TOKEN` from a secret manager or pass a token through standard input with `--token-stdin`.

```bash
sh deploy/install.sh --component agent --panel https://panel.example/hidden --enroll --verify-only
```

If first enrollment fails, check HTTPS, the panel path, token expiration and file ownership. Existing configuration and identities are preserved. Never remove an active `.enrolling` lock or an existing identity. Confirm there is no active enrollment and no identity, including partially written credentials, before retrying in a root Bash shell. Paste a valid enrollment token when prompted. On OpenWrt procd, invoke enrollment directly as root without `su`.
```bash
read -rsp 'Enroll token: ' t; printf '\n'
printf '%s\n' "$t" | su -s /bin/sh -c '/usr/local/bin/relvo-agent enroll --config /etc/relvo/agent.toml --token-stdin' relvo-agent
rc=$?; unset t; [ "$rc" -eq 0 ] && /usr/local/bin/relvo-agent service install
```

## 4. Standalone CLI mode

Without a panel, `relvo` runs forwarding rules on a single host (`--config` is required; `--low-memory` enables the forced low-memory profile):

```bash
/usr/local/bin/relvo --config /etc/relvo/rules.toml
/usr/local/bin/relvo --config /etc/relvo/rules.toml --low-memory
```

For private TLS or WSS, set `wss_path` explicitly in `[trust.private]`. Use `wss_path = "/"` for the root path. The signed certificate revocation list file referenced by `crl` must include `next_update` in Unix seconds. The standalone CLI supports plaintext transport with `raw = true` in `[trust]`. Panel-managed agents require signed tunnel roles.

To run under systemd, OpenRC or procd, first prepare `/etc/relvo/rules.toml`. The installer with `--component cli` only installs the binary. Give the service account read access to the configuration and referenced files. On systemd and OpenRC the account is `relvo:relvo`. On hosts without `useradd`, create this system user and group first. The procd service runs as root by convention.

```bash
relvo service install
relvo service status
relvo service logs
relvo service restart
relvo service uninstall
```

Installation, restart and removal require root. Installation checks the rules file format, copies the running binary to `/usr/local/bin/relvo` and enables the service. Full runtime rule validation and port binding happen at startup. On systemd and OpenRC the working directory is `/var/lib/relvo/relvo`. On OpenWrt, `/var` often points to temporary storage. The procd service uses `/etc/relvo/relvo` so its working directory survives a reboot.

Ordinary removal keeps the binary, configuration and state. Back up before running `relvo service uninstall --purge`, which also deletes that binary, `/etc/relvo/rules.toml` and the standalone working directory for the current supervisor. The CLI refuses to overwrite or remove a unit whose contents differ from its generated unit.

See the [protocol documentation](protocol.md) and Section 6 for configuration details. Check the [capacity limits](scale-limits.md) for rules file sizes and file descriptors.

## 5. Build from source

On Linux, install Rust with the appropriate musl target, `zig`, `cargo-zigbuild`, Node.js and npm. Build the web UI first because the panel embeds its assets. This example targets x86_64. For arm64, use `--target aarch64-unknown-linux-musl` instead.

Ordinary builds, installation and manual updates require no publishing key. To enable managed Agent upgrades, set `RELVO_RELEASE_PUBKEY` before compiling the panel and Agent. Use the same trusted Ed25519 verification key for remote upgrade tasks on both sides, encoded as 64 hexadecimal characters. Setting it at runtime has no effect.

```bash
cd web && npm ci --no-audit --no-fund && npm run build && cd ..
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-cli --bin relvo --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-agent --bin relvo-agent --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-panel --bin relvo-panel --features mimalloc
```

When running a locally compiled panel, stage downloads for the node architectures you support. This example assumes both Agents have been built and runs from the source root. Adjust the path to the panel working directory and ensure the service account can read these files. Installing the signed panel release performs this step automatically.

```bash
set -eu
cache=/var/lib/relvo/relvo-panel/pkg-cache
mkdir -p "$cache"
for target in x86_64 aarch64; do
  case "$target" in x86_64) arch=amd64;; aarch64) arch=arm64;; esac
  name="relvo-agent-linux-$arch"
  install -m 0644 "target/$target-unknown-linux-musl/release/relvo-agent" "$cache/$name"
  (cd "$cache" && sha256sum "$name" > "$name.sha256")
done
```

## 6. Configuration

- Panel TOML (`--config FILE`, unknown fields rejected): `listen` (default `127.0.0.1:8080`, loopback start), `secret_base_path`, `database_path`, `panel_domain`, `admin_email`, `secret_dir` (CA master-key directory), `pkg_cache_dir`, `pkg_upstream_url` (requires `pkg_upstream_sha256` pins), `public_base_url`, `tls_termination`, `tls_cert_path`/`tls_key_path` (must be paired), `log_filter`, `acme` (see limitations in Section 11).
- Agent/CLI config: endpoints, SPKI pins, enroll origin, identity/state paths, control-plane proxy, etc.; fields and validation rules are in the [protocol documentation](protocol.md) and module headers (`crates/relvo-agent/src/config.rs`, `crates/relvo-panel/src/config.rs`).
- Binaries live in `/usr/local/bin`. The panel and agent services use `/etc/relvo/relvo-panel.toml` and `/etc/relvo/agent.toml` respectively. On systemd and OpenRC their working directories are `/var/lib/relvo/relvo-panel` and `/var/lib/relvo/relvo-agent`. Section 4 lists the standalone CLI directories. OpenWrt procd uses `/etc/relvo/relvo-panel` and `/etc/relvo/relvo-agent`. See the [deployment and rollback guide](../deploy/UPGRADING.md) for service isolation and persistent storage requirements.
- Secret-bearing files (CA master key, node private keys, TLS private keys, init-token) must be `0600` (an init-token file read by the service must be owned by `relvo-panel:relvo-panel` on systemd and OpenRC); backup passphrases are entered only inside the backup flow and never written into scripts or example configs.

### 6.1 Quotas and node logs

- Agents normally report every 10 seconds and check a 500 MiB counter threshold every second. After the panel acknowledges a charge, eligible rules can report early after 5 seconds or 32 MiB of payload. Near a rule or shared grant limit, agents can report new payload every second for 30 seconds. Rates that use the larger direction or require rounding per batch retain the original schedule. See [reporting conditions](protocol.md#接近流量额度时的上报).
- Usage can exceed a quota during an initial burst, concurrent transfers across nodes, offline operation or rule synchronization. Graceful drain allows existing connections to continue. Hard cutoff is available for TCP rules that exclude UDP. Set bandwidth limits on individual rules. Post-quota throttling and shared bandwidth caps on quota policies are unavailable.
- In **Forwarding Rules**, admins can create or edit quota policies and delete unreferenced policies. Editing a shared policy affects every grant that uses it. Within a workspace, admins can issue grants, adjust used bytes, extend expiry, reset usage or remove a grant. A positive adjustment increases usage and leaves the granted total unchanged.
- Verify the workspace and grant before resetting or removing it. Removal cancels the remaining allowance. **If this is the last grant, workspace grant limits no longer apply. Individual route limits still apply.** If only expired grants remain, the panel blocks route creation and updates.
- Admins can page through policies and grants independently, 10 at a time. When creating a grant, you can page through 50 policies at a time in the picker. Check the grant total before removal. The warning appears for every grant and the API lacks conditional writes, so avoid concurrent edits.
- In the Portal under **Quota & Metering**, grants and policies have separate page controls with 20 entries per page. Entry 201 is on page 11. If a refresh removes the current page, the list returns to the new last page. Select **Reload** to retry a failed read.
- Admins with `diag:run` can open **Node logs** in **Nodes**, choose the minimum level, time window and count, then select **Load logs**. Each request reads up to 512 entries retained in node memory, newest first. The browser device clock sets the window. Use **Refresh logs** to fetch again. Closing the dialog cancels pending requests and clears the snapshot.

### 6.2 SMTP alerts

Enable SMTP in **Account Security** and enter a relay host, port, one sender and one recipient. Choose a public relay that authorizes submissions from the panel's source address. SMTP AUTH is unavailable. Port `465` uses implicit TLS. Other allowed ports such as `587` require STARTTLS. Port `25`, loopback and private addresses are blocked. The certificate must match the configured hostname.

The panel reads current settings for events such as quota alerts, node cutoffs and route reactivation. DNS lookup through relay acceptance shares a five-second deadline. Check panel logs on failure. An ambiguous submission is never retried automatically. Verify mailbox delivery separately after the relay accepts a message.

### 6.3 Import direct forwarding rules

In **Import** (`/import` under the panel’s Secret Base Path), select the text format explicitly. Download an example or save one rule per line in a UTF-8 `.txt` file. Preview accepts up to 1 MiB and 2,048 lines. Use one target and fixed ports for each rule. Automatic port assignment, multiple targets and destination port 25 are rejected.

- **Flux / FLVX clipboard** uses `target_host:target_port|name|listen_port`. For example, `example.org:443|web|18080`.
- **NyanPass legacy text** uses the old batch input format `name#listen_port#target_host#target_port`. For example, `web#18080#example.org#443`.

1. Select the workspace, ingress settings and protocol for the entire file, then choose **Preview Diff**. Preview writes nothing.
2. Review accepted and rejected rows and the warning about direct forwarding. **Every accepted rule forwards directly.** Relvo generates references from the selected format, protocol, listening port and ingress settings. The templates omit source IDs, bind addresses, protocol, status, policies, limits and tunnels. Stop if the original route requires those settings.
3. Choose the batch mode and acknowledge the direct forwarding settings. **Commit Import** submits all accepted rows, even those hidden by filters or pagination. Atomic mode rolls back the submitted batch on failure. Best effort keeps successful writes. Check the results and verify the route list before retrying an unconfirmed submission.

## 7. Deployment variants and optional sysctl tuning

`deploy/install.sh` registers the panel and agent through each binary’s `service install` command. The installer checks for this command before replacing binaries. The standalone CLI requires a separate `relvo service install`.

| Init | Service accounts | Working directory and settings |
| :--- | :--- | :--- |
| systemd | `relvo-panel` and `relvo-agent` | `/var/lib/relvo/<service>`, matching `ReadWritePaths`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `LimitNOFILE=1048576` and `CAP_NET_BIND_SERVICE` |
| OpenRC | `relvo-panel` and `relvo-agent` | `/var/lib/relvo/<service>`, with logs in `/var/log/<service>.log` |
| OpenWrt procd | root | `/etc/relvo/<service>`, with logs sent to syslog |

On systemd and OpenRC, root owns `/var/lib/relvo` and each service owns its own working directory (`0700`). Give the corresponding account read access to configuration files, certificates and custom paths.

Optional high-concurrency sysctl (only via `--sysctl` or manual runs; off by default):

```bash
sh deploy/sysctl-tuning.sh apply --dry-run   # preview the drop-in content
sh deploy/sysctl-tuning.sh apply             # write /etc/sysctl.d/99-relvo.conf and apply (root)
sh deploy/sysctl-tuning.sh remove            # delete the drop-in (running kernel needs a reboot, see script header)
```

Values (`fs.file-max`, accept/backlog, ephemeral port range) are starting points for busy hosts, commented line by line in the script; lower them on small-memory hosts.

## 8. Upgrade and rollback

Review the backup requirements and verification steps in the [deployment and rollback guide](../deploy/UPGRADING.md). Use the panel, web console, Agents and CLI from the same build.

- **Agent upgrades** can be installed manually from a verified archive. Remote upgrade tasks require separate authorization. Without the build setting in Section 5, the Agent rejects these tasks. Test task delivery, self-test and watchdog rollback before using remote updates.
- **Before a panel upgrade**, retain a recoverable database, configuration, key directory and previous executable. Verify the new archives as in Section 3.1. Stop the service and check the shutdown logs for billing errors before running the installer in Section 3.2 to refresh the panel and bundled Agent downloads. If updating manually, replace the Agents and sidecars in `pkg_cache_dir` as well. Check `relvo-panel service status`, inspect logs and confirm that nodes reconnect. Upgrade installed Agents separately.
- **Billing and rollback** require a clean shutdown. Both panels stop accepting new billing batches and wait for accepted writes. If a timeout or write failure is reported, reconcile the database and replay records before switching. For schema changes follow the release instructions to restore matching data and keys on rollback.

### 8.1 Downgrading from Pro to Community

The Community panel uses SQLite. The Pro `relvo-db-transfer` tool supports SQLite and PostgreSQL in both directions. **Ordinary transfers preserve route states.** Stop writes and retain the source database and key directory. Transfer PostgreSQL data to a fresh SQLite file and verify per-table row counts and hashes. For a SQLite source, take a consistent offline copy.

Check that no restore is pending activation. Before starting Community, run this command only on the existing, offline copy. Substitute the actual copy path.

```bash
relvo-db-transfer prepare-community sqlite:///srv/relvo/restore/panel.sqlite
```

The command marks active and quota-exceeded routes using features such as QUIC, Striped Mux or four to seven hops as `suspended_pro`. **The downgrade tool still suspends all active reverse routes**, including the single-hop TLS connections supported by current Community agents. After switching, check the ingress and egress against the [forwarding guide](forwarding-guide.md) before manually restoring eligible routes. Single-target direct TCP rules with exact SNI matching can stay active on updated agents.

Unclassifiable active paths cause a rollback. Repeating the command does not double-count suspensions. Verify the suspended count, key directory, billing and actual forwarding. The command leaves service switching to the operator and does not reactivate routes after a later upgrade.

## 9. Uninstall

Back up the database, configuration, CA material and node identities outside the purge paths before using `--purge`. Preview the selected paths with `--dry-run --purge`.

```bash
sh deploy/uninstall.sh --dry-run                  # inspect the plan first
sh deploy/uninstall.sh                            # stop service + remove unit + remove binary, keep config/state
RELVO_CONFIRM_PURGE=purge-data sh deploy/uninstall.sh --purge   # delete the selected service data (irreversible)
```

The default removes all components and keeps the service accounts. Select `--component cli` for the standalone CLI alone. If you enabled tuning, `--sysctl` removes the tuning file, effective after reboot.

- For the **standalone CLI**, the script removes the binary. If a CLI service unit exists, it first calls the service uninstaller. Only in that case does the script's `--purge` also delete the rules file and working directory listed in Section 4.
- For each selected **panel or agent** service, `--purge` removes its default working directory under `/var/lib/relvo/<service>` on systemd and OpenRC or `/etc/relvo/<service>` on OpenWrt procd. A panel purge also removes `/etc/relvo/relvo-panel.toml`. Other files with the same prefix and custom data directories are preserved.
- **Before re-enrollment**, preserve and review the actual agent configuration at `/etc/relvo/agent.toml` and check the identity paths it references. This file survives `--purge` even when the default identity directory is deleted. The installer refuses fresh `--enroll` while this file or existing agent state remains. See Section 3.4 before retrying.

## 10. Security model

- **Identity verification**. At enrollment the Agent creates its key locally and receives the node certificate and cluster CA over web HTTPS. The separate WSS port uses mutual TLS and a time-limited signed challenge.
- **Access control**. Requests outside the Secret Base Path return 404. The package cache withholds envelope data from unauthorized callers. Enrollment tokens are stored as hashes, work once and expire within 15 minutes.
- **Egress safety**: only the final hop resolves target hostnames, with SSRF private/metadata-address and port-25 blocking before `connect`; Proxy Protocol validates trusted-proxy CIDRs; Peek never terminates or decrypts TLS.
- **Least privilege**: agents have no remote shell; services use separate non-root accounts (procd exception in Section 7); signed payloads carry domain separation plus `cluster_epoch`/timestamp/TTL constraints.
- **Secret handling**. The installation command contains the panel’s Secret Base Path. Copy the enrollment token separately and paste it only at the `/dev/tty` prompt in a private terminal. Keep commands, tokens, private keys and backup passphrases out of logs and support tickets. Set key files to `0600`.
- **Backup passphrases**: manual export, restore preflight, staging, and setting a new scheduled backup passphrase all require 12–1024 UTF-8 bytes, counted as entered without trimming whitespace. The limit is in bytes, not characters. For preflight and staging, enter the passphrase from the original export. Leaving the scheduled backup passphrase field empty (an empty string), omitting the API field, or sending `null` leaves the setting unchanged. If none was set, it remains unset: scheduled backups stay idle, and you must set a passphrase before using Push now. The archive passphrase is separate from Telegram/S3/WebDAV destination credentials.
- **Backup archive preflight**: checks only the archive contents, not whether the destination can stage or activate the restore. On Linux, the panel server uses a one-time wrapping key in a separate temporary area and does not read or create the destination CA master key. Use the system temporary area (such as `/tmp`) or set a dedicated `TMPDIR` managed by the panel service. The temporary directory must be writable by the panel process. Do not point the temporary path at the destination key directory, the persistent staging directory, or any of their subdirectories or aliases. After canonicalization, the temporary directory and every ancestor must be owned by root or the panel process's effective UID (read from `/proc/self/status`); group- or world-writable directories must have the sticky bit. If the server cannot verify these requirements, it rejects preflight rather than falling back to persistent storage. Preflight creates a private `0700` directory and a `0600` SQLite snapshot. It attempts to clean up its own temporary files on completion, error, or cancellation; cleanup is not guaranteed after `SIGKILL`. On non-Linux systems, preflight may create the destination CA master key or adjust its permissions, prepare the staging directory, and remove old temporary files there.
- **Download checks** for mirrors and offline archives are in Sections 3.1–3.2. Section 3.4 covers raw binaries in the panel cache.

## 11. Limitations

- **Download source**. SHA-256 verifies files against the manifest. If someone replaces both the manifest and the files, that check alone cannot detect the change. Obtain the installer and checksums from a trusted source.
- During **agent enrollment**, the panel issues certificates using `ed25519_pubkey` and leaves `csr_pem` unparsed. Per-connection selection across multiple rules on a shared port still has only a `RouteMatcher` integration point.
- **ACME (HTTP-01 only)**: issuance uses a separate listener, and background renewal is scheduled from the certificate's actual validity. Certificate replacement does not reset established TLS connections. If the CA is unavailable, the previous certificate remains in service while valid; once it expires, new TLS handshakes fail closed, without falling back to plaintext. Pro can enable automatic HTTPS for an approved service domain; Community must opt in. TLS-ALPN-01 and DNS-01 are not supported. Both first issuance and renewal require public TCP 80 to reach the challenge listener. See [panel domains and HTTPS](panel-https.md) for manual certificates and reverse proxies.
- **Backup restore**:
  - **Staging**: Use the same destination key directory and its CA master key for staging and activation. The persistent staging directory `<secret_dir>/backup-staging` and the directory containing the live SQLite file must share a filesystem that supports hard links between the directories, atomic rename, and `fsync` for files and directories. The preflight temporary area need not be on that same filesystem. Staging verifies the archive again and writes the restore files and the pending marker `pending-restore.json` without replacing the live database.
  - **Activation**: The panel attempts activation on its next startup, before opening the live database. Before that startup, make sure the previous panel process and all other database writers have stopped. Do not run multiple panel instances or downgrade while activation is pending.
  - **Troubleshooting**: Even after successful preflight and staging, activation can fail if it cannot create the required hard link, for example across filesystems. In that case, the panel refuses to start and retains the pending marker. Keep all existing restore and rollback files and relevant logs; do not delete the marker.
- **Off-site backups** accept intervals of 60 to 604,800 seconds and retention counts of 1 to 100. The configuration API reports whether a passphrase is set in `has_backup_passphrase`. Before scheduling backups to Telegram, S3 or WebDAV, send a manual backup, confirm delivery and verify that the archive can be restored.
- **Database transfer** is described in Section 8.1. The downgrade tool does not infer dynamic relay group selection from notes or ordinary ingress groups.

## 12. Documentation

- [Panel domains and HTTPS](panel-https.md) · [Release verification](../deploy/RELEASING.md) · [Deployment and rollback](../deploy/UPGRADING.md)
- [Forwarding rules](forwarding-guide.md) · [Workspace tunnel templates](tunnel-templates.md) · [Import examples](import-examples.md)
- [Protocol specification](protocol.md) · [Capacity limits](scale-limits.md)
- [Deploy installer](../deploy/install.sh) · [Sysctl tuning](../deploy/sysctl-tuning.sh) · [Uninstaller](../deploy/uninstall.sh)

## 13. License and commercial use

Relvo has two editions, **Community** and **Pro**. Community is licensed under **GNU AGPL-3.0-only** (see [LICENSE](../LICENSE)). Contribution terms are in [CLA.md](../CLA.md).

**Pro has a single commercial license that covers all Pro features, with no tiers or limits on the number of nodes.** Subscription length determines only how long the license is valid. Administrators can still set account permissions, subscriber plans and quotas. See Section 11 for current feature availability and limitations.

For commercial licensing outside the AGPL, contact the publisher.
