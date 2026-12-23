# Relvo technical reference

Relvo runs directly on Linux hosts. Its panel (`relvo-panel`), node agent (`relvo-agent`) and standalone forwarding CLI (`relvo`) are static Rust executables built for Linux musl.

[Community guide](https://relvo.boot.im/docs/community/) · [中文技术参考](reference.md) · [License AGPL-3.0-only](../LICENSE) · [Contributor agreement](../CLA.md)

## 1. Features

- **Forwarding** supports TCP/UDP, static paths of up to three hops and `via_endpoint`. Local TLS, WSS, and CDN-WSS tunnels carry TCP or UDP. Shared UDP tunnels require support on every node along the path and must meet the [protocol requirements](protocol.md). Combined TCP/UDP routes require direct forwarding. The final egress resolves the destination and checks the address and port before connecting. First-packet inspection leaves TLS encrypted.
- **Reverse connections** let a private egress reach a public ingress without opening a tunnel listener on the private network. Select an ingress group and pin a node with a registered public TLS tunnel endpoint. A different node enrolled on the same panel initiates the connection from the private network. Use one TLS hop, port matching and one TCP or UDP target. The egress still checks the target address and port.
- Independent ingress nodes can **reuse a port**. On each node, the panel checks for overlapping protocols, listen addresses and port ranges. In one workspace, single-target direct TCP rules can share a listen address and port using distinct exact TLS server names with inbound PROXY disabled. Single-target TCP rules can also filter incoming requests using SNI allow and deny lists. You can set **separate upload and download limits**. With graceful drain, agents apply new, changed or removed limits to existing TCP connections as soon as they sync. See the [forwarding guide](forwarding-guide.md).
- Configure **PROXY protocol** under More options → Access, traffic and connections. Both directions default to off. Inbound accepts `off`, `v1`, `v2` or `auto` and requires a trusted proxy IP or CIDR when enabled. Outbound accepts `off`, `v1` or `v2`. Version 1 is available only on rules that carry TCP alone. With UDP or TCP + UDP, enabled inbound processing requires a v2 header on every UDP datagram. Outbound v2 adds a header only to the first datagram of each UDP session, including over a tunnel.
- **Panel control plane** supports login rate limiting, a secret base path, node, rule and session management, and live events. Monthly node quotas use forwarded traffic. Rule usage is accounted for separately.
- A **Managed path** cannot be edited, reused, resumed or included in batch operations here. Check the rule details for restrictions. If this panel cannot read the plan, the API returns empty arrays for both `hops` and `targets`. Never recreate it as a direct route from those arrays. Ordinary rules omit `management`. With `unavailable`, authorized operators can suspend, extend, adjust usage or confirm deletion one rule at a time. Changing usage or the expiry date leaves the restriction in place. With `managed`, use the owning service for changes. With `released`, you can only view the record or confirm deletion.
- **Node enrollment** uses a single-use token valid for up to 15 minutes and mutual TLS certificates. Agents can continue forwarding under the local signed snapshot and offline policy. When they reconnect, they resend unacknowledged usage reports in sequence. They provide no remote shell.
- **Encrypted backups** can be downloaded and verified in Settings. The SQLite backup re-encrypts the CA private key. Scheduled destinations include Telegram, S3 (including R2) and WebDAV. Activating a restore increments `cluster_epoch` and triggers a full sync.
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
- While disconnected, agents can forward under the local signed snapshot and offline policy. An agent can compress queued batches once they reach the configured age (ten minutes by default) if it has never attempted to send them. The archive retains batch boundaries, sequence numbers and sample times. The agent replays the records in order on reconnect. The panel settles each batch individually. Keep the agent identity and the local write-ahead log until all records are acknowledged. See [traffic reporting and recovery](protocol.md#流量采样和离线补报).
- Agents report live TCP connections in `NodeMetrics.active_tcp_conns` and UDP ingress sessions in `NodeMetrics.active_udp_sessions`. Direct and tunneled UDP sessions count while draining. Flushing a billing batch leaves session counts intact.

### Compare usage on the Traffic page

Choose 24 hours, 7 days or 30 days for minute, hour or day buckets. Check the workspace or visibility scope shown in **Rule traffic**. Ingress wire measures the bytes received and sent by the ingress. Billed bytes depend on the rule's direction, multiplier and overhead factor.

Administrators can use **Node forwarding** to inspect traffic at each hop, including diagnostics. Each node uses its billing direction and time zone for quota usage. Several nodes can carry the same payload along a multi-hop route.

Rule traffic uses UTC intervals. Node forwarding uses each node’s billing time zone. The panel keeps minute totals for 7 days, hourly totals for 90 days and daily totals indefinitely. Retention starts at the beginning of each interval. After an outage the panel accounts for delayed samples at their original times and leaves expired minute and hour intervals empty. Use daily totals to check older usage.

In the admin view, super administrators can choose a node under **Network interfaces** and check the observed time and coverage. Every 30 seconds the Linux Agent samples non-loopback interfaces in its network namespace. These counters include other processes and can count the same packet on several virtual interfaces. After a reconnect the first valid sample establishes a baseline. Gaps indicate missing data. An observed idle period shows zero. These counters do not affect user bills or node quotas. See [interface monitoring](protocol.md#操作系统网卡观测) for the API and retention periods.

## 3. Quickstart

### 3.1 Download and verify

Download the [installer](https://relvo.boot.im/install.sh) and the matching unified archive and `SHA256SUMS.txt` from the [latest stable Relvo release](https://github.com/BlueGrassN/Relvo/releases/latest).

| Host architecture | Archive | Extracted file |
| :--- | :--- | :--- |
| AMD64 | `relvo-linux-amd64.tar.gz` | `relvo` |
| ARM64 | `relvo-linux-arm64.tar.gz` | `relvo` |

Each archive contains a single executable with the standalone CLI, Panel and Agent entry points, plus both native Agent architectures for authenticated node downloads. Use `./relvo --help`, `./relvo panel --help`, or `./relvo agent --help`. The installer preserves existing service/configuration paths and the independent signed Agent upgrade format, and supports legacy split releases.

To check both archives, run the following in the download directory. Stop if any check fails.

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
2. **Save the Agent connection in Settings.** Confirm the panel server’s public IP, or enter another IPv4 address, IPv6 address or separate hostname your nodes can reach directly. The default port is TCP `9443`. Choose a port distinct from the web port. Disable CDN proxying on the Agent hostname and allow inbound connections from your nodes. The configuration check validates local settings, port availability and certificates. Check reachability from the node separately. Add fallback addresses in priority order if needed. Each must route TCP to the same mutual TLS listener on this panel.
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

An enrolled Agent can start before the server has system DNS configured and restore forwarding to IP addresses from its local signed snapshot. It loads the system DNS configuration on the first request that needs a target hostname. If loading fails, that request fails. On hostname requests, each resolver checks `/etc/resolv.conf` at most once per second and rebuilds the resolver and its cache when the configuration changes, without restarting the Agent. If the file temporarily becomes unavailable or invalid, the last valid configuration remains active and retries are limited to once every five seconds. If initialization never succeeded, hostname forwarding fails. No DNS server outside the system configuration is contacted. Downloads, enrollment and reconnection still require name resolution if the panel or control address uses a hostname.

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

To pass client addresses, set `inbound_proxy_protocol` and `outbound_proxy_protocol` in the relevant `[[rules]]` block. Both default to `"off"`. When enabling inbound processing, specify the addresses of the proxies connecting directly to the listener. Replace the sample network in `trusted_proxies = ["192.0.2.8/32"]` with your actual proxy address or CIDR. Both directions require `protocol = "tcp"` for v1.

Prefer an exact `/32` or `/128` for each proxy. The network `::/0` covers native IPv6 only. For IPv4 and IPv4-mapped peers, specify an IPv4 network or a subnet entirely within `::ffff:0:0/96`. The network `0.0.0.0/0` allows all IPv4 and mapped addresses. The trusted proxy list checks the direct sender. A client allowlist separately checks the verified client address, or the direct peer when inbound processing is off.

For private TLS or WSS, set `wss_path` explicitly in `[trust.private]`. Use `wss_path = "/"` for the root path. The signed certificate revocation list file referenced by `crl` must include `next_update` in Unix seconds. The standalone CLI supports plaintext transport with `raw = true` in `[trust]`. Panel-managed agents require signed tunnel roles.

To run under systemd, OpenRC or procd, first prepare `/etc/relvo/rules.toml`. The installer with `--component cli` only installs the binary. Give the service account read access to the configuration and referenced files. On systemd and OpenRC the account is `relvo:relvo`. The `relvo service install` command preserves an existing account. When creating one, it uses `useradd` if available and otherwise supports BusyBox `addgroup` and `adduser`. If neither toolset is available, create the system user and group first. The procd service runs as root by convention.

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

Ordinary builds, installation and manual updates require no publishing key. To verify signed Agent upgrade tasks, set `RELVO_RELEASE_PUBKEY` before compiling the panel and Agent. Use the same trusted Ed25519 verification key for remote upgrade tasks on both sides, encoded as 64 hexadecimal characters. Setting it at runtime has no effect.

Tagged releases require this repository variable in lowercase hex. The build host checks the panel and Agent on both architectures. Keep the signing key offline. See [release verification and one-time authorization](../deploy/RELEASING.md#verify-managed-upgrade-builds).

```bash
cd web && npm ci --no-audit --no-fund && npm run build && cd ..
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-cli --bin relvo --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-agent --bin relvo-agent --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-panel --bin relvo-panel --features mimalloc
```

After changing a panel API, run `npm run generate:api` and `npm run typecheck` in `web/` with its dependencies installed. The `generate-web-schema` development example creates a temporary `openapi.json` file for the web tooling to regenerate `web/src/api/generated.ts`. The example is excluded from panel releases.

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
- Usage can exceed a quota during an initial burst, concurrent transfers across nodes, offline operation or rule synchronization. Graceful drain allows existing connections to continue. Hard cutoff stops active TCP connections and UDP associations.
- In node management, an administrator can set per-user upload and download limits by user UUID. Rules with the same signed user ID share these limits on that node. Each rule's own limits also apply. Use `GET` or `PUT /api/v1/nodes/{id}/user-rates/{user_id}`. Both `upload_bps` and `download_bps` are in bits per second and must be multiples of eight. Zero disables one direction. Set both to zero to delete the entry.
- The Agent and standalone CLI automatically reduce buffers, pipe capacity and UDP receive queues when effective memory is at most 256 MiB. Use `--low-memory` to force this profile. On Linux the effective memory is the minimum of host RAM and all finite `memory.max` limits on the process’s cgroup v2 path, including visible ancestors. On Linux the low-memory profile also asks the kernel to disable transparent huge pages (THP) for this process. Future children inherit the setting. System settings stay unchanged.
- In **Forwarding Rules**, system administrators can create or edit quota policies and delete unreferenced policies. Editing a shared policy affects every grant that uses it. Within a workspace, admins can issue grants, adjust used bytes, extend expiry, reset usage or remove a grant. A positive adjustment increases usage and leaves the granted total unchanged.
- Regular users have read-only access to their active workspace's grants and associated policies. When the API returns `read_only=true`, even system administrators cannot manually change or remove that grant, edit its policy or reuse the policy for another grant. Create requests cannot set `read_only`. External references (`external_ref`) must be unique within a workspace.
- Verify the workspace and grant before resetting or removing it. Removal cancels the remaining allowance. **If this is the last grant, workspace grant limits no longer apply. Individual route limits still apply.** If only expired grants remain, the panel blocks route creation and updates.
- Admins can page through policies and grants independently, 10 at a time. When creating a grant, you can page through 50 policies at a time in the picker. Check the grant total before removal. The warning appears for every grant and the API lacks conditional writes, so avoid concurrent edits.
- In the Portal under **Quota & Metering**, grants and policies have separate page controls with 20 entries per page. Entry 201 is on page 11. If a refresh removes the current page, the list returns to the new last page. Select **Reload** to retry a failed read.
- Admins with `diag:run` can open **Node logs** in **Nodes**, choose the minimum level, time window and count, then select **Load logs**. Each request reads up to 512 entries retained in node memory, newest first. The browser device clock sets the window. Use **Refresh logs** to fetch again. Closing the dialog cancels pending requests and clears the snapshot.

#### Temporary source address diagnostics

Linux agents disable source address logging by default. To diagnose specific rules, put the following section in the agent TOML, replace the example UUID with the rule ID, and restart the agent.

```toml
[source_audit]
rule_ids = ["11111111-1111-4111-8111-111111111111"]
capture_secs = 60
ttl_secs = 30
```

Run `relvo-agent source-log <node-uuid>` as the agent's OS account in its network namespace. Both ends of the local Unix socket verify the peer UID. The command prints one JSON array with admission time, rule ID, protocol, and effective source IP after trusted proxy checks. TCP records a new admission permit and UDP records each new session once. This does not establish that a later protocol check or upstream connection succeeded. Use a private terminal and avoid redirecting output into persistent logs.

Select 1–8 rule IDs and a capture window of 1–3600 seconds from startup. Records remain in memory for 1–300 seconds with a hard limit of 1024 entries. Expired records cannot be read. The local endpoint closes once capture ends and all records have expired. No records are sent to the panel or ordinary logs. Remove the section when finished to prevent another capture after restart.

### 6.2 Configuring and testing alerts

As a security administrator, enable a channel in **System settings**, save it and select its test button. A test sends one fixed message using the saved channel. After the service accepts the request, check the destination chat, receiver or mailbox for delivery.

- Telegram requires a chat ID and a bot allowed to post there. Set `RELVO_ALERT_TG_BOT_TOKEN` in the panel service environment and restart the panel after changes. Configure a custom Telegram API URL only if you trust that endpoint with the bot token.
- Webhook requires an HTTPS POST receiver. To send a bearer credential, set `RELVO_ALERT_WEBHOOK_SECRET` in the service environment and restart the panel. The test event type is `alert.test`.
- Both HTTP channels require a public HTTPS endpoint with a trusted certificate. Mixed public and restricted DNS answers are rejected. The client does not follow redirects. Each delivery can make up to three total attempts after network failures, HTTP 429 or 5xx, so receivers may see duplicates. Pending HTTP deliveries for core events are durable and retry with backoff (up to ten minutes between attempts). Webhooks retain a stable `Idempotency-Key` across retries for receiver-side deduplication.

`POST /api/v1/auth/alerts/test` requires a signed-in security administrator, a same-origin request and a CSRF token. The only allowed request field is `channel`, with a value of `telegram`, `webhook` or `smtp`. All administrators share one test per channel per 30 seconds. Additional requests return HTTP 429. Use the response `audit_id` to correlate `alert.test_requested` with `alert.test_finished` in the security log. If the outcome is missing, check the receiver before retrying. The result is `disabled` for an inactive channel, `unavailable` for incomplete configuration, `failed` on delivery failure and `accepted` on an HTTP 2xx or SMTP relay acknowledgement.

#### Confirming node failure and recovery

1. Use a test node that serves no customer traffic. Note its ID, listener port and applied version. Verify it is online and traffic flows in both directions.
2. Enable Webhook, save and test it. Confirm `alert.test` at the destination. The security audit links the request and outcome. Never record the authorization header.
3. During a maintenance window, stop the test Agent. Check the offline status and closed port. Verify that the `node_offline` message identifies the same node. To exercise retries, configure a dedicated test receiver to return 503 on the first offline event and 200 on retry. Compare the event type, node ID, timestamp and message to avoid duplicate handling.
4. Restart the Agent with its existing configuration and identity. Verify the same node is online, the rule is synced, the listener port is correct and traffic flows both ways. Use the panel status and connection test to confirm recovery. Record failure and recovery times, delivery results and traffic checks, then restore the channel settings.

#### SMTP relay

Enable SMTP in **System settings** and enter a relay host, port, one sender and one recipient. Choose a public relay that authorizes submissions from the panel's source address. SMTP AUTH is unavailable. Port `465` uses implicit TLS. Other allowed ports such as `587` require STARTTLS. Port `25`, loopback and private addresses are blocked. The certificate must match the configured hostname.

The panel reads current settings for events such as quota alerts, node cutoffs and route reactivation. DNS lookup through relay acceptance shares a five-second deadline. Check panel logs on failure. An ambiguous submission is never retried automatically. Verify mailbox delivery separately after the relay accepts a message.

The panel combines all active manual grants in a workspace. One charge crossing both 80% and 100% sends two `workspace_quota_alert` messages to the operator. Replaying the usage batch does not trigger them again. Each rule has its own separate traffic limit.

Every minute, the panel checks for expired nodes (`node_expired`) and user grants (`quota_grant_expired`). Each message identifies the resource and its expiry time. A grant alert also identifies the workspace. Each scan processes up to 128 records per type and leaves the rest for subsequent scans. The panel records each resource and deadline so restarting does not replay notices. Renewing to a new deadline permits a new notice. This record tracks the trigger only. Persisted unfinished core alerts continue after a panel restart. A channel disabled at dispatch is skipped; ambiguous SMTP submissions are never replayed. The pending queue is bounded at 100,000 events: transactional producers fail and roll back explicitly on saturation and nontransactional producers report delivery errors. Check logs and receiver status to resolve blockage.

### 6.3 Import direct forwarding rules

In **Import rules** (`/import` under the panel’s Secret Base Path), select the text format explicitly. Download an example or save one rule per line in a UTF-8 `.txt` file. Preview accepts up to 1 MiB and 2,048 lines. Use one target and fixed ports for each rule. Automatic port assignment, multiple targets and destination port 25 are rejected.

- **Flux / FLVX clipboard** uses `target_host:target_port|name|listen_port`. For example, `example.org:443|web|18080`.
- **NyanPass legacy text** uses the old batch input format `name#listen_port#target_host#target_port`. For example, `web#18080#example.org#443`.
- The Relvo four-field JSON array template maps the [legacy NyanPass text format](https://nyanpass.pages.dev/reference/forward_rule/). Current rules accept three-field JSON Lines or arrays. See the [examples and limits](import-examples.md).

1. Select the workspace, ingress settings and protocol for the entire file, then choose **Preview changes**. Preview writes nothing.
2. Review accepted and rejected rows and the warning about direct forwarding. **Every accepted rule forwards directly.** Relvo generates references from the selected format, protocol, listening port and ingress settings. The templates omit source IDs, bind addresses, protocol, status, policies, limits and tunnels. Stop if the original route requires those settings.
3. Choose the batch mode and acknowledge the direct forwarding settings. **Confirm import** submits all accepted rows, even those hidden by filters or pagination. Atomic mode rolls back the submitted batch on failure. Best effort keeps successful writes. Check the results and verify the route list before retrying an unconfirmed submission.

### 6.4 Check a route before saving

Use the route wizard to check a draft. The panel checks permissions, the path, target, quota and port availability. It shows the tunnel hop count and limit, listener ports and the number of affected nodes. When editing, this count includes nodes being removed from the route. Only super administrators with permission to read nodes can expand the list of node IDs.

The check does not reserve ports, save rules or send updates to agents. Editing the draft clears the result. The panel checks again on save in case another user has claimed the port or edited the rule. If the revision conflicts, reload the route and review your changes.

API clients can send the create body to `POST /api/v1/routes/preview` or the update body to `POST /api/v1/routes/{id}/preview`. For edits, pass the route's current `config_revision` as `expected_config_revision`.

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

- **Agent upgrades** must be installed separately on each node from a verified archive. A panel upgrade does not replace installed Agents.
- **Before a panel upgrade**, retain a recoverable database, configuration, key directory and previous executable. Verify the new archives as in Section 3.1. Stop the service and check the shutdown logs for billing errors before running the installer in Section 3.2 to refresh the panel and bundled Agent downloads. If updating manually, replace the Agents and sidecars in `pkg_cache_dir` as well. Check `relvo-panel service status`, inspect logs and confirm that nodes reconnect. Upgrade installed Agents separately.
- **Billing and rollback** require a clean shutdown. The panel stops accepting new billing batches and waits for accepted writes. If a timeout or write failure is reported, reconcile the database and replay records before switching. For schema changes follow the release instructions to restore matching data and keys on rollback.

### 8.1 Importing an offline copy

The Community panel uses SQLite. Before switching, retain the original database, configuration and matching keys. Prepare an offline copy with the source release tooling. Compare row counts and digests for each table and confirm there is no pending restore. Never run multiple panels with one identity.

Rules that depend on unavailable extensions remain in `suspended_extension`. Renewals and traffic resets preserve that state. An administrator can explicitly resume them in an environment that supports the original extensions after reviewing each rule. Check the ingress and egress against the [forwarding guide](forwarding-guide.md), then verify forwarding and billing.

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
- **Backup size limit**: one encrypted archive supports a plaintext container up to 256 MiB (including the SQLite database, manifest and CA material). The RVBK1 format is unchanged; old archives remain subject to database migration-version checks. Export avoids multiple full database copies in memory. Restore uses base64 JSON; allow sufficient panel and browser memory, temporary and disk space for large archives, and adjust the reverse proxy upload limit accordingly. The independent Telegram Bot API document limit still applies; use local downloads, S3 or WebDAV for large archives.
- **Backup archive preflight**: checks only the archive contents, not whether the destination can stage or activate the restore. On Linux, the panel server uses a one-time wrapping key in a separate temporary area and does not read or create the destination CA master key. Use the system temporary area (such as `/tmp`) or set a dedicated `TMPDIR` managed by the panel service. The temporary directory must be writable by the panel process. Do not point the temporary path at the destination key directory, the persistent staging directory, or any of their subdirectories or aliases. After canonicalization, the temporary directory and every ancestor must be owned by root or the panel process's effective UID (read from `/proc/self/status`); group- or world-writable directories must have the sticky bit. If the server cannot verify these requirements, it rejects preflight rather than falling back to persistent storage. Preflight creates a private `0700` directory and a `0600` SQLite snapshot. It attempts to clean up its own temporary files on completion, error, or cancellation; cleanup is not guaranteed after `SIGKILL`. On non-Linux systems, preflight may create the destination CA master key or adjust its permissions, prepare the staging directory, and remove old temporary files there.
- **Download checks** for mirrors and offline archives are in Sections 3.1–3.2. Section 3.4 covers raw binaries in the panel cache.

## 11. Limitations

- **Download source**. SHA-256 verifies files against the manifest. If someone replaces both the manifest and the files, that check alone cannot detect the change. Obtain the installer and checksums from a trusted source.
- During **agent enrollment**, the panel issues certificates using `ed25519_pubkey` and leaves `csr_pem` unparsed.
- **Automatic HTTPS**. Set `enabled` under `[acme]`. HTTP-01 uses a dedicated listener reachable on public TCP 80. TLS-ALPN-01 shares the HTTPS listener by default and requires forwarding the validation handshake from public TCP 443. Renewal follows the actual leaf validity. Existing TLS streams stay open. If issuance fails, the previous valid certificate continues serving until expiry, when new handshakes fail closed. See [panel HTTPS](panel-https.md) for manual certificates and reverse proxies.
- **Backup restore**:
  - **Staging**: Use the same destination key directory and its CA master key for staging and activation. The persistent staging directory `<secret_dir>/backup-staging` and the directory containing the live SQLite file must share a filesystem that supports hard links between the directories, atomic rename, and `fsync` for files and directories. The preflight temporary area need not be on that same filesystem. Staging verifies the archive again and writes the restore files and the pending marker `pending-restore.json` without replacing the live database.
  - **Activation**: The panel attempts activation on its next startup, before opening the live database. Before that startup, make sure the previous panel process and all other database writers have stopped. Do not run multiple panel instances or downgrade while activation is pending.
  - **Troubleshooting**: Even after successful preflight and staging, activation can fail if it cannot create the required hard link, for example across filesystems. In that case, the panel refuses to start and retains the pending marker. Keep all existing restore and rollback files and relevant logs; do not delete the marker.
  - **Nodes still offline after activation.** A new `cluster_epoch` forces a full sync after authentication. Certificates first issued or renewed after the backup are absent from the restored issuance records. The panel rejects them even while they are valid. Check the control address, clock, certificate lifetime, serial, issuance records and revocations. Offline status and retry logs alone cannot identify the cause.
  - **Reauthorize an existing node.** Isolate the old panel and business traffic, stop affected Agents and preserve each complete state directory separately. Reconcile revocations, permissions, rules and usage since the backup. Restoring an older backup does not replay already acknowledged traffic. If records are incomplete, pause the cutover and seek a newer trusted recovery point. Once continued access is authorized, an administrator must revoke each retired serial for the original node UUID, including post-backup renewals. Use `POST /api/v1/nodes/{id}/cert-revoke` with a session and CSRF token. Supply `serial_hex` from verified certificate records in the request body.
  - **Preserve usage sequence numbers.** Generate a fresh single-use enrollment token for the same UUID. Keep the verified panel public key and configuration. As the Agent service account, run the `enroll --token-stdin` command in section 3 with a new empty state directory. Leave the service stopped. Verify both copies of `node_id.txt` match that UUID and reconcile the journal with the ledger. Copy that node’s `traffic.wal` unchanged, preserving ownership and permissions. Never overwrite a journal, transfer it between nodes or reuse old certificates or snapshots. Start the Agent. Verify the new revocation list, rule sync, outstanding usage and forwarding before reopening traffic.
- **Off-site backups** accept intervals of 60 to 604,800 seconds and retention counts of 1 to 100. The configuration API reports whether a passphrase is set in `has_backup_passphrase`. Before scheduling backups to Telegram, S3 or WebDAV, send a manual backup, confirm delivery and verify that the archive can be restored.
- **Recovery on a fresh installation** encrypts the archived signing identity, CA material and scheduled backup credentials with the destination's master key. Restrict agent connections and outbound access until you have checked revocations, the schedule and all configured receivers. A schedule set to run on startup can send a backup immediately. Keep the passphrase separate from the archive.
- **Database transfer** is described in Section 8.1. If the validation report returns `requires_offline_import=true`, follow the deployment guide to import the archive into an empty database offline.

## 12. Documentation

- [Panel domains and HTTPS](panel-https.md) · [Release verification](../deploy/RELEASING.md) · [Deployment and rollback](../deploy/UPGRADING.md)
- [Forwarding rules](forwarding-guide.md) · [Workspace tunnel templates](tunnel-templates.md) · [Import examples](import-examples.md)
- [Node and route diagnostics](diagnostics.md) · [Protocol specification](protocol.md) · [Capacity limits](scale-limits.md)
- [Deploy installer](../deploy/install.sh) · [Sysctl tuning](../deploy/sysctl-tuning.sh) · [Uninstaller](../deploy/uninstall.sh)

## 13. License and contributions

The Community edition is licensed under **GNU AGPL-3.0-only**. See [LICENSE](../LICENSE). Please read the [contribution terms](../CLA.md) before submitting a contribution.
