# Relvo 技术参考

Relvo 是纯 Rust 的 Linux 转发系统，包含面板 `relvo-panel`、节点程序 `relvo-agent` 和可独立运行的命令行工具 `relvo`。各程序均为静态 linux-musl 可执行文件，可直接运行在宿主机上。

[社区版使用教程](https://relvo.boot.im/docs/community/) · [English reference](reference_en.md) · [许可证 AGPL-3.0-only](../LICENSE) · [贡献者协议](../CLA.md)

## 1. 特性

- **转发数据面**支持 TCP/UDP、静态多跳（最多 3 跳）与 `via_endpoint`。本地 TLS 或 WSS 隧道支持 TCP。共享 UDP 隧道须满足[协议要求](protocol.md)并由沿途所有节点支持。混合 TCP/UDP 规则仅支持直连。目标域名只在最后一跳解析，出口连接前检查地址和端口，首包 Peek 不解密 TLS。
- **反向连接**适合内网出口无法接受入站连接的场景。选定公网入口组，固定一台已登记公网 TLS 隧道地址的入口节点。由同一面板下另一台已入网的内网出口主动回连，无需在出口开启隧道监听。仅支持单跳 TLS、按端口匹配、单个 TCP 或 UDP 目标，出口仍会检查目标地址和端口。
- 不同入口节点可以**复用同一端口**。同一工作区也可在同一入口 IP 和端口按不同的精确 TLS SNI 域名分流，每条规则须为单目标 TCP 直连并关闭入站 PROXY。可**分别限制上下行速率**。选择优雅排空时，节点同步后会将首次设置、调整和解除限速应用到已有 TCP 连接。详见[转发指南](forwarding-guide.md)。
- **面板控制面**：登录防爆破限流、Secret Base Path（根路径伪装）、双轨计费与真实网卡流量口径熔断、节点/规则/会话管理、实时事件推送。
- **节点注册**使用有效期最长 15 分钟的一次性入网令牌和 mTLS 证书。断网后，Agent 按本地签名快照继续转发，恢复连接后压缩补报 WAL。节点不提供远程 Shell。
- **加密备份（服务层）**：SQLite 热备含 CA 私钥重加密封装，支持 Telegram / S3（含 R2）/ WebDAV 定时推送；恢复校验 CA 可解密并递增 `cluster_epoch` 触发重新同步。
- **配置迁移**支持预览 realm TOML、gost v3 YAML（`services[]` 子集）、通用 JSON/CSV 和[直连规则模板](import-examples.md)。第 6.3 节介绍文本格式。
- **原生服务管理**支持 systemd、OpenRC 和 procd。三个二进制均提供 `service install/uninstall/status/logs/restart`。独立 CLI 的注册步骤见第 4 节。
- **节点安装**。面板发行包内含 AMD64 和 ARM64 的 Agent。管理员在节点上执行安装命令，按终端提示粘贴单独复制的令牌。安装程序会下载对应架构的程序、完成注册并启动服务。

## 2. 架构

```mermaid
flowchart LR
    U[用户客户端] --> E[入口节点 relvo-agent]
    E --> R[中继节点 relvo-agent]
    R --> X[出口节点 relvo-agent]
    X --> T[目标服务]
    A[管理员浏览器] -->|HTTPS| W[网页域名 · 可使用 CDN]
    N[新节点] -->|下载安装包与注册| W
    W --> P[relvo-panel]
    P --> C[本机 Agent 安装包]
    E -->|直连 WSS / mTLS| P
    R -->|直连 WSS / mTLS| P
    X -->|直连 WSS / mTLS| P
    S[独立 CLI relvo] --> T
```

- 网页、下载和首次注册使用 `panel_domain` 的 HTTPS 地址。管理员在网页中另行设置 Agent 直连地址。已注册节点通过该地址上报心跳和流量、接收规则并续期节点证书。控制连接绕开网页 CDN。
- Agent 断网时可按本地签名快照和离线策略继续转发。重连后按 WAL 原序号补报并等待完整回执。离线期间只合并不会改变计费结果的未发送记录，详见[流量上报与恢复](protocol.md#流量采样和离线补报)。
- Agent 通过 `NodeMetrics.active_tcp_conns` 上报活跃 TCP 连接数，通过 `NodeMetrics.active_udp_sessions` 上报活跃 UDP 入口会话数。UDP 直连和隧道会话在排空期间仍计入，计费批次写入不会清零会话数。

## 3. 快速开始

### 3.1 下载与校验

从 [Relvo v0.1.0 发布页](https://github.com/BlueGrassN/Relvo/releases/tag/v0.1.0) 下载[安装脚本](https://github.com/BlueGrassN/Relvo/releases/download/v0.1.0/install.sh)、面板主机对应架构的发行包及同批次的 `SHA256SUMS.txt`。每个面板包都包含两种架构的 Agent。安装器会逐一核对所选文件的 SHA-256 摘要。

| 二进制 | 用途 | tarball |
| :--- | :--- | :--- |
| `relvo-panel` | 面板程序及 AMD64、ARM64 节点下载包 | `relvo-panel-linux-<arch>.tar.gz` |
| `relvo-agent` | 单独交付的节点程序 | `relvo-agent-linux-<arch>.tar.gz` |
| `relvo` | 独立 CLI 数据面（单机转发） | `relvo-linux-<arch>.tar.gz` |

如果已下载全部六个包，在下载目录执行以下命令。任何一项校验失败都应停止安装。

```bash
sha256sum -c SHA256SUMS.txt
```

### 3.2 安装面板主机

在下载了 `install.sh` 的目录下执行。若使用源码树中的[安装脚本](../deploy/install.sh)，将命令中的 `install.sh` 换为 `deploy/install.sh`。

```bash
release=https://github.com/BlueGrassN/Relvo/releases/download/v0.1.0
sh install.sh --dry-run --component panel --mirror "$release"
sh install.sh --component panel --mirror "$release"
```

安装面板可选择以下任一来源。

- `--mirror URL` 指向可信的 HTTPS 发布目录，内含压缩包和 `SHA256SUMS.txt`。仅限本机回环测试使用 HTTP。
- `--offline DIR` 指向相同布局的本地目录。

脚本验证面板包、两种架构的 Agent 及各自的 SHA-256 摘要，将节点程序和同名 `.sha256` 文件部署到面板工作目录下的 `pkg-cache/`。如果自定义了 `pkg_cache_dir`，请在每次安装或升级后把这四个文件同步到自定义目录。手工从源码部署时请参阅[发布指南](../deploy/RELEASING.md)。

首次安装会在配置缺失时创建 `/etc/relvo/relvo-panel.toml`。空 TOML 使用内置默认值。安装脚本会保留已有配置。修改 TOML 后需重启服务。服务注册与可选 `--sysctl` 见第 7 节。

### 3.3 首次启动初始化

**默认安装（推荐）**：第 3.2 节的安装方式会注册并自动启动面板服务。面板首次在空数据库中创建管理员时会生成随机密码，只在当次启动日志中显示一次，没有固定默认密码。请在面板主机的受限终端用 `/usr/local/bin/relvo-panel service logs` 查看 `FIRST-RUN ADMIN CREATED` 对应的记录。systemd 使用面板服务的 journal，OpenRC 使用 `/var/log/relvo-panel.log`，OpenWrt procd 使用本机系统日志。用 `admin_email` 配置的邮箱和该密码登录，首次登录后立即修改密码。不要在命令中回显口令，也不要分享或转发含口令的日志。重启已初始化的面板不会再次打印密码。

**手工 Init Token（只用于尚未初始化的数据库）**：如果希望自己指定初始口令，请在服务自动启动之前完成手工引导。使用服务实际的 TOML、同一数据库和专用工作目录（默认 `/var/lib/relvo/relvo-panel/`），确保面板服务没有同时运行。相对路径的 `database_path`、`secret_dir` 和 `pkg_cache_dir` 均以工作目录为准；可在 TOML 中写绝对路径避免混淆，配置字段见第 6 节。

提前准备仅服务身份可读的 `0600` 文件，写入至少 32 个 ASCII 字符的随机口令。从该工作目录以服务的运行身份执行以下命令（systemd/OpenRC 默认为 `relvo-panel`；OpenWrt procd 沿用其服务身份）：

```bash
/usr/local/bin/relvo-panel --config /etc/relvo/relvo-panel.toml serve --init-token-file /etc/relvo/init-token.txt
```

文件内容就是初始登录密码，不放入命令行，也不会被打印。首次登录后立即修改。若数据库已存在用户，手工引导不会重置密码；不要另建数据库来重复引导。手工引导完成后，先退出前台进程，再由服务管理器启动面板。

面板可以用手工证书或内置 ACME 终止 TLS，也可置于由反向代理终止 TLS 的回环后端。启用内置 ACME 后，自动续签成功会热更新新握手所用的证书，无需为续签重启面板。配置及端口要求见[面板域名与 HTTPS](panel-https.md)。

### 3.4 节点注册（Enroll）

1. **确认网页 HTTPS 地址。** 本机反向代理终止 TLS 时设置 `tls_termination = "external"`，面板仅监听回环地址。`public_base_url` 必须匹配 `panel_domain` 和 `secret_base_path`。例如 `https://panel.example/hidden` 对应 `panel.example` 和 `/hidden`。
2. **在“系统设置”中保存 Agent 连接设置。** 确认面板服务器的公网 IP，或填写节点能直接访问的 IPv4、IPv6 或独立域名。默认通信端口为 TCP `9443`，必须与网页端口不同。关闭该域名的 CDN 代理，放行节点到此端口的连接。配置检查只能验证本机监听和证书等条件，请另行从节点确认连通性。
3. **创建节点并复制安装命令。** 在全新节点的受信任 root 终端执行命令。等终端提示输入令牌时，回到面板点击「复制令牌」，粘贴到终端并按回车。程序从 `/dev/tty` 读取令牌，输入时不会回显。令牌最长有效 15 分钟，下载不会消耗令牌。注册成功或重新生成令牌后，原令牌失效。**安装命令仍含面板私有路径，请勿分享命令或令牌。**
4. **确认节点上线。** 安装脚本通过网页 HTTPS 下载对应架构的程序，校验脚本、二进制摘要和 CPU 架构，完成注册后启动服务。Agent 将面板返回的控制地址、集群 CA 和节点证书保存在本机，使用双向 TLS 直连控制端口。无需向 Linux 全局证书库导入内部 CA。面板收到已认证的控制连接后才显示在线。

#### 网页与 Agent 地址

| 用途 | 示例地址 | TLS |
| --- | --- | --- |
| 网页、脚本、程序下载与注册 | `https://panel.example/hidden` | 节点系统信任的网页证书，可经过 CDN |
| 控制连接 | `wss://203.0.113.10:9443/hidden/agent-ws` | 集群内部 CA，直连或 TCP 透传 |

使用 CDN 时，允许在入口路径下访问 `GET /install.sh`、`GET /install/*`、`POST /enroll`，转发认证头和注册请求体，禁用这些接口的缓存与浏览器验证挑战。请把终止 HTTPS 的 CDN 视作受信任的服务方，避免记录认证头和临时凭据。安装命令只向指定 HTTPS 源发送凭据，不跟随跨站重定向。

更改控制地址前，请先在防火墙和安全组中放行新端口。面板会通知在线节点切换地址。对离线节点或手工指定了 `agent_endpoints` 的节点，请检查实际连接地址。必要时在 `/etc/relvo/agent.toml` 顶层设置以下覆盖项，替换为实际地址、端口和路径后重启 Agent。保留 `[enroll].base_url`、面板验证公钥和节点身份。手工覆盖优先于注册保存的地址。

```toml
agent_endpoints = ["wss://agent.example:9443/hidden/agent-ws"]
```

#### 预检与重试

要预检下载和校验流程，在目标终端执行 `export RELVO_INSTALL_VERIFY_ONLY=1` 后粘贴安装命令。预检不执行下载的 Agent，不安装服务，也不消耗入网令牌。正式安装前执行 `unset RELVO_INSTALL_VERIFY_ONLY`。

使用本地已审阅的安装脚本时，可通过密钥管理器提供 `RELVO_INSTALL_TOKEN`，也可通过 `--token-stdin` 传入令牌。

```bash
sh deploy/install.sh --component agent --panel https://panel.example/hidden --enroll --verify-only
```

如果首次注册失败，请先核对网页 HTTPS、入口路径、令牌有效期及文件权限。安装脚本保留现有配置和身份，不会覆盖它们。切勿删除已有身份或使用中的 `.enrolling` 锁。确认没有正在注册的进程，也没有已写入或部分写入的身份后，可在 Bash root 终端重试，按提示粘贴有效的入网令牌。OpenWrt procd 使用 root 直接运行注册命令，无需 `su`。
```bash
read -rsp 'Enroll token: ' t; printf '\n'
printf '%s\n' "$t" | su -s /bin/sh -c '/usr/local/bin/relvo-agent enroll --config /etc/relvo/agent.toml --token-stdin' relvo-agent
rc=$?; unset t; [ "$rc" -eq 0 ] && /usr/local/bin/relvo-agent service install
```

## 4. 独立 CLI 模式

不需要面板时，`relvo` 可单机运行转发规则（`--config` 为必填，`--low-memory` 启用强制低内存档）：

```bash
/usr/local/bin/relvo --config /etc/relvo/rules.toml
/usr/local/bin/relvo --config /etc/relvo/rules.toml --low-memory
```

使用私有 TLS 或 WSS 时，在 `[trust.private]` 中明确填写 `wss_path`。若监听路径是根路径，填写 `wss_path = "/"`。该表的 `crl` 指向签名的证书吊销列表文件，文件内必须包含 `next_update`（Unix 秒）。独立 CLI 仍可在 `[trust]` 下设置 `raw = true` 启用明文传输。受面板管理的 Agent 只接受带签名角色的隧道。

独立 CLI 可交给本机的 systemd、OpenRC 或 procd 托管。`deploy/install.sh --component cli` 只安装二进制。先准备好 `/etc/relvo/rules.toml`，确保服务账号能读取配置及其引用的文件。使用 systemd 或 OpenRC 时使用 `relvo:relvo` 账号，缺少 `useradd` 的主机应提前创建该系统账号和组。procd 按系统惯例以 root 运行。

```bash
relvo service install
relvo service status
relvo service logs
relvo service restart
relvo service uninstall
```

安装、重启和卸载需 root 权限。安装会检查规则文件格式，将当前二进制安装到 `/usr/local/bin/relvo`，并启用服务。运行时仍按前台模式校验规则并尝试绑定端口。systemd 和 OpenRC 使用 `/var/lib/relvo/relvo` 作为独立服务的工作目录。OpenWrt 上的 `/var` 常指向临时目录，procd 因此使用可跨重启保留的 `/etc/relvo/relvo`。

普通卸载只移除服务，保留程序、配置和状态。指定 `relvo service uninstall --purge` 会额外删除该二进制、`/etc/relvo/rules.toml` 和当前服务管理器对应的独立工作目录，请先备份。若已有同名自定义服务，先人工确认其归属，CLI 会拒绝覆盖或删除不匹配的单元。

规则与配置见[协议文档](protocol.md)和第 6 节。请按[容量边界](scale-limits.md)核对规则文件大小及进程的文件描述符限制。

## 5. 从源码构建

在 Linux 上准备 Rust 工具链、对应的 musl 目标、`zig`、`cargo-zigbuild`、Node.js 和 npm。面板内嵌前端资源，需要先构建 Web。以下示例适用于 x86_64。构建 arm64 二进制时请将目标改为 `aarch64-unknown-linux-musl`。

常规构建、安装和手动更新无需发布密钥。若需启用面板下发的远程升级任务，在编译面板和 Agent 前将 `RELVO_RELEASE_PUBKEY` 设为同一个可信的 Ed25519 任务验证公钥（64 位十六进制字符串）。该值仅在编译时生效。

```bash
cd web && npm ci --no-audit --no-fund && npm run build && cd ..
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-cli --bin relvo --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-agent --bin relvo-agent --features mimalloc
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p relvo-panel --bin relvo-panel --features mimalloc
```

若直接运行自行编译的面板，请为需要的节点架构准备下载文件。下例在面板工作目录下创建默认缓存，假设当前目录为源码根目录、两个架构的 Agent 均已编译。请将路径替换为实际工作目录，并确保面板服务账号有读取权限。已签名的发行包会在安装时自动完成此步骤。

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

## 6. 配置

- 面板 TOML（`--config FILE`，未知字段拒绝）：`listen`（默认 `127.0.0.1:8080`，回环起步）、`secret_base_path`、`database_path`、`panel_domain`、`admin_email`、`secret_dir`（CA 主密钥目录）、`pkg_cache_dir`、`pkg_upstream_url`（设置后须配置 `pkg_upstream_sha256` 摘要）、`public_base_url`、`tls_termination`、`tls_cert_path`/`tls_key_path`（必须成对）、`log_filter`、`acme`（见第 11 节限制）。
- Agent/CLI 配置：端点、SPKI pin、enroll 源站、身份/状态路径、控制面代理等，字段与校验规则见 [协议文档](protocol.md) 与源码模块头注释（`crates/relvo-agent/src/config.rs`、`crates/relvo-panel/src/config.rs`）。
- 二进制位于 `/usr/local/bin`。面板和 Agent 服务分别使用 `/etc/relvo/relvo-panel.toml` 和 `/etc/relvo/agent.toml`，systemd 和 OpenRC 的工作目录分别为 `/var/lib/relvo/relvo-panel` 和 `/var/lib/relvo/relvo-agent`。独立 CLI 的工作目录见第 4 节。 OpenWrt procd 使用 `/etc/relvo/relvo-panel` 和 `/etc/relvo/relvo-agent`。服务隔离和持久存储要求见[部署与回滚指南](../deploy/UPGRADING.md)。
- 密钥类文件（CA 主密钥、节点私钥、TLS 私钥、init-token）必须 `0600`（经服务读取的 init-token 文件在 systemd 和 OpenRC 上须归 `relvo-panel:relvo-panel` 所有）；备份口令只在备份流程内输入，永不写入脚本或配置示例。

### 6.1 配额与节点日志

- 节点默认每 10 秒上报流量，每秒检查累计计数是否达到 500 MiB。面板确认入账后，符合条件的规则可在 5 秒或累计 32 MiB 载荷后提前上报。接近规则或共享套餐上限时，接下来 30 秒内有新增载荷就可按秒上报。按方向取大或拆批会影响取整的计费方式保留原节奏。详见[上报条件](protocol.md#接近流量额度时的上报)。
- 首次上报前的突发流量、多节点并发、离线补报和规则同步延迟都可能导致超额。优雅排空允许已有连接继续传输。硬切断仅适用于纯 TCP。当前不支持超限后降速或配额策略共享带宽，请在规则上设置速率。
- 管理员可在「转发规则」中创建或编辑配额策略，删除未被引用的策略。编辑共享策略会影响所有引用它的发放记录。在工作区中可新建发放、调整已用字节数、延期、重置已用量或移除发放。输入正数会增加已用量，发放总额保持不变。
- 重置或移除前请核对工作区与发放记录。移除会同时取消剩余配额。**如果这是最后一条发放记录，工作区的配额策略将不再生效。各条转发规则自身的限制仍然有效。** 如果剩下的发放记录均已过期，面板会拒绝创建或更新转发规则。
- 管理员可分别翻阅策略和发放列表，每页各 10 条。新建发放时，策略选择器每页 50 条。每次移除都会显示上述提示，请先核对发放总条数。接口不支持条件写入，请避免多人同时编辑同一项。
- 在用户视图的「配额与计量」中，发放记录与策略分别翻页，每页各 20 条。第 201 条在第 11 页。刷新后若当前页已不存在，列表会回到新的末页。读取失败时可点「重新加载」。
- 具有 `diag:run` 权限的管理员可在「节点集群」打开「节点日志」，选择最低级别、时间范围和条数，点击「读取日志」。每次最多获取节点内存中保留的 512 条，最新在前。时间范围按浏览器设备时钟计算。点击「刷新日志」重新读取，关闭窗口会取消未完成的请求并清除本次快照。

### 6.2 SMTP 告警

在「账户安全」启用 SMTP，填写中继主机、端口、一个发件地址和一个收件地址。请选择允许面板源地址提交邮件的公网中继，当前没有 SMTP AUTH 登录。端口 `465` 使用隐式 TLS，其他允许的端口（如 `587`）必须支持 STARTTLS。端口 `25`、回环和私网地址均被拒绝。证书须匹配配置的主机名。

配额告警、节点熔断和规则恢复等事件会读取最新设置。DNS 解析至中继确认共用 5 秒时限。失败时查看面板日志，提交结果不明确时不会自动重发。中继确认接收后仍需核对实际收件情况。

### 6.3 导入直连规则

在面板 Secret Base Path 下打开「配置迁移」（`/import`），手动选择文本格式。可下载示例，也可自行准备 UTF-8 编码的 `.txt` 文件。每行一条规则，预览上限为 1 MiB、2,048 行。每条规则只能有一个目标，监听端口与目标端口均须固定。自动分配端口、多目标和目标端口 25 均会被拒绝。

- **Flux / FLVX 剪贴板文本**按 `目标主机:目标端口|名称|监听端口` 填写，例如 `example.org:443|web|18080`。
- **NyanPass 旧版文本**沿用旧版批量输入格式 `名称#监听端口#目标主机#目标端口`，例如 `web#18080#example.org#443`。

1. 为整个文件选择工作区、入口和协议，点击「解析预览」。预览不会写入数据。
2. 核对通过和拒绝的行，阅读关于直连的提示。**所有通过的规则都将直连目标。** Relvo 会根据格式、协议、监听端口和入口设置生成外部引用。模板不保留原始 ID、绑定地址、协议、启用状态、策略、限额和隧道信息。若原规则依赖这些设置，请停止导入。
3. 选择批量写入模式并勾选直连确认框。「执行导入」会提交预览通过的全部规则，包括筛选后隐藏的行和其他页的行。原子模式遇到写入失败会回滚整个提交批次，尽力而为模式保留成功项。请核对回执。若结果未确认，重试前先检查规则列表。

## 7. 部署变体与可选 sysctl 调优

面板与 Agent 由 `deploy/install.sh` 调用各自的 `service install` 注册。安装前会检查程序是否支持该命令。独立 CLI 需要手工运行 `relvo service install`。

| Init | 运行身份 | 工作目录和运行设置 |
| :--- | :--- | :--- |
| systemd | 面板为 `relvo-panel`，Agent 为 `relvo-agent` | `/var/lib/relvo/<服务名>`，同路径的 `ReadWritePaths`，`ProtectSystem=strict`、`ProtectHome=yes`、`NoNewPrivileges=yes`、`LimitNOFILE=1048576` 和 `CAP_NET_BIND_SERVICE` |
| OpenRC | 面板为 `relvo-panel`，Agent 为 `relvo-agent` | `/var/lib/relvo/<服务名>`，日志写入 `/var/log/<服务名>.log` |
| OpenWrt procd | root | `/etc/relvo/<服务名>`，日志走 syslog |

systemd 和 OpenRC 上的 `/var/lib/relvo` 属于 root，各服务仅拥有自己的工作目录（`0700`）。请确保配置、证书及自定义路径可由对应服务账号读取。

可选大并发 sysctl（仅 `--sysctl` 或手动运行才生效，默认不启用）：

```bash
sh deploy/sysctl-tuning.sh apply --dry-run   # 预览 drop-in 内容
sh deploy/sysctl-tuning.sh apply             # 写 /etc/sysctl.d/99-relvo.conf 并应用（root）
sh deploy/sysctl-tuning.sh remove            # 删除 drop-in（运行内核需重启生效，见脚本头注释）
```

值（`fs.file-max`、accept/backlog、临时端口范围）为大并发主机的起点值，见脚本内逐项注释；小内存主机请下调。

## 8. 升级与回滚

请先阅读[部署与回滚指南](../deploy/UPGRADING.md)，核对备份范围和验证步骤。面板、网页、Agent 和配套 CLI 应来自同一次构建。

- **Agent 升级**可在核对安装包后手动进行。面板下发的远程升级任务需要单独的签名授权。未按第 5 节配置任务公钥时，Agent 会拒绝远程升级任务。使用前请验证任务下发、自检和看门狗回滚。
- **面板升级**前保留可恢复的数据库、配置、密钥目录与旧二进制。按第 3.1 节验证新包。停止服务，确认退出日志中没有计费写入失败，再按第 3.2 节更新面板程序和两种架构的 Agent 下载包。手工替换二进制时需同时更新 `pkg_cache_dir` 中的节点安装包及校验文件。查看 `relvo-panel service status` 与日志，确认节点重连。已安装的节点程序需单独升级。
- **计费与回滚**需要先确认服务正常退出。社区版和 Pro 面板退出时都会停止接收新批次，等待已接收批次完成写入。若超时或写入失败，请核对数据库和补报记录再切换。若数据库结构有变更，回滚时还需按发行说明恢复匹配的数据和密钥。

### 8.1 从 Pro 降级到社区版

社区版面板使用 SQLite。Pro 的 `relvo-db-transfer` 支持 SQLite 与 PostgreSQL 双向迁移。**普通迁移保留规则状态**。先停止写入并保留源库和密钥目录。将 PostgreSQL 数据迁至全新的 SQLite 文件，逐表核对行数和哈希。若源库已经是 SQLite，请准备一致的离线副本。

确认没有待激活的备份恢复任务。在启动社区版之前，仅对现有的停写副本执行以下命令，将示例路径替换为副本路径。

```bash
relvo-db-transfer prepare-community sqlite:///srv/relvo/restore/panel.sqlite
```

该命令会将使用 QUIC、Striped Mux 或四至七跳路径等功能的活动规则和可自动恢复的超额规则标为 `suspended_pro`。**降级工具仍会暂停所有活动反向规则**，包括当前社区版支持的单跳 TLS 回连。切换后请按[转发指南](forwarding-guide.md)核对入口与出口，再手动恢复符合条件的规则。单目标 TCP 直连的精确 SNI 规则可继续使用，请同步更新 Agent。

无法判定的活动路径会使事务回滚。重复执行不会重复计数。请核对暂停数量、密钥目录、计费和实际转发。该命令不会切换服务，也不会在重新升级后自动启用规则。

## 9. 卸载

执行 `--purge` 前，请先将数据库、配置、CA 材料及节点身份备份到清理范围以外的位置。用 `--dry-run --purge` 预览所选路径。

```bash
sh deploy/uninstall.sh --dry-run                 # 先看计划
sh deploy/uninstall.sh                           # 停服务+删 unit+删二进制，保留配置/状态
RELVO_CONFIRM_PURGE=purge-data sh deploy/uninstall.sh --purge   # 删除所选服务的数据（不可逆）
```

默认卸载全部组件，保留各服务的系统账号。可用 `--component cli` 只卸载独立 CLI。若曾启用系统调优，可加 `--sysctl` 删除调优文件，重启后生效。

- 卸载**独立 CLI** 会移除二进制。若存在 CLI 服务单元，脚本会先调用服务卸载命令。只有在这种情况下，脚本的 `--purge` 才会同时删除第 4 节所列的规则文件和工作目录。
- 对选中的**面板或 Agent** 服务，`--purge` 只删除当前服务管理器使用的默认工作目录。systemd 和 OpenRC 使用 `/var/lib/relvo/<服务名>`，OpenWrt procd 使用 `/etc/relvo/<服务名>`。卸载面板时还会删除 `/etc/relvo/relvo-panel.toml`。同名前缀的其他文件和自定义数据目录均保留。
- **重新注册前**，请保留并检查 Agent 实际使用的配置文件 `/etc/relvo/agent.toml` 和其中指定的身份路径。即使 `--purge` 删除了默认身份目录，该配置文件仍然保留。只要此文件或已有的 Agent 状态仍在，安装脚本就会拒绝执行全新注册（`--enroll`）。重试前请参阅第 3.4 节。

## 10. 安全模型

- **身份验证**。Agent 在本地生成密钥，首次通过网页 HTTPS 注册，获取节点证书及集群 CA。控制连接使用独立的 WSS 端口，要求双向 TLS 和带时间窗的签名挑战验证。
- **访问控制**。Secret Base Path 之外的请求返回 404。安装包缓存不会向未经授权的请求返回数据封装。入网令牌只存哈希，单次使用，最长有效 15 分钟。
- **出口安全**：仅最后一跳解析目标域名，连接前做 SSRF 私网/元数据地址与端口 25 拦截；Proxy Protocol 校验可信代理 CIDR；Peek 不终止/不解密 TLS。
- **最小权限**：Agent 无远程 Shell；服务使用各自的非 root 账号（procd 例外见第 7 节）；签名载荷带域分离与 `cluster_epoch`/时间戳/TTL 约束。
- **机密处理**。安装命令含面板私有路径，入网令牌需单独复制。请在受信任的终端操作，等 `/dev/tty` 提示时再粘贴令牌。不要把命令、令牌、私钥或备份口令写入日志或工单。密钥文件权限为 `0600`。
- **备份口令**：手动导出、恢复预检、暂存及设置新的计划备份口令均要求 12–1024 个 UTF-8 字节，按原样输入计，不裁剪空白，不按字符数计。预检和暂存请使用导出该归档时的口令。计划备份口令字段留空（空字符串）、在 API 中省略或传 `null`，均保留原设置。此前未设口令则仍未设置，定时备份不会运行，立即推送也须先设置备份口令。归档口令与 Telegram/S3/WebDAV 的目的地凭据是分开的。
- **备份归档预检**：只校验归档内容，不检查目标能否暂存或激活。Linux 面板服务端在独立临时区使用一次性包装密钥，不读取或创建目标 CA 主密钥。请使用系统临时区（如 `/tmp`），或为面板服务设置其自管的独立 `TMPDIR`。临时目录必须对面板进程可写；请勿把临时路径指向目标密钥目录、持久暂存目录、它们的子目录或别名。临时路径规范化后，该目录及每级祖先的属主须为 root 或面板进程的有效 UID（从 `/proc/self/status` 读取）；组或其他用户可写的目录须带 sticky bit。无法确认则拒绝预检，不回退到持久目录。预检创建独占的 `0700` 目录和 `0600` SQLite 快照，在正常结束、出错或取消时尝试清理本次临时文件；`SIGKILL` 后不保证清理。在非 Linux 系统上，预检可能创建目标 CA 主密钥或调整其权限、准备暂存目录并清理其中的旧临时文件。
- **下载校验**请按第 3.1–3.2 节验证镜像或离线包。面板缓存的原始二进制另按第 3.4 节校验。

## 11. 使用限制

- **下载来源**应可信。SHA-256 用于核对文件与清单是否一致。若下载源同时替换了清单和文件，单靠摘要无法识别。通过第三方镜像分发时，建议从独立渠道核对摘要。
- **注册与分流限制**包括两项。面板按 `ed25519_pubkey` 签发节点证书，不解析 `csr_pem`。同一监听端口按连接选择多条规则的功能仍只有 `RouteMatcher` 接口。
- **ACME（仅 HTTP-01）**：使用独立监听端口自动签发，按实际证书有效期在后台续签。已建立的 TLS 连接不会因换证而重置；若 CA 不可用，旧证书在有效期内继续服务，到期后拒绝新 TLS 握手，不开放明文。Pro 的已批准业务域名可触发自动 HTTPS，Community 需显式启用。没有 TLS-ALPN-01 或 DNS-01；首签和续签都必须让公网 TCP 80 到达 challenge 监听端口。手工证书与反代配置见[面板域名与 HTTPS](panel-https.md)。
- **备份恢复**：
  - **暂存**：暂存和激活必须使用同一目标密钥目录及其 CA 主密钥。持久暂存目录 `<secret_dir>/backup-staging` 与在线 SQLite 数据库文件所在目录须位于同一文件系统，且支持跨目录硬链接、原子重命名及文件和目录的 `fsync`。预检临时区不必与在线数据库位于同一文件系统。暂存会再次校验归档、写入恢复文件和待恢复标记 `pending-restore.json`，不会替换在线数据库。
  - **激活**：面板在下次启动打开在线数据库前尝试激活。启动前须确认旧面板进程和其他数据库写入者都已停止。恢复待激活时，不要同时运行多个面板实例或降级。
  - **失败排查**：即使预检和暂存都成功，激活仍可能因目录分属不同文件系统等原因而无法建立硬链接。遇到这种失败，面板拒绝启动并保留待恢复标记。请保留所有现有恢复、回滚文件及相关日志，不要删除标记。
- **异地备份**。定时推送的间隔范围为 60 至 604800 秒，保留份数可设为 1 至 100。配置接口通过 `has_backup_passphrase` 返回口令设置状态。启用 Telegram、S3 或 WebDAV 定时推送前，请先手动推送一次，确认目标端收到归档且备份可恢复。
- **数据库迁移**见第 8.1 节。降级工具不会从备注或普通入口组推断动态中继组选择。

## 12. 文档

- [面板域名与 HTTPS](panel-https.md) · [发行包校验](../deploy/RELEASING.md) · [部署与回滚](../deploy/UPGRADING.md)
- [创建转发规则](forwarding-guide.md) · [工作区隧道模板](tunnel-templates.md) · [导入示例](import-examples.md)
- [协议规范](protocol.md) · [容量边界](scale-limits.md)
- [部署脚本](../deploy/install.sh) · [系统调优](../deploy/sysctl-tuning.sh) · [卸载脚本](../deploy/uninstall.sh)

## 13. 许可证与商业使用

Relvo 只有**社区版**和 **Pro 版**。社区版以 **GNU AGPL-3.0-only** 授权（见 [LICENSE](../LICENSE)），贡献方式见 [CLA.md](../CLA.md)。

**Pro 只有一种商业授权，包含全部 Pro 功能，不分档，不限制节点数量。** 订阅时长只决定授权有效期。管理员仍可为用户设置账号权限、套餐和配额。使用限制见第 11 节。

如需 AGPL 以外的商业授权，请联系发行方。
