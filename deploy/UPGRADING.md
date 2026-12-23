# 首次部署、联动验证与回滚

## 从 v0.2.1 升级到 v0.2.2（统一发行包）

本次仅改变发行结构，控制协议修订号和数据库结构不变。先停写并保存完整恢复点，下载与主机架构一致的统一压缩包及 SHA-256 清单。新版安装器仍使用原有面板、节点和独立转发服务及配置路径，为面板刷新同批双架构 Agent 缓存；自定义缓存目录也需同步。不要把统一宿主文件作为独立 Agent 签名升级载荷，须使用对应架构的原生 Agent。升级后逐个核对原身份、规则同步、下载、连接与实际流量。回滚时使用完整匹配的 v0.2.1 恢复点。

## Updating from v0.2.1 to v0.2.2 (unified release)

Only release packaging changes; control revision and database schema are unchanged. Stop writes and save a matching recovery point. Verify the host-architecture archive and checksum manifest. The installer retains the existing Panel, Agent and standalone service/configuration paths and refreshes the matching two-architecture Agent cache; update custom cache directories too. Use the native architecture-specific Agent, not the unified host, for signed Agent upgrades. Verify identity, synchronization, downloads, connections and live forwarding. Restore the matching v0.2.1 recovery point for rollback.

## 从 v0.2.0 升级到 v0.2.1

控制协议仍为修订号 5。本维护版本仅为告警持久化新增 `m0050_alert_outbox` 迁移；社区版面板启动时会先验证已有数据库确实是完整、精确的 v0.2.0 前驱结构，再在事务中应用这一个添加性迁移。缺失、损坏、未知或不匹配的迁移不会被自动修复。从 v0.1.0 切换仍按下文要求全新部署。

1. 暂停业务流量并停止面板及 Agent。保存同一恢复点的程序、SQLite 主库和 WAL、配置、证书、密钥、节点状态和计量日志；在独立环境验证恢复。
2. 核对同批 v0.2.1 的发行包及 SHA-256 清单。在保留上述数据和服务配置的情况下有计划地替换程序；首次安装脚本不作为无条件覆盖更新工具。
3. 启动新版面板，核对迁移成功、管理登录与原有规则；启动新版 Agent，核对原身份、规则同步、告警与实际转发。异常时停止新实例并保留现场，不要删除数据库、告警队列或注册身份。
4. 若需回滚，先停写并另存新版状态，从同一 v0.2.0 恢复点还原全部旧程序及数据；不得直接让旧面板读取已经迁移的新数据库。

v0.2.0 的有效加密备份可在 v0.2.1 社区版进行预检和暂存。恢复激活后的数据库在启动时执行同样的前驱验证；仍需保存完整实例恢复点。该路径不包含 Pro、未知预发布构建或 v0.1.0 的数据库，也不提供自动降级。

## Updating from v0.2.0 to v0.2.1

Control revision remains 5. The Community panel recognizes exactly the complete v0.2.0 predecessor schema and applies the single additive `m0050_alert_outbox` migration transactionally. Unknown, incomplete or damaged schemas are not repaired. v0.1.0 still requires the fresh deployment described below.

Stop traffic, panel and Agents and preserve matching binaries, SQLite database and WAL, configuration, keys, node state and usage logs. Verify the backup in isolation. Verify the v0.2.1 release archives and replace programs deliberately without overwriting state or configuration. Start the new panel, then the matching Agents, and verify login, migration, existing identities, rules, delivery and forwarding. Roll back only to the matching complete v0.2.0 recovery point after saving new state; do not open the migrated database with the older panel.

Valid Community v0.2.0 encrypted backup archives can be verified and staged in v0.2.1; the exact predecessor migration runs when activated. Other editions and unknown schemas are not covered, and automatic downgrade is not supported.

## 从 v0.1.0 切换到 v0.2.0

**控制协议从修订号 2 升至 5。** 两个版本的面板与 Agent 不能混用。请勿覆盖安装、逐台滚动升级或将 v0.1.0 的数据库或面板备份导入 v0.2.0。

1. **保留旧实例。** 先按[备份与回滚](#备份与回滚)保存 v0.1.0 的完整恢复点，并在隔离环境验证能否恢复。单独保存面板导出的备份不足以恢复整套服务。
2. **全新部署。** 使用独立的服务目录和空数据库，安装同一构建的 v0.2.0 面板与 Agent。重新注册节点并配置规则，完成[同版联动验证](#同版联动验证)后再切换流量。
3. **需要回滚时**，停止新实例的流量和写入，另存新状态。核对切换后的变更，再从同一恢复点还原 v0.1.0 的程序、配置、数据库、密钥和节点状态。验证双向流量和计量后再恢复服务。

## Moving to v0.2.0

The control protocol changed from revision 2 to 5. Do not mix v0.1.0 and v0.2.0 panels and Agents or perform a rolling upgrade. Verify a full v0.1.0 backup in isolation. A panel export alone does not include all node state.

Deploy the panel and Agents from the same v0.2.0 build with an empty database and separate service directories. Enroll nodes again and recreate the rules. Check rule synchronization, traffic in both directions and usage before switching traffic.

To roll back, stop traffic and writes to the new instance, preserve its state and account for changes since the backup. Restore the v0.1.0 programs, configuration, database, keys and node state together from the same recovery point. Repeat the checks before resuming service. See the [package verification and SQLite recovery instructions](RELEASING.md).

## 首次部署要求

首次部署使用空数据库和独立的服务目录，面板、网页、Agent 和配套 CLI 选用同一次构建的产物。**发现已有数据时暂停首次部署，先确认归属并备份。** 不要把清空数据、删除身份或执行 `--purge` 作为安装重试步骤。

面板和 Agent 的控制协议修订号必须同为 5，详见[控制协议](../docs/protocol.md)。隧道帧版本号为 2，独立于控制协议。预发布构建留下的数据库、配置、证书缓存和节点日志请单独保存。新实例按当前示例重新配置并注册节点，仅支持上文明确列出的 v0.2.0 至 v0.2.1 社区版补丁迁移；其他跨版本不提供自动迁移。恢复现有实例时使用与恢复点配套的程序和数据。

程序只在空库内建表。已有库会先核对迁移记录、必需的表、列、主键与索引。除上文明确列出的完整前驱迁移外，检查失败时不会自动补表。请停写并保留现场，用同一构建对应的完整恢复点另行验证。除上文明确支持的 v0.2.0 社区版备份外，从面板导出的备份应在相同版本、相同构建的面板恢复。校验归档后再暂存，重启面板完成激活，并检查节点全量同步结果。

配额耗尽后的处理方式为 `hard_cut` 或 `graceful_drain`。限速请在单条规则上设置。配额策略接口已移除 `bandwidth_up_bps` 和 `bandwidth_down_bps`，规则接口已移除 `throttle_up_bps` 和 `throttle_down_bps`。请勿在请求中发送这些已移除的字段，即使取值为 0。

独立 CLI 的 `[trust.private]` 必须显式提供 `wss_path`，根路径可填写 `"/"`。证书吊销列表必须含签名覆盖的 `next_update`。Agent 配置不接受 `allow_plaintext_raw`。

## 部署前检查

1. 按[发布校验指南](RELEASING.md)确认安装器和发行包的来源、SHA-256 清单和目标架构。版本号相同的程序也可能来自不同构建。保存清单和各主机实际使用的程序摘要。离线包齐备时，可在源码根目录执行以下命令，只校验当前主机需要的包。

   ```bash
   sh deploy/install.sh --component all --offline /path/to/archives --verify-only
   ```

2. 核对服务管理器中的程序路径、参数、工作目录及实际配置。面板默认读取 `/etc/relvo/relvo-panel.toml`，其中相对的 `database_path`、`secret_dir` 和 `pkg_cache_dir` 均以工作目录为准。首次初始化前确认目标数据库尚未创建或为空，且没有其他实例在写入。发现已有表、密钥或待激活的恢复任务时，先确认是否应恢复该实例。
3. Agent 默认读取 `/etc/relvo/agent.toml`。首次注册前核对配置文件、工作目录和自定义的 `[identity].state_dir`。已有配置、身份或未完成的注册时，按[技术参考](../docs/reference.md)第 3.4 节核查。保留现场，避免重复注册同一节点。

## 服务隔离与持久存储

| 服务 | systemd 和 OpenRC 账号 | systemd 和 OpenRC 工作目录 | OpenWrt procd 工作目录 |
| --- | --- | --- | --- |
| 面板 | `relvo-panel` | `/var/lib/relvo/relvo-panel` | `/etc/relvo/relvo-panel` |
| Agent | `relvo-agent` | `/var/lib/relvo/relvo-agent` | `/etc/relvo/relvo-agent` |
| 独立 CLI | `relvo` | `/var/lib/relvo/relvo` | `/etc/relvo/relvo` |

在 systemd 和 OpenRC 上，确认 `/var/lib/relvo` 归 root 所有，面板和 Agent 各自拥有权限为 `0700` 的工作目录。逐个核对服务账号对配置、证书和自定义目录的读写权限。不要让服务账号写入程序目录，也不要让不同角色共用状态目录。

OpenWrt procd 以 root 运行。确认 `/etc` 可持久化并有足够容量。若安装提示 `OpenWrt state conflict`，请检查对应服务的 `/var/lib/relvo/<服务名>`。检测到该位置有冲突数据时，安装会中止并保留原文件。先查明该目录由哪个实例使用。若 `/var` 在内存盘上，重启前务必停写并在持久存储上保存完整副本。核实归属和备份前不要移动、合并或删除目录。首次部署可改用独立的空环境。

## 同版联动验证

1. 先启动面板，在受限终端查看 `relvo-panel service status` 和 `relvo-panel service logs`，按安装指南完成首次登录。核对 HTTPS、入口路径、网页资源和控制地址。确认面板下载目录中的 amd64、arm64 Agent 和各自的 `.sha256` 文件来自同一发布包。自定义 `pkg_cache_dir` 时须同步这四个文件。
2. 注册并启动各节点。用 `relvo-agent service status` 检查进程，在面板核对节点身份、控制连接和规则同步。若使用 `relvo-agent --self-test --config /etc/relvo/agent.toml`，该命令只检查配置加载，连接和流量仍需实测。
3. 按[转发指南](../docs/forwarding-guide.md)建立测试规则，确认实际监听、双向收发和计量。逐个重启服务，确认节点以同一身份重连，规则和计量正常后再引入业务流量。

## 备份与回滚

- **建立恢复点。** 在联动验证通过后、变更前记录服务参数和程序摘要，保存对应安装包、配置、证书、密钥目录、节点身份、签名快照与计量日志。SQLite 使用在线备份接口，或在所有写入者退出后一起保存主库及未合入的 WAL。将备份置于服务目录以外的受限持久存储，保留属主和权限，在隔离环境验证可恢复性。
- **首次部署失败。** 暂停引流，停止本次启动的服务，保留配置、日志和已经写入的状态。先核对失败原因和数据库、节点身份的初始化进度。没有可用恢复点时保留现场，不要自动重建数据库或清理 WAL。
- **已有恢复点。** 先停写，检查退出日志和待报计量，另存当前状态，核对恢复点之后的业务及权限变更。用同一恢复点的程序、配置、数据和密钥在独立目录验证，避免用备份直接覆盖在线数据。使用面板加密备份时按安装指南的备份恢复步骤完成预检、暂存和激活。无法确认数据一致性时暂停切换。
- **Agent 看门狗。** 已由 systemd、OpenRC 或 procd 管理的节点可由本机管理员使用 `relvo-agent service upgrade` 和单独签发的 [UpgradeTask](../proto/relvo/v1/upgrade.proto) 执行受管替换。看门狗在启动确认失败时会尝试还原程序并重启服务，数据库和节点状态须另行核对。若命令失败，先检查实际运行的文件、备份和服务状态，保留任务回执。
- **单次授权更新。** 在目标机上使用正在运行的程序及其实际配置路径，执行 `relvo-agent service authorize-upgrade --config /绝对路径/agent.toml --task /绝对路径/agent.task.pb` 并保持前台。管理员须先核对离线签名任务与目标架构。程序、配置、任务文件及其父目录须由 root 管理，禁止其他用户写入。命令只接受 5 分钟内来自目标服务进程、与所批准任务一致的制品。未授权的受管服务不会自动替换程序。看门狗要求新进程重新认证控制通道。

恢复后重新执行同版联动验证，核对身份、已撤销规则、计量和实际业务响应，再恢复引流。

### 用离线签名任务逐台更新 Agent

此流程仅适用于控制协议兼容的 Agent 更新，不能用于从 v0.1.0 切换到 v0.2.0。选择一个已入网、允许中断的节点，留好替代路径与恢复点。管理员核对任务来源、有效期、平台及程序摘要，将任务和对应架构的原始 Agent 可执行文件放在仅 root 可写的目录。下例用于 systemd 的默认实例，须按实际服务的程序和配置绝对路径执行。

```sh
sudo /usr/local/bin/relvo-agent service upgrade \
  --config /etc/relvo/agent.toml \
  --task /root/release/node.task.pb \
  --package /root/release/relvo-agent
sudo systemctl status relvo-agent.service
sudo journalctl -u relvo-agent.service -n 50
```

失败时暂停后续节点。检查当前程序摘要、进程、原节点身份、控制连接与端口。替换前的验签或摘要错误应保持原进程。替换后未重新认证时，检查看门狗是否已回退并重启原程序。在 systemd 上，连续崩溃可能耗尽单元的启动次数。看门狗确认旧文件已恢复后，先请求重启。如果 systemd 返回非零退出码，看门狗仅对该单元执行一次 `reset-failed`，再请求一次重启。三步共用 6 秒，系统启动频率限制保持原值。超时或无法执行命令时，需查看该单元状态和日志。修复原因后使用新签发的任务重试，已登记的任务号不能重复使用。确认该节点重新连接、规则同步、真实请求及回程均成功，再手动操作下一台。
