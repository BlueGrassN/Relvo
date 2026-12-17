# Relvo 协议规范 (`protocol.md`)

> 本文件定义 Relvo 数据面 `"RV"` v1 二进制隧道协议与控制面 WSS/Protobuf 交互契约。

## 1. 统一 `"RV"` v1 纯双端隧道帧格式（Big-Endian）

所有隧道流（直连 `tls` mTLS、`wss` mTLS、`cdn_wss` 单向 TLS + Header Token）在建立字节流后的第 0 字节起发送 `"RV"` v1 握手帧头，社区版与 Pro 版共用同一帧格式：

```text
+--------+---------+-------+---------+----------+-----+-----------+
| magic  | version | flags | hop_ttl | rule_id  | cmd | hop_count |
| 2B     | 1B      | 1B    | 1B      | 16B UUID | 1B  | 1B (0..7) |
+--------+---------+-------+---------+----------+-----+-----------+
| remaining_hops[hop_count] (var)                                 |
+------------------+----------------------------------------------+
| addr_len (2B BE) | target ("host:port" UTF-8)                   |
+------------------+----------------------------------------------+
| [if flags.HAS_GRANT == 1: grant_id (16B) + proof_len (2B) + proof]
+-----------------------------------------------------------------+
```

### 字段定义与安全上限
- `magic`: `[0x52, 0x56]` (`"RV"`)
- `version`: `0x01`
- `flags`:
  - `bit 0` (`0x01`): `FLAG_PROXY_PROTO`（随帧透传真实源地址信息）
  - `bit 1` (`0x02`): `FLAG_REVERSE_DIR`（反向 TLS 连接注册）
  - `bit 2` (`0x04`): `FLAG_HAS_GRANT`（Pro 跨面板 Federation 凭证）
  - `bits 3..7` (`0xF8`): 保留位，v1 必须为 `0`
- `hop_ttl`: 剩余最大跳数（默认 `8`），每经一跳递减 `1`；收到 `hop_ttl == 0` 必须立即拒绝（防跨节点/跨面板死循环）。
- `cmd`: `0x01 = TcpConnect`、`0x02 = UdpStream`、`0x03 = UdpMux`、`0x10 = DiagEcho`、`0x11 = DiagThroughput`。
- `remaining_hops[]`：每跳由 `next_node_id (16B UUID) + scheme_code (u8) + endpoint_len (u16 BE) + endpoint (UTF-8) + via_len (u16 BE) + via_endpoint (UTF-8)` 组成。
  - 若 `via_len > 0`，中继/入口拨号物理连接 `via_endpoint`（第三方无 Agent 专线转发口），并在 TLS 层仍校验目标下一跳节点证书身份。
  - 社区版限制规则级隧道段数 `<= 3`（最多 4 台固定单机串联）。
- `target`：最终目标 `"host:port"`（最长 `512` 字节；仅 `Diag*` 允许为空）。**隧道模式下入口与中继绝不提前解析目标域名，必须原样透传至最后一跳出口节点解析并做出口组 SSRF 检查**。
- `grant`（仅当 `FLAG_HAS_GRANT == 1`）：`grant_id (16B UUID) + proof_len (u16 BE, 1..=256) + grant_proof`（Ed25519 签名 + 时间戳 + Nonce）。

### 反向 TLS 连接注册

内网出口通过 mTLS 连接已固定的公网入口，发送仅带 `FLAG_REVERSE_DIR` 的 `TcpConnect` 帧。`hop_ttl` 为 1，跳点列表为空，`target` 为 `relvo-return-v1`。入口按证书验证的出口身份和当前生效的反向规则确认节点配对。注册帧中的 `rule_id` 仅作提示，两端因额度限制而收到不同规则集时，仍可为同一节点对的其他有效规则建立连接。

每个入口运行时最多保留 256 条空闲回连，每个出口最多 8 条，空闲等待最长 24 秒。完成注册后，空闲回连释放普通隧道的并发名额。每条回连只使用一次。入口取用前核对实际规则与出口的绑定，出口收到请求后再次核对入口身份、规则、命令和目标。

### UDP over Stream 分帧
默认命令 `UdpStream`（`0x02`）为每个客户端单独建流，握手帧完成后，在同一条长连接（或复用流）中按 `u16 length (Big-Endian, <= 65_507) + datagram payload` 连续读写；遇长度前缀第 0 字节 EOF 视为流正常关闭，半包截断视为 `UnexpectedEof` 错误。

### 共享 UDP 隧道 UdpMux

`UdpMux`（`0x03`）在同一个监听地址、端口、规则版本和静态路径内复用一条持久流。CLI 在对应 `[[rules]]` 块设置 `protocol = "udp"` 和 `udp_mux = true`，再配置一至三段已登记非空节点身份的 `tls` 或 `wss` 跳点。嵌入程序调用 `RuleManager::with_udp_mux_rules(ids)` 指定规则。直连、动态选路、混合 TCP/UDP、无节点绑定、跨域授权和 Proxy Protocol 不支持此模式。

1. 各接收节点必须按认证的前驱、实际传输、规则 ID、命令、完整目标及剩余路径显式批准 `TunnelPolicy::allow_udp_mux`，默认拒绝。仍需通过原 `relay_on` 或 `egress_on` 授权。握手的 `flags` 必须为零。旧授权不会自动允许共享流。
2. 出口完成目标验证、DNS 与地址策略检查后返回五字节 `52 56 55 4d 01`（`RVUM` 加版本 1）。中继仅在下一跳确认后向上游确认。入口等待确认后才发送第一条数据，不识别命令的旧端可直接拒绝。超时、错误确认和提前关闭均导致本次建链失败，不回退到直连或旧命令。
3. 确认后每帧依次是操作码（1 字节）、非零会话 ID（8 字节无符号大端）、长度（2 字节无符号大端）和载荷。单个数据报允许 0 至 65,507 字节。没有额外的客户端或目标地址。

| 操作码 | 方向 | 语义 |
| --- | --- | --- |
| 1 OPEN | 入口至出口 | 新 ID 严格递增，载荷为第一条数据报 |
| 2 DATA | 入口至出口 | 对已开 ID 发送一条数据报 |
| 3 REPLY | 出口至入口 | 将一条目标回包交给该 ID 对应的客户端 |
| 4 CLOSE | 任一方向 | 释放 ID，载荷必须为空 |

一条流内永不复用 ID。已退役的 ID 上的迟到数据直接丢弃。重复 OPEN、未来 ID、方向错误、超长和截断使整条流失败。首字节后的帧读取及单次写入各限 10 秒，读队列最多 8 帧。每个入口监听器至多容纳 `min(udp_capacity, 128)` 个客户端，入口进程上限 4096、每个来源 IP 上限 64，另受规则并发限制。接收端每进程至多 256 条共享流，每个认证前驱至多 32 条。出口每进程至多 1024 个上游套接字，每个认证前驱至多 256 个，每条流至多 128 个。

出口对每个会话使用独立、已连接的 UDP 套接字，在连接前复查解析出的目标，并避免在同一条共享流复用本地端口。会话空闲、关闭或失败后重新准入时使用新 ID。入口替换规则或撤销监听时关闭原流并清除旧映射。计量只包含成功转发的载荷。首包检查、来源限制和速率控制仍按规则执行。

## 2. CDN-WSS 单向 TLS 鉴权 Header
- 在 WebSocket Upgrade HTTP 请求头携带 `X-Relvo-Token: <node_id_hex>.<unix_ts>.<nonce_hex>.<ed25519_sig_b64>`。
- 服务端校验签名、`±60s` 时间窗与 Nonce 防重放缓存；路径错误或鉴权失败必须返回伪装 `404` 或静态伪装页，不暴露 Relvo 协议指纹。

## 3. 数据面 WebSocket 子协议与半关闭

`wss` 和 `cdn_wss` 使用同一子协议。客户端在 Upgrade 请求中必须发送唯一一个 `Sec-WebSocket-Protocol: relvo-stream-fin-v1`，服务端在 `101 Switching Protocols` 响应中必须以唯一一个同名字段原样选定该值。缺失、未知、大小写不同、重复或逗号分隔的候选列表都必须拒绝。服务端在应用层鉴权前验证请求中的子协议，客户端在传输任何 RV 字节前验证响应中的子协议。通信双方必须配对升级，旧端点无法完成此握手。

- 非空 Binary 消息的载荷按顺序拼接为字节流，`"RV"` v1 握手和后续分帧保持不变。WebSocket 消息边界与 RV 帧边界相互独立。
- 空 Binary **消息**表示该发送方向的 FIN。应用执行写半关闭时，先刷出已接收的字节，再发送并刷出一次 FIN。重复或取消后重试写半关闭也只发送一次。应用的零字节写入不会产生 WebSocket 消息。
- 接收端读完 FIN 前的字节后持续返回 EOF，反向仍可读写直至其自身的 FIN，且无半关闭倒计时。即使应用停止读取，传输层也继续处理 WebSocket 控制消息。
- 双方均发送 FIN 后，传输层在有限期限内完成 WebSocket Close 和 TLS 输出刷写。显式关闭会话也先发送本端 FIN，再完成带期限的全关闭。
- 收到对端 FIN 前的 WebSocket Close 或底层 EOF 表示流截断。重复 FIN 或 FIN 后的非空 Binary 消息属于协议错误。若应用已收到 EOF，之后发现的协议错误应在尚可操作的方向上报告。
- `raw` 和直连 `tls` 使用原生流的半关闭语义，无 WebSocket 子协议协商或空 Binary FIN。

## 4. 控制面 Protobuf 契约 (`proto/relvo/v1/*.proto`)
- **注册**使用网页 HTTPS 入口下的 `/enroll`。提交一次性短时 Token（TTL 15m）、Ed25519 公钥和 CSR，返回 `node_id`、私有 Root CA、30d 短期 mTLS 证书和非空 `agent_endpoints[]`。Agent 按这些地址建立独立 WSS 连接，禁止从网页地址推导 WSS 地址。可选的 `session_grant` 携带节点授权，后续由控制连接同步。
- **重连防惊群**：WSS 鉴权通过后 Agent 发送 `ResumeCheck(cluster_epoch, config_version, snapshot_hash, crl_version, protocol_revision)`；若与 Panel 一致则回 `UpToDate (304)`，零全量重传。
- **增量签名下发**：`SignedDeltaBatch` 携带增量操作与签名，Agent 内存生效后 `10-30ms` 内立即回传 `RouteNodeStatusReport`，后台异步刷写本地签名快照。
- **双轨幂等流量上报**：`TrafficBatchReport(node_id, seq_id, reported_at_unix, items[])`，每条携带 `leg_role`、`raw_in/out`、`wire_rx/tx`、`diag_bytes` 和采样时间。面板在事务提交后返回 `TrafficBatchAck(seq_id, accepted_items)`，节点仅在整批确认后移除对应记录。

### 流量采样和离线补报

`TrafficDeltaItem.period_hour_unix` 记录节点读取并清零计数器的 Unix 秒数，`reported_at_unix` 记录批次生成时间。两者均须大于零。每次采样覆盖上次读取后累计的字节，无法还原每个包的到达时间。重试和合并时每条记录保留其采样时间。面板按采样时间生成分钟曲线和节点计费时区的日统计。同一落库事务中，每个工作区按采样时间顺序扣减，采样时已到期的额度不参与分摊。

每批按规则、链路角色和 UTC 小时分组计算方向取大及费率取整。节点只在一次读取中合并同一规则、归属和角色的计数器。即使多次读取发生在同一秒，重试时也保留各次采样，避免把两个方向的各 100 字节从两笔 100 变成一笔 100。超过 10 分钟且从未尝试发送的 WAL 批次，只有分组互不重叠且合并后仍符合限制时才允许合并。默认每批最多 4,096 项，完整控制消息最多 8 MiB。超限新采样在发送前拆分并各自分配序号。已写入 WAL 的部分由 WAL 补报，空间不足时仅保留未落盘的剩余部分在内存中等待重试。磁盘长期满或离线积压到达配置上限时，应及时恢复连接和可用磁盘空间。

发送前先持久化标记，记录可能已送达的批次。每次最多等待 8 个批次的回执。队列满时在收到回执或下一秒重试。入队成功但没有完整回执时，从 5 秒开始按原序号重试，间隔逐次翻倍至 60 秒。面板按节点和序号核对收据，事务提交后的完整回执才允许节点清除 WAL。

规则和额度各自按重置周期结算。到达重置时刻后，定时扫描或入账事务中先取得对应行锁的一方归档旧用量并推进下一次重置时间。`route_usage_period` 和 `grant_usage_period` 保存已结束周期的用量，`end_unix` 表示下一个周期的首个整秒。迟到样本按采样时间归入对应周期，分配额度时先消耗该周期仍可用的余额。手动重置额度时，先归档所有到期周期，再以手动重置时刻结束剩余时段。节点时钟超前且计费样本跨过面板尚未到达的规则或有效额度重置时间时，该批次暂不回执，节点保留原批次并重试。未跨重置时间的样本可正常结算。同一小时内的样本按时间顺序累计计费，每个时点只分摊相对前一时点增加的费用，整小时仍只做一次方向取大和费率取整。

面板按规则、节点和链路角色核对已撤下的绑定。撤下和采样时间均在最近 7 天内时，撤下后 60 秒内采样的最后一笔流量仍可结算。超过 60 秒的样本以 `sample_after_withdrawal` 隔离。撤下或采样时间超过 7 天，或规则的计费归档已清理时，面板将可核实原绑定的样本以 `withdrawal_window_expired` 隔离。`retired_leg` 为每个绑定保留工作区及最后撤下时间，随节点或工作区删除。此记录不含规则配置和流量明细。

隔离样本、原因和撤下时间写入 `traffic_batch.quarantined_items`，不计入规则、额度和节点用量。该记录与其他有效条目及原批次回执在同一事务提交，随批次清理。完整回执中的条目数包含隔离项，重试同一序号不会重新计费。未知绑定、非法时间或计数器仍导致整批拒绝。

#### 流量日志的崩溃恢复

节点重启时按顺序回放 [`traffic.wal`](../crates/relvo-agent/src/wal/format.rs)，恢复待确认批次、已发送标记和序号水位。部分回执或丢失的回执都会触发整批原序号重发。已标记发送的批次不参与合并。

只有完整记录均通过校验时，节点才会截去中断写入留下的不完整尾部。完整帧校验失败、批次超限、采样列表为空或时间无效时，节点拒绝打开日志并保留原文件。请停写并备份节点状态，核对节点身份、面板收据及恢复点。不要清空日志、改写采样时间或重新分配批次序号。

### 接近流量额度时的上报

面板在计费事务提交后，通过 [`TrafficBatchAck`](../proto/relvo/v1/telemetry.proto) 字段 3 `accelerated_rule_ids` 返回本批可提前上报的入口规则。只有本批实际发生扣量、仍有规则或共享套餐额度、按双向求和或仅下行计费且综合费率为整数倍的规则才会入选。按方向取大、按小数倍率逐批取整或节点按收发取大的配置沿用原节奏，避免拆批改变账单。列表为空时，节点按默认节奏采样。

节点默认每 10 秒采样一次，并每秒检查累计计数是否达到 500 MiB。收到最近一次上报的完整回执后，节点可在相隔 5 秒或入选规则累计上下行载荷达到 32 MiB 后的探测时提前上报。若任一入选规则或所在工作区的可用额度不超过对应范围本次事务扣量的两倍，字段 4 `quota_near_limit` 为真。此后 30 秒内，入选规则有新增载荷就可在每秒探测时上报。已提前上报的计数仍参与原有 500 MiB 阈值判断，其余规则的计数器保持原样。

空闲时不发空批次，离线或仍有待确认批次时暂停额外上报。切换快照会清空临时提示。首次回执前的突发流量、多节点同时消耗共享额度、断网、写盘和配置同步延迟仍可能造成超额。提示只影响采样时机，额度耗尽后的连接处理仍取决于规则协议和切断策略。

### 已注册节点的快照恢复

首次同步会保存签名全量，版本 0 也是有效基线。追加增量需要已落盘的同代基线，版本须等于 `base_version`。重连时，[面板](../crates/relvo-panel-core/src/hub/session.rs)核对 `ResumeCheck` 的纪元、版本和已发送的摘要。只有与基线一致且当前内容及版本均未变时才返回 `UpToDate`。没有可复用基线时重新下发签名全量。

Agent 和面板以最近一条已应用配置消息的签名摘要核对恢复状态和测速授权。同纪元同版本的全量重发须与当前规则和出口策略完全一致。若上次应用的是增量，Agent 接收全量后会改用全量摘要，重新回执已有的执行结果，并用签名全量替换磁盘日志，无须重建监听。面板同步切换预期摘要，保留尚待提交的回执。收到已验证的同版全量时，Agent 会在后台重新写入快照，即使原文件丢失或损坏也能恢复。一次运行期间切换到新纪元后，Agent 会在应用前拒绝已退出纪元的全量，延迟的旧纪元写入也不会覆盖新日志。

相邻版本才允许发增量。有既有规则或出口策略时，若所有条目随节点统一换版，或增量操作编码达到全量条目编码的 80%，面板直接发送签名全量。每逢配置版本为 128 的倍数也发送签名全量，限制连续追加的日志长度。

Agent 在后台按接收顺序写盘，遇到短暂的 I/O 错误会重试。缺少持久化基线或重试耗尽时，Agent 在当前连接上发送省略配置基线的 `ResumeCheck`，请求最新签名全量。若计量日志已满且旧配置尚有流量待写，Agent 保留旧配置和待写样本，收到计量回执释放空间后重新请求全量。请求间隔至少 5 秒，沿用当前连接的能力声明和诊断会话。正常退出时等待快照写入队列最多 5 秒，未能持久化当前配置时报告退出错误。

[Agent 启动回放](../crates/relvo-agent/src/snapshot/store/wal.rs)要求第一条完整记录是全量快照。只有增量的日志无法建立可信基线，启动会报错并保留原文件。已有完整有效前缀时，只修剪写入中断留下的不完整尾部。恢复前参阅[维护步骤](../deploy/UPGRADING.md)。

### 4.1 消息字段、签名和版本要求

新增字段使用未分配的字段号。现有字段保留原编号与 wire 类型。`outbound_proxy_proto` 在 varint 枚举间替换，字段号保持不变。

#### 4.1.1 `EndpointsUpdate` 签名、`cluster_epoch` 与新鲜度

- 新增 `cluster_epoch`（4，string，权威 epoch 标识）、`panel_signature`（5，bytes）、`issued_at_unix`（6，int64）。`epoch`（3，uint64）是端点更新的单调序号，接收方持久化最新值以拒绝重放。
- `panel_signature` 为 Ed25519 签名，其签名输入的逐字节布局定义于 §4.1.8：域分隔前缀 `relvo-v1|endpoints|` + `u32be` 长度前缀的 `cluster_epoch` + `u64be` 的 `epoch` + `i64be` 的 `issued_at_unix` + 按序长度前缀拼接 `agent_endpoints[]` + 排序去重后长度前缀拼接 `panel_spki_pins[]`（前缀宽度、数值编码与排序/去重规则以 §4.1.8 为准）。
- 接收方**必须**验签并校验 `issued_at_unix` 新鲜度（允许时钟偏移 ±300s）及 `cluster_epoch` 与当前信任 epoch 绑定；无签名/空 `cluster_epoch` 的消息必须拒绝，不得静默采纳新端点/新 pin（信任锚轮换 fail-closed）。

#### 4.1.2 `ControlEnvelope` 关联、RingLog 配对、epoch 绑定与 QuotaBudgetHint

- `ControlEnvelope` 新增 `correlation_id`（3）与 `reply_to`（4，指向被回复请求的 `msg_id`）；空字符串表示消息没有关联的请求。请求-响应型消息（尤其 RingLog、Diag、CertRenew）必须回填。
- 新增 `RingLogRequest`（diag.proto，envelope payload 36）与既有 `RingLogSnapshot` 配对：`node_id`、`max_entries`（0=面板默认上限，接收方必须另有硬上限）、`since_unix`（proto3 `optional`，缺失=不过滤时间）、`min_level`（`LogLevel`，UNSPECIFIED=全部）。快照条目发出前必须脱敏（禁止 token/密钥/凭据原文），日志级别使用 `log_level` 枚举。
- `CrlUpdate.cluster_epoch`（5）与 `AuthResponse.cluster_epoch`（6）：签名域必须绑定 epoch（CRL 签名为 `relvo-v1|crl|` + epoch + version + 排序后 serial 集合；`AuthResponse` 的 Ed25519 签名覆盖 Challenge 的 epoch 后回显，防跨 epoch 重放）。空 epoch 必须拒绝。
- `QuotaBudgetHint` 使用 `budget_state`（6）、`version`（7，单调递增）、`issued_at_unix`（8）。状态取值为 OK、SOFT_WARNING 或 HARD_FUSE。字段号 3、4 已保留，缺少有效状态或版本的消息不产生新的配额决定。

#### 4.1.3 `rule.proto`：出口绑定、出口 PROXY 枚举、`RuleDeltaOp.oneof` 与 `HopSpec.proof`

- **分方向限速**。规则的 `bandwidth_up_bps` 与 `bandwidth_down_bps` 按比特/秒填写，分别覆盖上行和下行。批量操作中，省略字段保留原值，`null` 恢复该方向的规则默认速率，`0` 表示该方向不限速。面板将正数除以 8 向下取整，最低为每秒 1 字节。快照的 `RateLimitSpec.upload_bytes_per_sec`（4）和 `download_bytes_per_sec`（5）直接传递两个方向的字节速率，0 表示不限速。字段号 1 已保留。两个方向都参与快照签名。
- `EgressRulePolicy.egress_bind_ip`（8，`optional string`）：出口 socket 绑定 IP 的规范文本（无括号、无端口；IPv4-mapped IPv6 由接收方归一化）。absent = 操作系统默认绑定；present 但非法/与目标地址族不符必须报错，禁止静默忽略（fail-closed）。
- `outbound_proxy_proto`（`RuleSpec` 13 / `EgressRulePolicy` 7）使用 `OutboundProxyProto`。0 和 1 关闭封装。10 仅适用于 TCP，11 仅适用于 UDP，12 自动选择。其他数值或与传输类型不匹配的设置均拒绝。启用时 TCP 在流开始处发送一次 PROXY v2 STREAM，UDP 直连和隧道出口在每个数据报前发送 PROXY v2 DGRAM 头，包括空数据报。
- `RuleDeltaOp` 每条只允许一个操作。字段 3 和 4 分别携带完整规则和出口策略，操作对象由消息自身的 `rule_id` 决定。字段 5 和 6 分别表示删除规则和删除出口策略，值为规则 UUID。缺少操作或 UUID 无效时拒绝整批。字段 1 和 2 保留。
- `HopSpec.proof`（11，`optional bytes`）：与 `grant_id` 配对的 Federation 授权证明，区别于 `tunnel_credential`（跳级隧道认证）。absent = 无证明；present 必须为 1..=256 字节（与 RV 帧 grant proof 上限对齐），空 present 非法。`HopSpec.scheme`（3）为必填传输标识，原生和已注册的扩展传输共用该字段。字段 12 保留。

#### 4.1.4 `DiagThroughputRequest` 诊断拨号字段

新增字段与 `HopSpec` 逐项对齐语义：`via_endpoint`（7，空=直连 endpoint）、`server_name`（8，空=由 endpoint 主机推导 SNI）、`pinned_spki_sha256`（9，64 位小写 hex，空=不做额外 pin）、`tunnel_credential`（10，bytes，空=无凭据；秘密字段，禁止写日志）。`scheme`（4）为必填传输标识，字段 11 保留。该请求仅用于面板内部，控制通道不再使用字段 26。实现方必须校验 `pinned_spki_sha256` 非空时为合法 64 hex 且与证书 SPKI 比较使用常量时间比较。

面板要求双方在当前认证会话中协商 `relvo.diag-throughput.v1`。不具备相应能力的节点不能参与测速。

新增 `ControlEnvelope.diag_throughput_command`（37）与 `diag_throughput_ready`（38）见 [control.proto](../proto/relvo/v1/control.proto)。[DiagThroughputPermit](../proto/relvo/v1/diag.proto) 的签名输入为 `relvo-v1|diag-throughput-permit|` 加该消息的 Protobuf 编码。面板先向接收者签发一次 `PREPARE`，核对就绪回复与源会话、请求、任务及探测 ID 的关联，再向发送者签发独立的 `START`。两份许可各自绑定接收者当前会话、纪元、快照版本和哈希，以及相同的有向相邻节点、规则、跳点、时限与有效载荷上限。控制连接断开、配置变化或许可过期会取消任务。

测速限本集群签名规则的原生 TLS 或 WSS 相邻节点。独立验证对端证书与身份后，接收方才接受本次探测。业务转发与对等授权均不授予诊断许可。发送量须非零且与最终回执完全一致，按有效载荷和实测耗时计算 Mbps。

#### 4.1.5 `UpgradeTask` 时间/目标绑定与受信 origin 强制校验

必填字段包括 `issued_at_unix`（7）、`expires_at_unix`（8）、`target_os`（9）、`target_arch`（10）、`package_size_bytes`（11）。**缺少任一字段时必须拒收整个任务。**

1. `expires_at_unix > issued_at_unix`，且当前时间（允许 ±300s 偏移）位于 `[issued_at_unix, expires_at_unix]` 内；过期/未生效任务不得下载。
2. `package_url` 必须与 `[enroll].base_url` 的 **HTTPS origin** 精确匹配，含规范化端口。`agent_endpoints` 签名更新不改变下载信任范围。仅向受信 origin 发送面板令牌，逐跳复检重定向并拒绝跨 origin 跳转。还须校验包完整性（`sha256_hex` + `ed25519_sig_b64`）。
3. `target_os`/`target_arch` 必须与本机运行时（操作系统为 `linux`，架构为 `x86_64` 或 `aarch64`）精确匹配；空字符串 = 契约违例，拒收（不得解释为“任意平台”）。
4. `package_size_bytes` 必须 > 0 作为下载硬上限（流式读取、超上限即中止），且下载总字节数必须与之精确相等；`sha256_hex`（64 小写 hex）与 Ed25519 签名在替换/重启前必须验证通过（现有语义不变）。

#### 4.1.6 `SignedDeltaBatch` / `FullSnapshot`：`required_extensions`、map 规范化签名与 `reserved` 分界

- 新增 `required_extensions`（8，`repeated string`）：嵌套消息 `pro_extensions` map 的 key 白名单语义——接收方不识别的 key 若出现在 `required_extensions` 中，必须整批/整快照拒绝（fail-closed，禁止部分应用）；未被列为 required 的未知 key 忽略。空列表 = 无 required 扩展。发送方应排序去重，接收方不得依赖其输入顺序。
- **map 签名规范化（强制，完整确定性算法）**：protobuf map 序列化无序、repeated 的 wire 编码（packed 与否）亦可变，故 `snapshot_hash` 不得直接对非确定性 protobuf wire 编码计算（如 prost 默认 map 迭代序），必须从**解码后的消息值**按下述 canonical 编码重算：`snapshot_hash = SHA256(domain || canonical)`，`panel_signature = Ed25519(panel_key, snapshot_hash)`（签名消息即 32 字节 hash 本身）。验证方重算 canonical 并比对 hash 后再验签。
  - `domain = ASCII("relvo-v1|snapshot|") || u32be(len(cluster_epoch_utf8)) || cluster_epoch_utf8 || ASCII("|") || ASCII(kind) || ASCII("\n")`，其中 `kind` 为 `SignedDeltaBatch` 的 `"delta"`、`FullSnapshot` 的 `"full"`，`cluster_epoch` 取消息字段 1；空 `cluster_epoch` 必须在验签前整批/整快照拒绝（fail-closed）。
  - **排除字段（无论取值如何永不编码）**：两个顶层消息的 `snapshot_hash`（5）、`panel_signature`（6）、`issued_at_unix`（7）为非内容字段，排除于 canonical 之外（`issued_at_unix` 的时效校验另行进行，见 §4.1.1 新鲜度口径）；其余字段（包括嵌套消息的 `pro_extensions` map）均为内容字段，无其他排除。未知 wire 字段不属于解码后的消息值、不进入 canonical；新字段须先登记入本节规则后才能进入签名覆盖。
  - **字段遍历、presence 与 oneof**：对每个 message（顶层与所有嵌套 message 同此递归规则），按字段号升序遍历。隐式 presence 的标量/string/bytes/enum/repeated/map 字段等于 proto3 默认值时省略（`0`/`""`/空 bytes/`false`/空 repeated/空 map）；`optional` 显式 presence 字段 absent 时省略、present 时即使取默认值也编码（以“是否存在该字段条目”区分 presence）；singular message（含 oneof 的 message 成员）absent 时省略、present 时即使 canonical 为空也编码（长度 0 条目）；oneof 仅编码实际被设置的成员并以其字段号标记，未设置则省略该 oneof 全部成员。`RuleDeltaOp` 的删除操作按所选字段号和带长度前缀的字符串编码。
  - **条目与值编码**（每个被编码字段写 `u32be(field_number) || value`；以下一切长度前缀均为 `u32be`，4 字节无符号大端序，从而相邻字段、字符串与嵌套消息之间均无拼接歧义；实现方不得对原始 wire 字节套用此步，必须由解码后的字段值逐项生成）：`bool` 编码为 1 字节 `0x00`/`0x01`；enum/`int32`/`uint32` 编码为 4 字节大端（signed 与 enum 用 i32 二补数比特模式）；`int64`/`uint64` 编码为 8 字节大端（signed 用 i64 二补数）；`float` 编码为 IEEE754 比特模式的 4 字节大端，`double` 为 8 字节大端（当前快照图内无 float/double 字段，此行仅为穷举完备）；`string` 编码为 `u32be(len)||UTF-8 bytes`，`bytes` 编码为 `u32be(len)||raw bytes`（**全部** string/bytes 均长度前缀，无裸拼接）；嵌套 message 编码为 `u32be(len(canonical(submessage)))||canonical(submessage)`，递归套用同一字段遍历规则。
  - **repeated 与 map**：`repeated T` 编码为 `u32be(element_count)||concat(value_encoding(elem))`，元素为 string/bytes/message 时单元素值编码如上（自带长度前缀）、为数值/bool/enum 时为上述固定宽度编码；除 `required_extensions` 外，所有 repeated 按 wire 顺序编码（含内嵌 message 顺序），不排序、不去重。每个 `map<string,bytes>`（及通用 `map<string,string>`）编码为 `u32be(entry_count)||每条目(u32be(key_len)||key||u32be(val_len)||value)`，条目按 key 的 UTF-8 字节字典序升序（protobuf map 无重复 key）。
  - **`required_extensions` 特例（排序去重优先于 repeated 保序）**：先按 UTF-8 字节字典序升序排序并完全去重，再按 `repeated string` 编码写于其字段号 8 的位置；wire 顺序与重复项不影响 canonical，接收方不得依赖其输入顺序，且规范化不改变“未知 required key 整批拒绝”的语义（上一条）。
  - **顶层字段顺序示例**：`SignedDeltaBatch` 依次编码字段 1、2、3、4（每个 `RuleDeltaOp` 递归下去，递进到 `RuleSpec`/`EgressRulePolicy`/`HopSpec`/`GuardPolicy`/`RateLimitSpec`/`TargetSpec` 及其 `pro_extensions`）、8；`FullSnapshot` 依次编码字段 1、2、3、4、8。验证方按此重算 canonical 并比对 hash 后再验签；任何一方不得直接对非确定性 protobuf 编码签名。
- **`reserved` 分界声明（全局规则）**：标准字段区为 1..=99。100..=199 是预留段，`reserved` 声明中的字段号不得分配。200 起为扩展分区（`pro_extensions`，`map<string,bytes>`）。已分配号一经删除必须加入 `reserved` 号与名称双清单、永不复用。含 `pro_extensions=200` 的每个 message 均已声明 `reserved 100 to 199`：`HopSpec`、`GuardPolicy`、`RateLimitSpec`、`RuleSpec`、`EgressRulePolicy`（rule.proto）与 `ControlEnvelope`（额外保留的字段号见 [control.proto](../proto/relvo/v1/control.proto)）。telemetry.proto 的四个 message 无 200 分区，均声明 `reserved 100 to 199`。`QuotaBudgetHint` 已保留字段号 3、4 和对应旧字段名。

##### 4.1.6a 签名隧道角色：会话和授权

本节只定义集群内、经 mTLS 认证的 TLS/WSS 转发角色。持有节点证书、知道规则 UUID、收到一份完整路由或有直连出口策略，**均不构成隧道接收或诊断授权**。联邦、商业传输和诊断授权不从本字段推导。

- **控制协议版本**。认证后 Agent 在 `ResumeCheck.protocol_revision`（6，uint32）发送值 2。面板在发送任何配置前检查该值，缺失或不匹配时结束会话。所有在线节点都必须支持签名隧道角色。UDP 复用和吞吐诊断仍按当前连接分别协商。
- **按接收者签发**：`RuleSpec.tunnel_assignment`（23，message，区分 absent/present）只适用于有隧道的规则；直连规则不带。每条规则对一个节点仅赋一个角色。子字段：1 `recipient_node_id`；2 `role`（1=入口、2=中继、3=出口，其他值拒绝）；3 `optional uint32 hop_index`；4 `repeated string predecessor_node_ids`。UUID 使用非 nil、小写带连字符的规范形式。入口不能再是其中一跳；接收路径的 1–3 跳按 0 起始连续编号，节点不得重复。社区版的托管跳点使用本地 TLS/WSS，每跳只填写区分大小写的 `scheme`。
- **权限边界**：入口必须无 `hop_index`、前驱集合为空，只有该角色可开启本规则的用户端口。中继/出口必须有与自身 UUID 对应的准确跳索引，最后一跳只能是出口。前驱集合须有 1–256 项，按 UUID 字符串严格升序，不接受重复、截断或兜底。第一接收跳的前驱来自授权的固定入口或入口组，不得与任一接收跳重叠。下一跳的唯一前驱必须是路径中紧邻的上一跳。运行时须核对**实际连接**的传输、经 mTLS 验证的前驱身份和签名路由；不能只验证字段结构或信任对端自报身份。无字段不是旧式隧道许可。
- **签名**：字段 23 以含长度的子消息在字段 22 和 200 之间编码；四个子字段按上述 §4.1.6 编码。索引 `Some(0)` 仍编码字段号 3 和四个零字节，与 absent 不同。前驱数组按原序编码，不由签名器修正。包含字段 23 的全量或增量还必须在**受签名保护**的 `required_extensions` 中含标准关键能力名 `relvo.tunnel-role.v1`；它不是 `pro_extensions` 的数据项。Agent 遇到不认识的关键能力或缺少角色关键名时拒收整条消息。
- **上线及撤销**。面板与 Agent 采用同一发行版本。成员变更和删除规则须刷新受影响节点的配置版本。撤销前先向可达节点下发更高版本的清理配置，确认节点已应用。离线节点需要单独核对。

##### 4.1.6b 独立批准的对等跳点

双方都在 `HopSpec.origin` 保留 `PEER`。此路径固定为一段 TLS、单一 TCP 端口和单一目标。签名快照必须声明 `relvo.tunnel-role.v1`、`relvo.peer-grant.v1` 与 `relvo.peer-link.v1`。后两项在 `RuleSpec.pro_extensions` 中分别携带签名短租约和 32 字节的配对承诺。接收端必须在本地独立验证双方批准的绑定，并核对摘要、当前集群、节点、角色、规则、地址、证书与时限。接收方必须拒绝未知关键扩展。任何一项缺失均拒绝安装，禁止转成本域普通跳点或授予诊断权限。

#### 4.1.7 裸字符串状态/加密字段：枚举化与隐含 presence 说明

诊断进度和升级状态使用 `stage_state`，日志条目使用 `log_level`。对应的字符串镜像字段号已保留。诊断事件通过 `error.code` 返回错误码，成功时 `error` 为 null。

| 字段 | 编码 | 空值（未设置）语义 |
| --- | --- | --- |
| `*.cluster_epoch` | UTF-8 不透明 epoch 标识 | §4.1.1/§4.1.2 标注的必备位置必须拒绝空值 |
| `AuthResult.panel_public_key_hex`、`CrlUpdate.revoked_serial_hex[]`、`CertRenewRequest.current_serial_hex` | 小写 hex（Ed25519 公钥 64 字符；serial 偶数长度、无 `0x`） | 空 = 未提供/无条目；非法 hex 拒收 |
| `*.pinned_spki_sha256`、`EndpointsUpdate.panel_spki_pins[]` | 64 小写 hex（SPKI DER 的 SHA-256） | 空 = 无 pin，仅当策略允许时合法 |
| `UpgradeTask.sha256_hex` / `ed25519_sig_b64` | 64 小写 hex / 标准 base64（64B 签名 = 88 字符） | 空 = 任务非法，拒收 |
| `HopSpec.scheme`、`DiagThroughputRequest.scheme` | 传输标识，区分大小写 | 只接受操作允许的已注册传输。测速要求 `tls` 或 `wss` |
| `HopSpec.grant_id`（`optional`） | UUID 字符串，显式 presence | absent = 本地路由；present 空串非法 |
| `HopSpec.proof`（`optional bytes`） | 1..=256 字节证明 | absent = 无证明；present 空 bytes 非法 |
| `HopSpec.tunnel_credential`、`DiagThroughputRequest.tunnel_credential` | bytes（含秘密，禁止日志输出） | 空 = 无凭据 |
| `EgressRulePolicy.egress_bind_ip`（`optional`） | 规范 IP 文本 | absent = 默认绑定；present 非法拒收 |
| `UpgradeTask.target_os/target_arch` | `linux` 和 `x86_64` 或 `aarch64` | 空 = 契约违例（§4.1.5 拒收），不得解释为任意平台 |
| `ControlEnvelope.correlation_id/reply_to` | 不透明关联字符串 | 空 = 无关联/非回复 |
| `ErrorDetail.code`、`AuthResult.reason`、各 `agent_version/target_version/active_version` | 不透明字符串（code 为命名空间约定值，其余仅作显示） | 空 = 未提供；禁止对 reason 做机器解析 |
| `CertRenew*.csr_pem/cert_pem/ca_bundle_pem` | PEM 文本 | 空 = 缺失，必填位置拒收 |
| 枚举字段（通用） | proto3 枚举，0 = UNSPECIFIED（未设置） | 安全/策略类枚举出现未知数值必须 fail-closed 拒收，禁止当作 UNSPECIFIED 继续执行 |


#### 4.1.8 `EndpointsUpdate` 签名输入字节布局

`panel_signature = Ed25519(panel_key, sign_input)`，其中 `sign_input` 逐字节定义如下；长度前缀一律 `u32be`（4 字节无符号大端序），`u64be`/`i64be` 为 8 字节大端序（`i64be` 为 i64 二补数比特模式）；签名方与验证方必须重算同一字节串，字段不得缺省、换序或裸拼接：

1. 域分隔前缀：ASCII `relvo-v1|endpoints|`（原样字节，无长度前缀、无结尾换行）。
2. `cluster_epoch`（字段 4，string）：`u32be(len(cluster_epoch_utf8)) || cluster_epoch_utf8`。
3. `epoch`（字段 3，uint64 端点更新单调计数）：`u64be(epoch)`。
4. `issued_at_unix`（字段 6，int64）：`i64be(issued_at_unix)`。
5. `agent_endpoints`（字段 1，repeated string）：先写 `u32be(count)`，后按 **wire 顺序**逐项写 `u32be(len)||UTF-8 bytes`；保序且保留重复项，签名方与验证方均不排序、不去重。
6. `panel_spki_pins`（字段 2，repeated string）：先把收到的列表按 UTF-8 字节字典序升序排序并完全去重得到 canonical 列表，再写 `u32be(count)` 并逐项写 `u32be(len)||UTF-8 bytes`；wire 顺序与重复项不影响签名输入。每个 pin 必须为 64 位小写 hex（§4.1.7），非法项必须整条消息拒收，不得从签名输入中剔除后继续验签。
7. 排除字段：`panel_signature`（字段 5）本身不进入 `sign_input`（自引用排除）；其余字段无排除。

拒绝规则（fail-closed，承接 §4.1.1）：`cluster_epoch` 为空、或 `panel_signature` 为空（proto3 中即缺失）时，接收方必须整条拒绝该 `EndpointsUpdate`，不得采纳其 `agent_endpoints` 或 `panel_spki_pins`，不得以 无签名消息更新信任锚；`issued_at_unix` 新鲜度校验（±300s）与当前信任 epoch 绑定校验同样必须执行，任一失败整条拒收。
