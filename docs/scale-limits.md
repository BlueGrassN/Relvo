# 转发进程的容量边界

要在自己的 Linux 主机上测量并发连接、内存和吞吐量，请参阅[社区版性能测试](../bench/USAGE.md)。

## 文件描述符

独立 CLI 和社区版 Agent 在启动转发前，都会调用 `raise_nofile_limit(u64::MAX)`，将当前进程的 `RLIMIT_NOFILE` 软限制提高到继承的硬限制。该操作只在软限制较低时执行，保持硬限制和主机设置不变。若系统拒绝提额，实际值可能低于预期。启动日志的 `soft_limit`、`hard_limit` 和运行中进程的 `/proc/<pid>/limits` 可用于核对。

- 在启动程序的 Bash 中运行 `ulimit -Sn` 和 `ulimit -Hn` 可查看继承前的软、硬限制。受服务管理器托管时，以服务进程的实际值为准。
- 服务安装使用的 [systemd 模板](../crates/relvo-agent/src/service/render.rs) 指定 `LimitNOFILE=1048576`。同一文件内的 OpenRC 和 procd 模板沿用服务管理器的限制。若硬限制不足，需要由管理员在启动环境中调整。
- 一条已建立的直连 TCP 转发通常占用两个套接字。10 万条并发直连至少需要 20 万个套接字描述符。此外还要为监听器、按需租借的管道、日志和控制通道等预留空间。负载端和目标端另有开销。
- 同一源地址到同一目标地址和端口的连接数受可用临时端口影响。还需核对系统文件表、套接字内存、进程内存预算和规则的连接配额。[来源地址计数表](../crates/relvo-core/src/guard/occupancy.rs)在单个准入域同时跟踪至多 65,536 个不同源 IP。同一 IP 可建立多条连接，受规则并发限制约束。

## Agent 节点间隧道的并发上限

默认每个 Agent 最多同时占用 256 个入站隧道处理槽位，所有 TLS、WSS 等隧道监听共享这一上限，并在规则更新或监听重建期间保留该预算。握手、活跃连接及等待入站的监听任务占用槽位；认证后停放的反向回连有独立的有界预算。达到上限时，新连接等待槽位，不会取消已建立的连接，但拨号方的握手超时仍然生效。直连业务、规则并发配额及 UDP Mux 内部会话上限是独立的限制。

对于确实需要较多入站隧道连接且内存、CPU 和文件描述符足够的中继或出口节点，在实际 Agent 配置（通常为 `/etc/relvo/agent.toml`）的**顶层**（在 `[identity]` 等表之前）设置后重启该 Agent：

```toml
tunnel_max_connections = 512
```

配置范围为 1–16,384，且不得少于配置的隧道监听数。缺省仍为 256；不接受 0 表示无限制。启动日志 `configured node tunnel concurrency cap` 记录所选值；启用 `relvo_core::tunnel_server::diagnostic=debug` 日志后，`tunnel admission waiting for a concurrency slot` 表明准入正在等待槽位。监听空闲时也可能预留一个槽位，因此配置值略高于实际预期连接数，并留足握手和其他负载的余量。提升上限不等于提升线路带宽；应结合文件描述符、内存、CPU 和真实负载逐步提高。

需要独立验证大于 256 条的隧道连接，请在 Linux 安装 Python、OpenSSL 和支持用户/网络命名空间的 `unshare`，构建 Panel 与 Agent 二进制，然后运行 `python3 scripts/test-tunnel-capacity.py --panel TARGET/debug/relvo-panel --agent TARGET/debug/relvo-agent`（将 `TARGET` 替换为 Cargo 的实际输出目录）。该测试在隔离回环网络中对 280 条同时存活的加密转发流进行两次独立挑战响应。

## 独立 CLI 的规则文件

[规则加载器](../crates/relvo-cli/src/config.rs)按字节限制 UTF-8 TOML。标准档上限为 4 MiB（4,194,304 字节），低内存档为 1 MiB（1,048,576 字节）。达到上限仍可加载，超出一个字节即拒绝。读取最多探测上限外的一个字节。信任材料和 Agent 配置各自沿用原有上限。

`--low-memory` 强制低内存档。自动检测时，有效内存不超过 256 MiB 或无法可靠判断时采用低内存档。Linux 以 `/proc/meminfo` 的 `MemTotal` 为起点，根据 `/proc/self/cgroup` 从 `/sys/fs/cgroup` 逐级读到当前进程所在的 cgroup v2，取各层有效 `memory.max` 与主机总内存中的最小值。未设上限的 `max` 或未启用内存控制器的层级不会抵消父级限制。例如，systemd 服务自身不限额、所属 slice 的 `MemoryMax=128M` 时，服务仍会选择低内存档。没有 cgroup v2 限额时按主机总内存判断。安装 CLI 服务的配置预检按安装时的自动检测结果执行，启动服务时按运行环境重新判断。TOML 解析和每条规则的运行状态都需要额外内存，文件大小上限不代表进程内存上限。

在会自动分配透明大页（THP）的 Linux 主机上，稀疏分配也可能占用多个完整大页。低内存档启动时会尝试为当前进程禁用 THP，后续子进程继承该设置。内核不支持或拒绝请求时仍使用低内存档的缓冲和并发限制。标准档保留进程原有设置。两种模式均不修改系统配置。

长域名、跳点和策略会增加文件大小。实际可加载的规则数量取决于配置内容，能同时运行的规则数量还受可用端口、文件描述符和内存限制。
