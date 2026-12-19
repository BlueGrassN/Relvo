# 社区版性能测试

在社区版仓库根目录运行。测试只在本机的独立网络命名空间内转发流量，结果反映当前机器的回环性能。对比时请记录 CLI 版本、CPU、内核、并发数和测试参数。

## 快速验证

使用 Linux、Python 3.11+、Bash、util-linux、iproute2、nftables 或 iptables。运行网络测试需要创建网络、PID 和挂载命名空间以及配置命名空间内网络的权限。将对应架构的静态版 `relvo` 放进 `PATH`。容量测试还需要 `iperf3`。

```bash
# 离线单元测试，无需安装 relvo 或配置网络
python3 -B -m unittest discover -s bench

# 在独立网络命名空间内使用模拟程序验证对比流程
bash scripts/test-loopback-netns.sh bench --self-test

# 两条 TCP 连接，校验发送与回显内容
bash scripts/test-loopback-netns.sh bench --tool relvo --smoke

# 64 条规则、640 对连接，以及短时 TCP 和 UDP 吞吐量测试
bash scripts/test-capacity.sh smoke --binary "$(command -v relvo)"
```

## 分项测试

| 项目 | 命令 |
| --- | --- |
| TCP 回显对比，需安装所选工具 | `bash scripts/test-loopback-netns.sh bench --tool relvo --tool realm` |
| 低内存模式的空闲常驻内存 | `bash scripts/test-loopback-netns.sh bench --idle-rss` |
| TCP 和 UDP 直连与转发吞吐量 | `bash scripts/test-capacity.sh throughput --binary "$(command -v relvo)"` |
| 并发连接和资源占用 | `bash scripts/test-capacity.sh scale --binary "$(command -v relvo)"` |

TCP 回显测试的速率合计发送和回显字节，单位为 MiB/s。可重复传入 `--tool` 选择 `relvo`、`realm`、`gost`、`frp` 或 `rathole`。吞吐量测试按接收端字节计速，单位为 Gbit/s，输出为 JSON Lines。

`scale` 使用 1 万条规则和 10 万对连接。请在空闲测试机上运行，至少预留 12 GiB 可用内存，文件描述符硬上限需达到 211024。脚本还会检查临时端口和连接跟踪表的剩余容量。
