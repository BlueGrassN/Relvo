# 从现有面板导入直连规则

这些模板创建单目标、固定监听端口的直连路由。先选择来源、工作区和入口，再预览每条规则的监听端口、协议和目标。预览不会写库。提交前请检查新入口的绑定地址、访问策略和配额。确认源站的防护和限额已经在新环境中配置好，再启用流量。

| 选择来源 | 从源面板取得的内容 | 新路由的协议 |
| --- | --- | --- |
| `flux` | Flux-Panel 或 FLVX 剪贴板文本，或 FLVX 1.0 的隧道与规则 JSON | 使用本次选择 |
| `aurora` | 极光单端口 GraphQL 查询的 JSON 响应，限 SOCAT | 保留源协议 |
| `nyanpass` | 三字段 JSON Lines 或 JSON 数组 | 使用本次选择 |
| `nyanpass_legacy` | 旧式四段文本或四字段 JSON 数组 | 使用本次选择 |

**直连 TCP 支持域名，UDP 和 TCP+UDP 必须使用 IPv4 或 IPv6 地址。** 极光 SOCAT 的 `ALL` 也需要 IP 地址。预览拒绝含 UDP 的域名目标，提交时仅包含通过预览的行。请核对目标地址后重新预览。示例中的公网 IP 仅供预览，提交前请换成自己管理的服务地址。

**请勿上传完整数据库、整站备份、账户或凭证。** 文件需使用 UTF-8，最大 1 MiB，最多 2,048 条规则。第三方面板的结构化 JSON 模板只接受下述字段组合，额外字段、重复键、缺少必需字段或未知版本会导致整份文档被拒绝。文件能识别时，预览会逐条报告目标、监听、协议或策略错误。目标端口 25 和受限地址仍受现有校验。外部引用按来源、协议、监听端口与所选入口生成，不会沿用原账户或节点编号。

## 通用 JSON 和 CSV

需要保留每条规则的到期时间、流量上限和上下行速率时，可将已核对的规则整理成下列任一格式。两份示例表示同一条规则，选一份导入即可。

```json
[{"name":"网站","listen_port":18080,"protocol":"tcp","target_host":"example.org","target_port":443,"traffic_limit_bytes":1073741824,"bandwidth_up_bps":8000000,"bandwidth_down_bps":16000000,"expires_at":"2099-01-02T08:00:00+08:00"}]
```

```csv
name,listen_port,protocol,target_host,target_port,traffic_limit_bytes,bandwidth_up_bps,bandwidth_down_bps,expires_at
网站,18080,tcp,example.org,443,1073741824,8000000,16000000,2099-01-02T08:00:00+08:00
```

- 选择 `generic_json` 或 `generic_csv`。必填 `listen_port`、`target_host` 和 `target_port`。可选 `name` 或 `remark`、`listen_host`、`protocol`、`tags` 及上述四个限制字段。协议省略时沿用界面选择，标签在 JSON 中可用字符串数组，在 CSV 中用英文分号分隔。
- 示例额度为 1 GiB，上行 8 Mbps、下行 16 Mbps。速率填比特/秒，填 0 表示该方向不限速。额度按字节填。额度和速率都须是 0 至 9,007,199,254,740,991 的整数，确保浏览器提交时不丢精度。
- 到期时间使用带时区的 RFC 3339 格式。上例对应 UTC 时间 `2099-01-02T00:00:00Z`。留空表示不设到期时间，过期值和缺时区的日期会被拒绝。预览通过后若已到期，提交仍会失败。
- 同一入口内，通用格式、realm 和 GOST 的导入引用由来源、协议、端口和绑定地址决定。改名不会新建另一个监听。入口组或固定节点改变时引用会变化，历史数据的引用保持原值。预览不会自动更新已存在的规则。

## 按工作区分批迁移

1. 按客户和入口分开整理文件，先核对目标工作区、成员、配额策略、计费方向和倍率。导入创建新规则，初始已用量为零，默认不自动重置额度。要延续当前周期，可按原系统的结算结果换算剩余额度并设置到期时间。用完额度或已到期的规则请单独处理。
2. 核对预览中的目标、端口、速率、流量和到期时间。有权创建规则并查看节点与组，且所选入口和协议可用时，预览还会检查端口池、保留端口、已有监听和重复引用。没有可用入口或权限不足时，仅检查文件内容。冲突行不会进入提交列表。预览不预留端口，提交时仍会检查最新占用、权限与配额。
3. 确认节点已同步，分别验证客户请求、目标回包与两端计量。保留原线路供回退。确认结算方式后再切流，避免由两套系统重复扣量。原系统的账户、剩余额度、历史用量和多跳配置不会自动迁移。

## Flux-Panel 与 FLVX

### 剪贴板

将 Flux-Panel 或 FLVX 导出的剪贴板内容保存到文本文件。每行依次写目标、名称和监听端口。剪贴板未包含隧道、启停状态和策略，只适用于已核对的直连规则。

```text
example.org:443|web|18080
```

### FLVX 1.0 局部备份

在 FLVX 设置的导出数据中点“选择并导出”，只选隧道和规则，保存 JSON。不要选择“用户”“节点”等其他内容。导出的 `userName` 和 `userId` 可在本地去除，Relvo 不需要这些信息。

下面是去掉账户、统计和排序信息的最小示例。预览应显示监听端口 18080，目标为 `example.org:443`。

```json
{
  "version": "1.0",
  "exportedAt": 1700000000000,
  "tunnels": [{
    "id": 1, "name": "edge", "type": 1, "status": 1,
    "protocol": "tls", "trafficRatio": 1, "flow": 1,
    "chainTunnels": [{"id": 2, "tunnelId": 1, "chainType": "1", "nodeId": 3, "protocol": "tls", "strategy": "round", "inx": 1}]
  }],
  "forwards": [{
    "id": 4, "name": "web", "tunnelId": 1, "status": 1,
    "remoteAddr": "example.org:443", "strategy": "fifo", "proxyProtocol": 0,
    "forwardPorts": [{"nodeId": 3, "port": 18080}]
  }]
}
```

- 按 `tunnelId` 关联隧道和规则。只接受端口转发，即 `type` 为数字 1。唯一入口的 `chainType` 为字符串 `"1"`，`nodeId` 与唯一一条 `forwardPorts` 匹配。监听端口只从该条的 `port` 获取。
- 隧道和转发规则均须启用，`status` 为 1。入口默认协议中的 `tls` 不指定客户端的 TCP 或 UDP。单入口直连没有中间跳，协议由导入者选择。`inIp` 可以是发布地址列表，不能当成新入口的套接字绑定地址。
- 限定流量倍率为 1，拒绝多目标、代理协议、限速引用和单 IP 连接限制。源用户、流量帐本、计费方向和探测目标不会转移。这个导出器省略了逐端口绑定、总连接数限制等信息，请在源站另行核对。

## 极光 Aurora

使用有权管理该端口的账户，在自有面板的 GraphQL 接口查询一个端口。把下方的 5 替换为端口记录 ID。只保存响应 JSON，无需提供请求头、登录信息或 SQL 备份。

```graphql
query {
  port(id: 5) {
    id serverId num externalNum config isActive
    forwardRule { id portId method isActive config }
  }
}
```

以下示例响应可直接预览。

```json
{"data":{"port":{"id":5,"serverId":2,"num":18080,"externalNum":null,"config":{},"isActive":true,"forwardRule":{"id":3,"portId":5,"method":"SOCAT","isActive":true,"config":{"type":"ALL","remote_address":"1.1.1.1","remote_port":443}}}}}
```

端口查询返回端口和关联规则。两者均须启用，端口 ID 须一致。`externalNum` 只能为 `null` 或等于 `num`。拒绝限速、配额、到期时间、单独指定的 `remote_ip` 和其他转发方式。

使用 SOCAT 时，`num` 是实际监听端口，`TCP`、`UDP` 和 `ALL` 分别映射为 TCP、UDP 和 TCP+UDP。上例预览应显示 TCP+UDP 和目标 `1.1.1.1:443`，不受本次默认协议影响。备注为 `Aurora 18080`。源端口的说明、用户和其他服务器设置没有纳入查询。

## NyanPass

[NyanPass 批量规则说明](https://nyanpass.pages.dev/reference/forward_rule/)将旧格式定义为仅供输入的四段文本，新格式才支持批量导出。新版 JSON 用 `listen_port` 为 0 表示随机端口，Relvo 要求固定端口。

**旧版文本**选择 `nyanpass_legacy`。

```text
web#18080#example.org#443
```

**旧规则 JSON 模板**同样选择 `nyanpass_legacy`。这是 Relvo 为上述四段文本定义的等价转换格式，样本为本地合成。原工具未声明提供旧版 JSON 导出。请仅将这四个字段按以下数组格式填写，两个端口均为整数，一个对象对应一条规则。数组中的位置用于定位错误行。

```json
[{"name":"web","listen_port":18080,"target_host":"example.org","target_port":443}]
```

**三字段 JSON** 选择 `nyanpass`。只支持名称、数字监听端口和仅含一个目标的 `dest` 数组。每行一个完整对象。Relvo 还接受这些对象组成的非空 JSON 数组，网页提供两种下载样本。含 `example.org` 的示例选择 TCP 即可预览全部规则。旧版与新版选择器分开，均使用导入者选择的协议和入口。

```jsonl
{"dest":["example.org:443"],"listen_port":18080,"name":"web"}
{"dest":["1.1.1.1:53"],"listen_port":18081,"name":"DNS"}
```

导入器拒绝带高级设置、状态、隧道或策略的扩展导出。请勿为了通过校验删除这些设置。
