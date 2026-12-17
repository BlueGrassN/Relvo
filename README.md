<p align="center">
  <a href="https://relvo.boot.im/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/brand/relvo-logo-dark.svg">
      <img src="web/src/assets/brand/relvo-logo.svg" width="220" alt="Relvo">
    </picture>
  </a>
</p>

# Relvo 社区版

Relvo 是一款开源、自托管的 TCP / UDP 转发平台。你可以在一个网页面板里管理多台 Linux 服务器，设置流量从哪里进入、经过哪些节点、最终送到哪个服务。

例如，你有一台公网服务器和一台没有公网 IP 的内网主机。用公网服务器做入口，让内网主机主动回连，就能通过公网入口访问内网服务。证书、节点和转发规则都由你自己管理。

[官网](https://relvo.boot.im/) · [社区版使用教程](https://relvo.boot.im/docs/community/) · [下载最新版](https://github.com/BlueGrassN/Relvo/releases/latest) · [English](README_EN.md)

## 一键安装面板

在 Linux **AMD64 或 ARM64** 主机上，以 root 身份复制执行下面整段命令。安装器会自动识别架构、下载最新正式版、校验文件并启动面板。

```sh
base=https://github.com/BlueGrassN/Relvo/releases/latest/download && \
file=$(mktemp) && curl -fsSL --proto '=https' "$base/install.sh" -o "$file" && \
sh "$file" --component panel --mirror "$base" && rm -- "$file"
```

安装后，按[首次登录与 HTTPS 配置](https://relvo.boot.im/docs/community/#install)获取初始账号并设置访问地址。之后在面板里[添加节点](https://relvo.boot.im/docs/community/#agent)，就可以[创建第一条转发规则](https://relvo.boot.im/docs/community/#rule)。

## 社区版能做什么

| 使用场景 | Relvo 提供的功能 |
| --- | --- |
| 管理多台服务器 | 在面板生成节点安装命令，按用途分组，逐台查看在线状态和规则是否已同步。 |
| 转发端口 | 将入口端口指向目标服务。两台服务器之间需要中转时，可用 TLS 或 WSS 加密隧道，最多支持三跳。 |
| 让多个网站共用 443 端口 | 在单目标 TCP 直连规则中，按 TLS 握手里的域名分流。证书保留在各自的源站。 |
| 控制流量用量 | 查看活跃连接和流量趋势，分别限制上传与下载速率，设置周期流量配额。 |
| 迁移和备份 | 导入已有的 realm、gost 直连规则，保存前先预览。支持定时将加密备份发送到 S3、WebDAV 或 Telegram。 |

## 面板预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/3-dark.webp">
  <img src="web/src/assets/theme-previews/3-light.webp" alt="Relvo 社区版面板预览" width="100%">
</picture>

社区版采用 [AGPL-3.0](LICENSE) 开源许可。遇到问题可以查阅[常见问题](https://relvo.boot.im/docs/community/#faq)或[提交反馈](https://github.com/BlueGrassN/Relvo/issues)。
