<div align="center">
  <a href="https://relvo.boot.im/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/brand/relvo-logo-dark.svg">
      <img src="web/src/assets/brand/relvo-logo.svg" width="235" alt="Relvo">
    </picture>
  </a>

  <p><em>Relvo 社区版 · 开源、自托管的 TCP / UDP 转发平台</em></p>
  <p>在一个面板里管理多台 Linux 服务器，配置端口转发和加密隧道，查看线路状态与流量用量。</p>

  <a href="LICENSE"><img src="https://img.shields.io/github/license/BlueGrassN/Relvo" alt="AGPL-3.0"></a>
  <a href="https://github.com/BlueGrassN/Relvo/actions/workflows/ci.yml"><img src="https://github.com/BlueGrassN/Relvo/actions/workflows/ci.yml/badge.svg?branch=main" alt="Relvo CI"></a>
  <a href="https://github.com/BlueGrassN/Relvo/releases/latest"><img src="https://img.shields.io/badge/Linux-AMD64%20%7C%20ARM64-555555?logo=linux&amp;logoColor=white" alt="Linux AMD64 / ARM64"></a>
  <a href="https://github.com/BlueGrassN/Relvo/stargazers"><img src="https://img.shields.io/github/stars/BlueGrassN/Relvo?style=flat&amp;color=%23ED8936&amp;logo=github" alt="Stars"></a>
  <a href="https://github.com/BlueGrassN/Relvo/forks"><img src="https://img.shields.io/github/forks/BlueGrassN/Relvo?style=flat&amp;color=%237251ED&amp;logo=github" alt="Forks"></a>

🌐 [官方网站](https://relvo.boot.im/)　·　📖 [使用教程](https://relvo.boot.im/docs/community/)　·　📦 [下载最新版](https://github.com/BlueGrassN/Relvo/releases/latest)　·　💬 [问题反馈](https://github.com/BlueGrassN/Relvo/issues)

**简体中文**　|　[English](README_EN.md)

</div>

---

## 一键安装

[v0.2.0 更新说明](docs/releases/v0.2.0.md)

> **正在使用 v0.1.0？** v0.2.0 的控制协议从 2 升至 5，两个版本的面板和 Agent 不能混用。请先验证完整备份，再用空数据库和独立目录全新部署，重新注册节点。请勿在旧实例上直接运行下方命令。详见[切换与回滚指南](deploy/UPGRADING.md)。

在全新的 **Linux AMD64 或 ARM64** 主机上以 root 身份执行以下命令。安装器需要 systemd、OpenRC 或 procd，会自动识别架构，下载最新稳定版面板，校验 SHA-256 后启动服务。也可以[从源码构建](https://relvo.boot.im/docs/community/#build)。

```sh
curl -fsSL https://relvo.boot.im/install.sh | sh
```

> 第一次使用？从[查看初始账号](https://relvo.boot.im/docs/community/#install)开始，配置好 [HTTPS](https://relvo.boot.im/docs/community/#https) 后，就可以在面板里[添加节点](https://relvo.boot.im/docs/community/#agent)了。面板包已包含两种架构的节点程序。

---

## 功能简介

把网站接到一台新的公网服务器上，或让没有公网 IP 的内网主机接收访问请求，都可以从一条转发规则开始。你只需选好入口、端口和目标服务，就能在面板里看到哪些节点已应用规则。

### 连接你的服务

- **端口转发**　将入口的 TCP 或 UDP 端口转发到指定服务。例如，将入口的 `23001` 端口转到网站的 `443` 端口。[创建第一条规则](https://relvo.boot.im/docs/community/#rule)
- **按域名分流**　同一工作区内，多个单目标 TCP 直连规则可以共用一个入口地址和端口。Relvo 根据 TLS 握手中的精确域名选择目标，证书留在各自的源站。[配置同端口 SNI 分流](https://relvo.boot.im/docs/community/#sni)
- **加密隧道**　通过 TLS、WSS 或 CDN-WSS 串联入口、中转和出口节点，最多支持三跳。[选择转发路径](https://relvo.boot.im/docs/community/#routes)
- **反向连接**　内网出口可以通过单跳 TLS 主动连接公网入口，无需在内网侧开放隧道监听端口。[接入内网服务](https://relvo.boot.im/docs/community/#reverse)

### 管理节点与流量

- **节点管理**　按用途分组，查看节点在线状态、规则同步进度和活跃连接。[检查入口和逐段延迟，测量隧道速度](docs/diagnostics.md)。
- **限速与配额**　分别限制每条规则的上传、下载速率，按周期分配流量并查看用量趋势。
- **规则迁移**　支持 realm、GOST v3、Flux / FLVX、极光、NyanPass 和通用 JSON / CSV 的[部分直连规则格式](docs/import-examples.md)。预览确认后再保存。
- **加密备份**　定时将备份发送至 S3、WebDAV 或 Telegram，支持恢复前校验。

---

## 面板预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/3-dark.webp">
  <img src="web/src/assets/theme-previews/3-light.webp" alt="Relvo 社区版面板，展示在线节点、活跃连接、流量趋势和节点用量排名" width="100%">
</picture>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/1-dark.webp">
    <img src="web/src/assets/theme-previews/1-light.webp" alt="晴屿面板的带宽趋势和流量分布" width="49%">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/2-dark.webp">
    <img src="web/src/assets/theme-previews/2-light.webp" alt="星轨面板的节点分布与延迟" width="49%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/4-dark.webp">
    <img src="web/src/assets/theme-previews/4-light.webp" alt="印刻面板的实时带宽与节点状态" width="49%">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/5-dark.webp">
    <img src="web/src/assets/theme-previews/5-light.webp" alt="脉流面板的实时流向与转发规则" width="49%">
  </picture>
</p>

## 帮助与支持

[常见问题](https://relvo.boot.im/docs/community/#faq) · [限速与配额](https://relvo.boot.im/docs/community/#limits) · [导入规则](https://relvo.boot.im/docs/community/#import) · [备份与升级](https://relvo.boot.im/docs/community/#backup) · [提交问题](https://github.com/BlueGrassN/Relvo/issues)

Relvo 社区版使用 [AGPL-3.0](LICENSE) 开源许可。
