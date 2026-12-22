<div align="center">
  <a href="https://relvo.boot.im/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/brand/relvo-logo-dark.svg">
      <img src="web/src/assets/brand/relvo-logo.svg" width="235" alt="Relvo">
    </picture>
  </a>

  <p><em>Relvo Community Edition · Open-source, self-hosted TCP and UDP forwarding</em></p>
  <p>Manage Linux servers, configure port forwarding and encrypted tunnels, and monitor traffic from one dashboard.</p>

  <a href="LICENSE"><img src="https://img.shields.io/github/license/BlueGrassN/Relvo" alt="AGPL-3.0"></a>
  <a href="https://github.com/BlueGrassN/Relvo/actions/workflows/ci.yml"><img src="https://github.com/BlueGrassN/Relvo/actions/workflows/ci.yml/badge.svg?branch=main" alt="Relvo CI"></a>
  <a href="https://github.com/BlueGrassN/Relvo/releases/latest"><img src="https://img.shields.io/badge/Linux-AMD64%20%7C%20ARM64-555555?logo=linux&amp;logoColor=white" alt="Linux AMD64 / ARM64"></a>
  <a href="https://github.com/BlueGrassN/Relvo/stargazers"><img src="https://img.shields.io/github/stars/BlueGrassN/Relvo?style=flat&amp;color=%23ED8936&amp;logo=github" alt="Stars"></a>
  <a href="https://github.com/BlueGrassN/Relvo/forks"><img src="https://img.shields.io/github/forks/BlueGrassN/Relvo?style=flat&amp;color=%237251ED&amp;logo=github" alt="Forks"></a>

🌐 [Website](https://relvo.boot.im/)　·　📖 [User guide](https://relvo.boot.im/docs/community/)　·　📦 [Latest release](https://github.com/BlueGrassN/Relvo/releases/latest)　·　💬 [Issues](https://github.com/BlueGrassN/Relvo/issues)

[简体中文](README.md)　|　**English**

</div>

---

## Quick install

[v0.2.0 release notes](docs/releases/v0.2.0.md)

> **Running v0.1.0?** v0.2.0 changes the control protocol from revision 2 to 5. Panels and Agents from these releases cannot work together. Verify a full backup, deploy with an empty database and separate directories, then enroll your nodes again. Do not run the command below over an existing installation. See [deployment and rollback](deploy/UPGRADING.md#moving-to-v020).

For a fresh install, run this command as root on **AMD64 or ARM64 Linux** with systemd, OpenRC or procd. The installer detects the architecture, downloads the latest stable panel, checks its SHA-256 digest and starts the service. You can also [build from source](https://relvo.boot.im/docs/community/#build).

```sh
curl -fsSL https://relvo.boot.im/install.sh | sh
```

> New to Relvo? [Find your initial credentials](https://relvo.boot.im/docs/community/#install), [set up HTTPS](https://relvo.boot.im/docs/community/#https), and [add a node](https://relvo.boot.im/docs/community/#agent). The panel includes node software for both architectures.

---

## Features

Start with one rule to put a website behind a new public server or reach a service on a private network. Choose an entry node, a port, and a destination. The dashboard shows which nodes have applied your changes.

### Connect your services

- **Port forwarding.** Forward TCP or UDP traffic to a service. For example, route port `23001` on the entry node to port `443` on your web server. [Create your first rule](https://relvo.boot.im/docs/community/#rule)
- **Hostname routing.** Direct TCP rules with one target each can share an address and port in the same workspace. Relvo matches the exact TLS server name. Each site keeps its own certificate. [Set up SNI routing](https://relvo.boot.im/docs/community/#sni)
- **Encrypted tunnels.** Connect entry, relay, and exit nodes over TLS, WSS, or CDN-WSS with up to three hops. [Choose a route](https://relvo.boot.im/docs/community/#routes)
- **Reverse connections.** Let an exit node on a private network connect back to a public entry node over a single TLS hop without opening an inbound tunnel port. [Connect a private service](https://relvo.boot.im/docs/community/#reverse)

### Manage nodes and traffic

- **Node management.** Group servers by purpose and track node health, rule synchronization, and active connections. [Check listeners, measure latency and test tunnel throughput](docs/diagnostics.md).
- **Rate limits and quotas.** Set upload and download limits independently for each rule. Assign recurring quotas and track usage over time.
- **Rule migration.** Preview [supported direct rules](docs/import-examples.md) from realm, GOST v3, Flux / FLVX, Aurora, NyanPass or generic JSON / CSV before importing.
- **Encrypted backups.** Schedule backups to S3, WebDAV, or Telegram and verify them before restoring.

---

## Dashboard preview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/3-dark.webp">
  <img src="web/src/assets/theme-previews/3-light.webp" alt="Community dashboard with online nodes, active connections, traffic trends, and usage by node" width="100%">
</picture>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/1-dark.webp">
    <img src="web/src/assets/theme-previews/1-light.webp" alt="Coast dashboard with bandwidth trends and traffic distribution" width="49%">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/2-dark.webp">
    <img src="web/src/assets/theme-previews/2-light.webp" alt="Orbit dashboard with node locations and latency" width="49%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/4-dark.webp">
    <img src="web/src/assets/theme-previews/4-light.webp" alt="Grid dashboard with live bandwidth and node status" width="49%">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/5-dark.webp">
    <img src="web/src/assets/theme-previews/5-light.webp" alt="Flux dashboard with live traffic flows and forwarding rules" width="49%">
  </picture>
</p>

## Help and support

[FAQ](https://relvo.boot.im/docs/community/#faq) · [Rate limits](https://relvo.boot.im/docs/community/#limits) · [Import rules](https://relvo.boot.im/docs/community/#import) · [Backups and upgrades](https://relvo.boot.im/docs/community/#backup) · [Report an issue](https://github.com/BlueGrassN/Relvo/issues)

Relvo Community Edition is licensed under [AGPL-3.0](LICENSE).
