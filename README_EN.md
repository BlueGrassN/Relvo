<p align="center">
  <a href="https://relvo.boot.im/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/brand/relvo-logo-dark.svg">
      <img src="web/src/assets/brand/relvo-logo.svg" width="220" alt="Relvo">
    </picture>
  </a>
</p>

# Relvo Community Edition

Relvo is an open-source, self-hosted platform for TCP and UDP forwarding. From one dashboard, you can manage multiple Linux servers and choose where traffic enters, which nodes it passes through, and which service receives it.

For example, you can reach a service on a private network through a public server. Use the public server as the entry node and let the private host connect back to it. The private host needs no public IP address.

[Website](https://relvo.boot.im/) · [Community guide](https://relvo.boot.im/docs/community/) · [Download the latest release](https://github.com/BlueGrassN/Relvo/releases/latest) · [中文](README.md)

## Install the panel

Paste this block into a root shell on an **AMD64 or ARM64 Linux** host. The installer detects the architecture, downloads the latest stable release, verifies the files, and starts the panel.

```sh
base=https://github.com/BlueGrassN/Relvo/releases/latest/download && \
file=$(mktemp) && curl -fsSL --proto '=https' "$base/install.sh" -o "$file" && \
sh "$file" --component panel --mirror "$base" && rm -- "$file"
```

Follow the [first login and HTTPS guide](https://relvo.boot.im/docs/community/#install) to find your initial credentials and configure the panel address. Then [add a node](https://relvo.boot.im/docs/community/#agent) and [create your first rule](https://relvo.boot.im/docs/community/#rule).

## What you can do

| Task | How Relvo helps |
| --- | --- |
| Manage servers | Generate a node installation command, organize nodes into groups, and check which nodes are online and have applied a rule. |
| Forward ports | Connect a listening port to a service. For longer routes, use encrypted TLS or WSS tunnels with up to three hops. |
| Share port 443 across sites | Route direct, single-target TCP rules by the hostname in the TLS handshake. Each site keeps its certificate on its own server. |
| Manage usage | Monitor active connections and traffic trends, set separate upload and download limits, and assign traffic quotas per period. |
| Migrate and back up | Preview supported direct rules from realm or gost before importing them. Schedule encrypted backups to S3, WebDAV, or Telegram. |

## Dashboard preview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/theme-previews/3-dark.webp">
  <img src="web/src/assets/theme-previews/3-light.webp" alt="Relvo Community Edition dashboard preview" width="100%">
</picture>

Relvo Community Edition is licensed under [AGPL-3.0](LICENSE). See the [FAQ](https://relvo.boot.im/docs/community/#faq) or [report an issue](https://github.com/BlueGrassN/Relvo/issues).
