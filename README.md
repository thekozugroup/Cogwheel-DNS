<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-paper.svg">
    <img src="docs/assets/logo-ink.svg" width="88" height="88" alt="">
  </picture>
  <h1>Cogwheel DNS</h1>
  <p><strong>Block ads and trackers across your home network.</strong></p>
  <a href="https://github.com/thekozugroup/Cogwheel-DNS/releases/latest"><img src="https://img.shields.io/github/v/release/thekozugroup/Cogwheel-DNS?style=flat-square&amp;color=1760b8" alt="Latest release"></a>
  <a href="https://github.com/thekozugroup/Cogwheel-DNS/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/thekozugroup/Cogwheel-DNS/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="Main branch checks"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024-242830?style=flat-square&amp;logo=rust" alt="Rust 2024"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-267555?style=flat-square" alt="MIT license"></a>
  <p>
    <a href="#quick-start">Quick start</a> ·
    <a href="docs/USING.md">User guide</a> ·
    <a href="docs/README.md">Documentation</a> ·
    <a href="#repository-layout">Repository layout</a> ·
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

Cogwheel is a self-hosted DNS filter for Linux. Run it on a Raspberry Pi, a home server
or an Unraid box. Devices that use it for DNS get the same blocklists, including TVs and
consoles. The local dashboard shows which device asked for a domain, why it was blocked
and how to allow it again.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshot-overview-dark.png">
  <img src="docs/assets/screenshot-overview.png" width="100%" alt="Cogwheel Overview with protection status, blocked queries, hourly traffic, device counts and the DNS address">
</picture>

*Overview in this checkout, shown with sample data.* [Dark theme](docs/assets/screenshot-overview-dark.png) · [Live activity](docs/assets/screenshot-activity.png) · [Phone](docs/assets/screenshot-mobile.png)

> [!WARNING]
> **Keep Cogwheel on a trusted network.** The dashboard and API have no login. Anyone
> who can reach them can read query history and change filtering. Keep DNS and the
> dashboard off the public internet. Read the [security guide](SECURITY.md) before installing.

## Features

- **See what's happening.** Inspect the last 24 hours in Overview. Filter the live Activity log by device, domain or verdict.
- **Fix a broken site.** Use **Why?** on a query and allow the name for one device or the whole household. A timed pause resumes automatically.
- **Choose what to block.** Subscribe to built-in or custom lists, set per-device exceptions and test a name against the current policy.
- **Control your data.** History stays in local SQLite. The default limit is seven days or 250,000 rows. [Disable raw logging](docs/USING.md#what-is-recorded-and-for-how-long) to keep hourly counts only.
- **Choose your upstream.** Use plain DNS or [configure DNS over TLS or HTTPS](docs/DEPLOYMENT.md#91-encrypting-queries-to-the-upstream-resolver). Optional [AI review](docs/USING.md#ai-review-if-your-household-turns-it-on) is off by default. Enabling it sends domain and site names to OpenRouter and the selected provider.

Cogwheel filters DNS requests that reach it. A browser with its own encrypted resolver
can bypass it. Ads served from the same domain as the content can be difficult to block
without breaking the page.

## Quick start

The installer pulls the **[latest published release](https://github.com/thekozugroup/Cogwheel-DNS/releases/latest)**.
To try the dashboard shown above before its release, [run this checkout locally](#run-from-source).

### Install on Linux

Use a 64-bit `x86_64` or `aarch64` host with a reserved LAN address, Docker 24+ and
Compose v2.24+. Reserve TCP port 8080 for the dashboard and UDP and TCP port 53 for DNS.
The installer needs root to manage the DNS port. It can change
`systemd-resolved` and `/etc/resolv.conf`. [Review the installer](scripts/install.sh)
and inspect its Compose project first.

```sh
curl -fsSL https://raw.githubusercontent.com/thekozugroup/Cogwheel-DNS/main/scripts/install.sh -o install.sh
sh install.sh --print-compose
```

When ready, run `sudo sh install.sh`. It creates the project under `/etc/cogwheel`,
starts the container and checks that DNS answers. Keep the addresses it prints.

Other install guides cover [Raspberry Pi](docs/QUICKSTART.md#raspberry-pi),
[Unraid](docs/QUICKSTART.md#unraid), [Compose from a clone](docs/QUICKSTART.md#docker-compose-from-a-clone)
and [native Linux with systemd](docs/QUICKSTART.md#without-docker).

### Try one device first

1. **Open the dashboard.** For a host at `192.168.1.10`, browse to `http://192.168.1.10:8080`. In **Lists**, check that the starter list downloaded and has rules.
2. **Set DNS on one device.** Save the old setting. Look under **Connect your devices** on Overview, or expand **DNS server** after queries arrive. Use the IP, for example `192.168.1.10`. DNS uses port 53. Leave the web port and `http://` out of this field.
3. **Check the result.** Visit a new site and look for the device's query in **Activity**. Open a row's menu and select **Why?** to inspect the decision.
4. **Roll out when ready.** Save your router's old DNS settings, then [advertise Cogwheel over DHCP](docs/DEPLOYMENT.md#6-pointing-your-router-at-cogwheel). Account for IPv6 and renew client leases.

To undo the change, restore the old DNS settings and renew the leases **before**
stopping Cogwheel. See [troubleshooting](docs/DEPLOYMENT.md#8-troubleshooting),
[upgrades and rollback](docs/DEPLOYMENT.md#10-upgrades-and-rollback) or [uninstall](docs/DEPLOYMENT.md#12-uninstall).

## Repository layout

Run the commands below from the repository root.

| Path | What lives here |
| --- | --- |
| [`apps/cogwheel-web/`](apps/cogwheel-web/) | Dashboard, accessible controls, API client and web tests |
| [`apps/cogwheel-server/`](apps/cogwheel-server/) | Rust application, HTTP API, live events, static files and scheduled updates |
| [`crates/cogwheel-dns-core/`](crates/cogwheel-dns-core/) | DNS listeners, upstream forwarding and response cache |
| [`crates/cogwheel-policy/`](crates/cogwheel-policy/) | Matching, protected names and rule precedence |
| [`crates/cogwheel-lists/`](crates/cogwheel-lists/) | Blocklist downloads, parsing and indexing |
| [`crates/cogwheel-storage/`](crates/cogwheel-storage/) | SQLite schema, migrations and retention |
| [`deploy/`](deploy/) | systemd service and Unraid template |
| [`scripts/`](scripts/) | Install, update checks, verification and benchmarks |
| [`docs/`](docs/) | Task guides, configuration, architecture, design and decisions |

## Technical stack

One Rust server runs Hickory DNS and Axum, stores state in SQLite and serves the
React 19 dashboard from the same origin. The web build uses TypeScript, Vite,
Tailwind CSS 4 and Ark UI. Icons and fonts ship with the app.
[Architecture](docs/ARCHITECTURE.md) traces a query from client to answer.

## Run from source

With [rustup](https://rustup.rs/) and an up-to-date Node.js 22, build the
dashboard and run a development instance on unprivileged loopback ports.
Cloning selects the default branch. To try a change under review, switch to its
branch before building. In an existing checkout, start with the first npm command.

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
npm --prefix apps/cogwheel-web ci
npm --prefix apps/cogwheel-web run build
COGWHEEL_PROFILE=dev cargo run --locked -p cogwheel-server
```

Open [the local dashboard](http://127.0.0.1:30080). To generate one lookup from
another terminal, run `dig @127.0.0.1 -p 30053 example.com`. Your router settings
can stay as they are. For hot reload see the [web development guide](apps/cogwheel-web/README.md).

## Development checks

```sh
sh scripts/verify.sh --list
sh scripts/verify.sh
```

[Contributing](CONTRIBUTING.md) covers prerequisites and skipped checks.
The [browser tests](apps/cogwheel-web/README.md#check-a-change) run against sample data.
[Report security issues privately](SECURITY.md).

## License

[MIT](LICENSE) © The Kozu Group
