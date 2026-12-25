# Quick start

Cogwheel runs a DNS resolver and a local dashboard on a Linux host. Start with
one device, check that its queries appear and then decide whether to use it for
the rest of your network.

> [!WARNING]
> The web dashboard and API have no login. Anyone who can reach them can
> read your household's DNS history and change filtering. Restrict access
> to trusted clients and keep ports 53 and 8080 off the public internet.
> Read [Security](../SECURITY.md) before installing.

| Install path | What you get |
| --- | --- |
| [Linux with Docker](#linux-with-docker) | A managed Compose project using the latest release |
| [Raspberry Pi](#raspberry-pi) | The Linux install with storage and hardware checks |
| [Unraid](#unraid) | A template for the Docker tab |
| [Docker Compose from a clone](#docker-compose-from-a-clone) | Your own stack with a released image or a source build |
| [Without Docker](#without-docker) | A native systemd service |

After startup, [connect your first device](#connect-your-first-device).
For local development, [use loopback ports](../README.md#run-from-source).

## What you need first

1. **A 64-bit Linux host** — `x86_64` or `aarch64`. On a Raspberry Pi that means
   the 64-bit OS; there is no 32-bit build. The installer and Compose paths use
   Docker 24+ and Docker Compose v2.24+ for optional environment files.
   Unraid uses its own Docker integration.

2. **A fixed address for that host.** Every device on the network is about to
   be told *"your DNS server lives at this address"*, and if the address moves
   later, name resolution stops for the whole house until you notice.

   The reliable way is a reservation made on the router, so the host cannot
   disagree with it: router admin page → *DHCP* or *LAN* → *Address
   reservation*, *Static lease* or *DHCP binding*, depending on the make. Bind
   the host's MAC address — `ip link` prints it — to an address outside the
   DHCP pool. Setting a static address on the host itself also works, as long
   as it is one the router will not hand to something else later.

   Doing this first takes two minutes; doing it afterwards means redoing the
   router step.

3. **Root on that host**, because binding port 53 and repairing the host's own
   resolver configuration both need it. The standard installation uses
   UDP and TCP port 53 for DNS and TCP port 8080 for the dashboard.

About 200 MB of disk for the image, plus room for the database — a household's
seven days of query log is tens of megabytes, not gigabytes.

---

## Linux with Docker

Use a new working directory on the host. [Review the script](../scripts/install.sh)
and preview the generated project without making persistent changes.

```sh
curl -fsSL https://raw.githubusercontent.com/thekozugroup/Cogwheel-DNS/main/scripts/install.sh -o install.sh
less install.sh
sh install.sh --print-compose
```

The installer pulls the latest released image. It can disable the
`systemd-resolved` stub and change `/etc/resolv.conf`. When ready, run
`sudo sh install.sh`. The installer performs these checks and changes in order.

1. Checks the OS, the CPU architecture and that Docker is running.
2. Finds whatever already owns port 53 and deals with it. On the common case —
   `systemd-resolved`'s stub listener — it disables the stub *and* repairs
   `/etc/resolv.conf`, so the host itself can still resolve names. If a real DNS
   server holds the port (`dnsmasq`, BIND, `unbound`), it stops and tells you,
   because silently disabling someone's DNS server is not a decision an
   installer gets to make.
3. Writes a Compose project to `/etc/cogwheel` and starts it.
4. Waits for the container to report healthy, then **proves the resolver answers
   a real query** before it claims success.
5. Rolls everything back if any of that fails — including the resolver changes,
   so the host is left as it was found. Your data volume is never deleted
   automatically.

It finishes by printing the two lines that matter:

```
  Cogwheel is running.

  Web UI        http://192.168.1.10:8080
  DNS server    192.168.1.10 port 53
```

Write that address down. It is the one you are about to put in your router.

Run `sh install.sh --help` for optional settings such as a custom DNS port,
network mode or upstream. The installed script is at `/etc/cogwheel/install.sh`.
Read [the network options](DEPLOYMENT.md#5-networking-host-vs-bridge-and-why-it-decides-a-feature)
before using bridge mode. For removal, [restore client DNS first](DEPLOYMENT.md#12-uninstall).

**You do not need the installer again.** It bootstraps a Compose project and
then gets out of the way; upgrading is
[two Compose commands](DEPLOYMENT.md#10-upgrades-and-rollback) from `/etc/cogwheel`,
the same two as any other Compose install of Cogwheel.

→ [Connect your first device](#connect-your-first-device)

---

## Raspberry Pi

A Pi 5 is the reference target — every performance figure in this repository was
taken with one in mind. The install is the [Linux one](#linux-with-docker); four
things are worth knowing that are specific to a Pi.

1. **64-bit OS.** Raspberry Pi OS still ships a 32-bit image, and there is no
   32-bit Cogwheel build. Check with `uname -m`: `aarch64` is right, `armv7l`
   means you are on the wrong image and no amount of troubleshooting will fix
   it.

2. **Reserve its address on the router before you start.** A Pi that gets a new
   lease after a power cut takes the household's DNS with it.

3. **Port 53 is almost certainly taken** by `systemd-resolved`, on a stock
   Raspberry Pi OS. The one-line installer handles it for you. If you are
   installing with [Compose from a clone](#docker-compose-from-a-clone)
   instead, that section runs `sudo sh scripts/install.sh --fix-port-53` as its
   own first step — Compose cannot free the port on its own.

4. **The SD card is the part that wears out.** The query log is the only thing
   Cogwheel writes continuously, and it is bounded by two settings that already
   default to a household-sized figure: `COGWHEEL_RETENTION__HISTORY_DAYS=7` and
   `COGWHEEL_RETENTION__QUERY_LOG_MAX_ROWS=250000`. If you would rather the card
   outlive the Pi, set `COGWHEEL_RETENTION__HISTORY_DAYS=0` — that stops the
   per-query rows entirely while keeping the hourly rollups the Overview and
   Devices pages use. This removes the raw Activity log and domain rankings.
   It also disables AI review and clears its verdicts on startup. To keep
   those features, consider placing the data volume on a USB SSD.

When it is running, `pi-acceptance.sh` is the finish line. Run it **on the Pi**:
it checks the things that are about this hardware rather than about DNS — the
userland's word size, that the service answers, that resolution and filtering
both work, the web control plane, and that state survives a container restart.

The one-line installer leaves no checkout behind — and unlike
`verify-install.sh`, this script is not copied to `/etc/cogwheel`, because it is
about one hardware target rather than about your deployment. Fetch it the same
way you fetched the installer:

```sh
# On a host installed with the one-liner, or an Unraid box: no checkout.
curl -fsSL https://raw.githubusercontent.com/thekozugroup/Cogwheel-DNS/main/scripts/pi-acceptance.sh -o pi-acceptance.sh
less pi-acceptance.sh
sudo sh pi-acceptance.sh
```

If you already have a checkout, run `sudo sh scripts/pi-acceptance.sh` there instead.

It restarts the container as one of its checks and waits up to 60 seconds for
it to come back ready, so give it that long before deciding it has hung.

→ [Connect your first device](#connect-your-first-device)

---

## Unraid

1. **Put the template on the flash drive.** Unraid's *Add Container* page picks
   a template from a list of files stored there; it does not fetch one from a
   URL. From the Unraid terminal, or over SSH:

   ```sh
   mkdir -p /boot/config/plugins/dockerMan/templates-user
   curl -fsSL -o /boot/config/plugins/dockerMan/templates-user/my-cogwheel.xml \
     https://raw.githubusercontent.com/thekozugroup/Cogwheel-DNS/main/deploy/unraid/cogwheel.xml
   ```

2. **Docker** tab → **Add Container** → **Template** → **cogwheel**.
3. Everything fills in: the network, the data location, the capability the
   image needs. Leave **Network** on `host`.
4. **Apply.**
5. Open the WebUI link Unraid puts on the container.

**Automatic updates:** in Unraid's **Auto Update Applications** settings,
enable **cogwheel** and choose a schedule. Leave **Repository** on
`ghcr.io/thekozugroup/cogwheel-dns:latest`. The host's native scheduler checks
that tag and recreates the container from its saved template, preserving the
data path and variables. No updater sidecar or Docker socket mount is needed.
An exact version tag opts out of new releases.

The container is called `cogwheel`, as it is on every other host, so the
`docker exec cogwheel …` and `docker logs cogwheel` commands in these docs work
on Unraid unchanged.

**Port 53 must be free on the server.** Check before you Apply:

```sh
ss -lnptu '( sport = :53 )'      # free if only the header line prints
```

Unraid runs no DNS server of its own, but two things commonly hold the port:
another DNS container on host networking — Pi-hole, AdGuard Home — and, with the
VM Manager enabled, libvirt's `dnsmasq` on `virbr0`. Under host networking
Cogwheel binds port 53 on every address, so either one stops it starting. Stop
the other resolver, or give Cogwheel its own `br0` address instead.

**Where the database lives.** The template's default is a Docker named volume,
`cogwheel-data`, which needs no setup. It lives inside Unraid's Docker storage,
though, so deleting the Docker image file — a common Unraid repair step —
deletes the database with it. To keep it in appdata instead, where the Appdata
Backup plugin sees it, set the *Data* path to `/mnt/user/appdata/cogwheel` and
run this once before you Apply. Cogwheel runs as uid 10001, not root, and a
folder Unraid or you create is not owned by it:

```sh
mkdir -p /mnt/user/appdata/cogwheel && chown -R 10001:10001 /mnt/user/appdata/cogwheel
```

Two more notes, both already in the template's own comments:

- **Network must not be plain `bridge`.** Cogwheel tells devices apart by the
  source IP of their queries, and Unraid's bridge network rewrites that address
  to the Docker gateway — at which point every device in the house looks like
  one client and per-device profiles silently collapse. `host` is correct. If
  you want isolation, use a custom `br0` network with its own LAN address, which
  also preserves client IPs.
- **The template tracks `:latest` deliberately**, so the Docker tab's *check for
  updates* has a moving digest to compare against. Pin a version in the
  Repository field if you would rather review every upgrade —
  [that is a real choice](RELEASING.md#which-tag-should-i-track), just make it
  knowingly.

Updating afterwards is the Docker tab's own **check for updates** →
**Apply Update**. An image you built yourself has no registry to check against:
rebuild it with the same name, then **Edit** → **Apply** on the container to
recreate it from the new image.

**Checking it worked, on Unraid.** There is no `/etc/cogwheel` here and no
checkout, so the first two forms in
[Then check it is actually working](#then-check-it-is-actually-working) are
unavailable to you. The image carries the same script; run it from Unraid's
terminal:

```sh
docker exec cogwheel sh /app/verify-install.sh
```

From inside the container it checks liveness, readiness, the API, the web
assets and the advertised resolver address, and reports the DNS lookups, the
restart and the upgrade checks as SKIP rather than inventing a result — the
image carries no `dig`, and it deliberately cannot see the Docker socket. The
end-to-end check is the human one anyway: open the WebUI link, look something
up on another device, and watch a row appear on Activity.

### Building the image yourself on Unraid

To run a build of `main` on Unraid, use plain Docker.
The Dockerfile uses BuildKit cache mounts, so
the build needs Docker's `buildx` plugin. Check for it on the Unraid terminal:

```sh
docker buildx version
```

If that prints a version, build on the server itself. This fetches the source
as a tarball, so it needs no `git`:

```sh
cd /tmp
curl -fsSL https://github.com/thekozugroup/Cogwheel-DNS/archive/refs/heads/main.tar.gz | tar -xz
cd Cogwheel-DNS-main
docker build -t cogwheel-dns:dev .
```

Allow roughly ten minutes on a four-core x86_64 server, as an estimate.
The unpacked source is
about 3 MB, so `/tmp` — which lives in RAM on Unraid — is fine for it; the
build itself happens in Docker's own storage.

If `docker buildx version` fails, build on any **x86_64** Linux machine that
has Docker, and copy the image across over SSH. It has to be x86_64: Unraid is,
and an image built on a Raspberry Pi or an Apple-silicon Mac is arm64 and will
not start there.

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
docker build -t cogwheel-dns:dev .
docker save cogwheel-dns:dev | ssh root@tower docker load    # tower: your Unraid server's name or address
```

Then go back to [step 1](#unraid) and set **Repository** to `cogwheel-dns:dev`
in step 3. Unraid only pulls an image it does not already have, so it uses the
one you built. To switch to published releases, set Repository back to
`ghcr.io/thekozugroup/cogwheel-dns:latest`, so the Docker tab's update check
has a published tag to compare against.

→ [Connect your first device](#connect-your-first-device)

---

## Docker Compose from a clone

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
cp .env.example .env

# Free port 53 first. Compose cannot do this for you, and on a stock
# systemd-resolved host the container will otherwise restart in a loop.
sudo sh scripts/install.sh --fix-port-53

docker compose pull
docker compose up -d
docker compose ps          # wait for STATUS = healthy
```

`.env.example` documents every variable and explains its own defaults; it is
worth reading once. The defaults are sized for a Raspberry Pi 5 — two CPUs,
1 GiB of memory, three rotated 10 MB log files.

`docker-compose.yml` uses **host networking**. Read
[DEPLOYMENT §5](DEPLOYMENT.md#5-networking-host-vs-bridge-and-why-it-decides-a-feature)
before changing that: it is the choice that decides whether per-device rules
work at all.

### Build it yourself

There is no `build:` block in `docker-compose.yml`, on purpose — Compose would
then silently build a missing image, and on a Pi that turns `docker compose up`
into a surprise half-hour. Build explicitly and point the compose file at what
you built. This block stands on its own — it does not assume you ran the clone
above:

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
cp .env.example .env

# Free port 53 first. Compose cannot do this for you, and on a stock
# systemd-resolved host the container will otherwise restart in a loop.
sudo sh scripts/install.sh --fix-port-53

docker build -t cogwheel-dns:dev .
COGWHEEL_IMAGE=cogwheel-dns:dev docker compose up -d
docker compose ps          # wait for STATUS = healthy
```

**How long the build takes** — an estimate, not a timing of this build: about
**10 minutes on a four-core x86_64 machine** and about **30–60 minutes on a
Raspberry Pi 5**, plus the time to download the Rust and Node build images.
`docker build` compiles the Rust server and the web app from source inside the
image; the Rust compile alone took 3 min 21 s cold on that x86_64 machine, and
a Pi 5 has a fraction of its CPU. Wait for the container to become healthy
and test DNS from one device before changing router settings.

On Unraid this block does not apply — it ends in `docker compose`, which stock
Unraid does not ship. [Unraid has its own version](#building-the-image-yourself-on-unraid).

→ [Connect your first device](#connect-your-first-device)

---

## Without Docker

Use a 64-bit Linux systemd host with `sudo`, Git and either curl or wget for
the health check. Source builds need the pinned Rust toolchain via rustup,
a C compiler, Node.js 22 and npm. Build as your normal user and install the
result with `--skip-build`. A first Rust build can take 20–40 minutes on a Pi.

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
cargo build --release --locked -p cogwheel-server
npm --prefix apps/cogwheel-web ci
npm --prefix apps/cogwheel-web run build
sudo ./scripts/install-native.sh --skip-build
```

Running the installer without `--skip-build` compiles as root and requires
both Cargo and npm on root's PATH. The installer creates the `cogwheel`
system user, handles port 53 and installs the
[systemd unit](../deploy/cogwheel.service).

To skip compilation, [install a verified release archive](DEPLOYMENT.md#use-a-release-archive)
with `--tarball`. Leave the router unchanged until the service is verified.

→ [Connect your first device](#connect-your-first-device)

---

## Connect your first device

### 1. Check that the appliance is ready

Open the URL printed at installation. For example, a host at `192.168.1.10`
normally serves the dashboard at `http://192.168.1.10:8080`. In **Lists**, check
that the starter subscription, **oisd small**, is enabled and has a successful
download and a nonzero rule count. If the download failed, check the host's
internet access, then refresh the list.

Open **Overview**. The **Connect your devices** section shows the addresses
available for DNS. If traffic has already arrived, select **DNS server** to
expand those instructions.

### 2. Test one device

Save the original DNS settings on one phone or computer. Set the Wi-Fi or
network DNS server to the appliance's LAN IP, such as `192.168.1.10`. Use the
plain address. The dashboard URL and web port belong only in a browser.

Visit a new site, then open **Activity** and look for the new query from
that device. If you have `dig`, these commands test both DNS transports directly.
Replace the example IP with your own.

```sh
dig @192.168.1.10 example.com A +short
dig @192.168.1.10 example.com A +tcp +short
```

Both lookups should return addresses. A direct query tests the resolver.
A fresh site visit visible in Activity also checks that the client's regular
DNS path uses it. If logging is off, use the counts on Overview or Devices.
If a lookup fails, restore the previous DNS setting and [troubleshoot first](DEPLOYMENT.md#8-troubleshooting).

### 3. Connect the rest of the network

Keep the per-device setup if that is all you need. To extend it to the household,
record the original router DNS settings, then open the router's **LAN** or **DHCP**
page. Enter the tested Cogwheel address as the DNS server it advertises. Other
advertised resolvers may bypass filtering. Renew one client's lease and check
Activity before relying on the change.

The default Docker listeners use IPv4. Check the DNS addresses supplied over
IPv6 as well. Only advertise an IPv6 address after verifying that Cogwheel
listens there and answers both UDP and TCP queries. See [router setup](DEPLOYMENT.md#6-pointing-your-router-at-cogwheel).

In **Devices**, name the addresses you recognize. Use router reservations to
keep a device's name and rules associated with the right address.

**To revert**, restore the previous router and device DNS settings and renew
the clients' leases before stopping Cogwheel.

### Then check it is actually working

Choose the command for your installation. Host verification can restart the
service to check persistence. Use `--skip-restart` to avoid interrupting DNS.

| Installation | Verification command |
| --- | --- |
| Installer | `sudo /etc/cogwheel/verify-install.sh --skip-restart` |
| Compose or native checkout | `sudo sh scripts/verify-install.sh --skip-restart` |
| Container only, including Unraid | `docker exec cogwheel sh /app/verify-install.sh` |

The script checks readiness, the API, the web UI and advertised addresses.
It can temporarily add a test rule and device. Checks that cannot run are
marked **SKIP**. On a container without DNS tools, run the lookups from a
second machine. See the [full verification checklist](DEPLOYMENT.md#7-post-install-verification-checklist).

---

## The two things that go wrong first

Between them these account for most of the installs that do not work.

### Port 53 is already in use

**Looks like:** the container restarts in a loop; `docker compose logs` shows an
address-in-use error; nothing resolves.

**Why:** on most Linux hosts `systemd-resolved` runs a stub resolver on
`127.0.0.53:53` and will not share the port.

**Find out who has it, then fix it:**

```sh
sudo ss -lnptu '( sport = :53 )'
sudo /etc/cogwheel/install.sh --fix-port-53     # after an install
sudo sh scripts/install.sh --fix-port-53        # from a checkout
```

That disables the stub listener *and* repairs `/etc/resolv.conf`, which would
otherwise leave the host itself with no working resolver — and a host with no
DNS cannot pull the image that would fix it. Both changes are recorded so
`--uninstall` can reverse exactly those and nothing else.

If the port is held by a real DNS server rather than the stub, the installer
stops and says so rather than disabling it. `dnsmasq` in particular is often
serving DHCP as well, and turning it off without warning would take the network
down. Stop it yourself when you are ready, or run Cogwheel on another port with
`--dns-port 5353`.

Full detail: [DEPLOYMENT §8.1](DEPLOYMENT.md#81-port-53-is-already-in-use).

### Every device shows up as one client

**Looks like:** the Activity and Devices pages attribute every query in the
house to a single address, usually something like `172.17.0.1`. Per-device
rules appear to do nothing.

**Why:** that is the Docker bridge gateway. Cogwheel identifies a device by the
source IP of its query, and bridge networking frequently rewrites that address.
Nothing errors — the behaviour is simply wrong.

**Fix:** use host networking (the default in every path above), or give the
container its own LAN address with a macvlan or `br0` network, which preserves
client IPs while keeping container isolation.

**Do not take this on trust — measure it.** Query the resolver from a second
machine, open the Activity page, and look at the client column for that query.
If it shows the gateway rather than the machine you queried from, you have this
problem.

Full detail:
[DEPLOYMENT §5](DEPLOYMENT.md#5-networking-host-vs-bridge-and-why-it-decides-a-feature).

---

## Where to go next

| | |
|---|---|
| [Using Cogwheel](USING.md) | for everyone in the house — the five screens, and what to do when a site breaks |
| [Security](../SECURITY.md) | no authentication, what the box can see, and what to do before exposing it |
| [Deployment](DEPLOYMENT.md) | the operator's manual: networking, upgrades, rollback, backup, hardening, troubleshooting by symptom |
| [`.env.example`](../.env.example) | every setting, annotated, with the reasoning for each default |
| [Architecture](ARCHITECTURE.md) | how a query becomes an answer, and what Cogwheel deliberately is not |
| [Releasing](RELEASING.md) | which image tag to track, and how a release is cut |
