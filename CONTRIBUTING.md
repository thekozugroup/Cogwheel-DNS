# Contributing to Cogwheel

Issues and pull requests are welcome. This file covers getting a working
checkout, running the appliance and the web app, the checks that have to pass
before you open a pull request, what a maintainer checks before a tag, and where
the contracts live — because this repository has a written contract and a change
that disagrees with it is a bug in one of the two.

- [Setup](#setup)
- [Running it](#running-it)
- [The checks](#the-checks)
- [The repository](#the-repository)
- [Commits and pull requests](#commits-and-pull-requests)
- [What will get pushed back](#what-will-get-pushed-back)
- [Before a tag](#before-a-tag)
- [Where the contracts live](#where-the-contracts-live)

---

## Setup

Use [rustup](https://rustup.rs/) for the Rust 1.97.0 toolchain pinned in
[`rust-toolchain.toml`](rust-toolchain.toml). Use an up-to-date Node 22 release
with npm for the [web app](apps/cogwheel-web/README.md). CI uses the same
major version. The unit tests and development server run without Docker.

```sh
git clone https://github.com/thekozugroup/Cogwheel-DNS.git
cd Cogwheel-DNS
cargo build --locked
npm --prefix apps/cogwheel-web ci
```

Use `npm ci` for a clean install from the committed lockfile. The following
commands start in the repository root unless a section says otherwise.

---

## Running it

### The appliance

```bash
COGWHEEL_PROFILE=dev cargo run -p cogwheel-server
```

`dev` binds `127.0.0.1:30080` for HTTP and `127.0.0.1:30053` for DNS, and
refreshes blocklists hourly instead of daily. No privileged ports, nothing
listening on an interface anyone else can reach.

```bash
curl -s http://127.0.0.1:30080/health/ready
# {"data":{"status":"ready","subsystems":{"storage":true,"policy":true,"dns_listeners":true}}}

dig @127.0.0.1 -p 30053 example.com +short
```

A fresh database subscribes itself to one list — oisd small — and downloads it
on first boot, so you get a realistic ruleset (around 57,000 rules) without
doing anything. The data directory it writes is relative to
`COGWHEEL_STORAGE__DATABASE_URL`; point that somewhere disposable if you would
rather not have `data/` in your checkout.

### The web app

```bash
cd apps/cogwheel-web
npm run dev          # http://localhost:5174
```

Two things about that address, both of which have cost someone an afternoon:

- **It is `:5174`, not `:30080`.** Vite proxies `/api` through to
  `http://127.0.0.1:30080`, so the dev UI is same-origin with the API and there
  is no CORS to configure. `:30080` is the Rust server serving the *built*
  bundle, which is what an installed appliance does — useful, but not the thing
  with hot reload.
- **The proxy target is a variable.** `VITE_COGWHEEL_API_TARGET` repoints it, so
  you can drive a real appliance from a local UI:

  ```bash
  VITE_COGWHEEL_API_TARGET=http://cogwheel.local:8080 npm run dev
  ```

  `VITE_COGWHEEL_API_BASE` is a different thing again: it sets the base the API
  client in `src/lib/api.ts` builds request URLs from, for a build that is
  served from somewhere other than the API's own origin. You almost certainly
  want the first one.

---

## The checks

```bash
sh scripts/verify.sh
```

The [verification script](scripts/verify.sh) runs the local development checks.
Use `sh scripts/verify.sh --list` to print their commands and `--keep-going` to
see all failures in one run. With [Playwright Chromium](apps/cogwheel-web/README.md#check-a-change)
installed, use `sh scripts/verify.sh --browser` to include the browser tests.
[CI](.github/workflows/ci.yml) also exercises deployment files and container workflows.

Four tools can cause local checks to be marked **skipped**. Install
[ShellCheck](https://www.shellcheck.net/) for the shell scripts and Docker
with Buildx for the Dockerfile check. Install the Rust audit tools once.

```sh
cargo install cargo-audit --locked
cargo install cargo-deny --locked
```

Report any skipped checks with your results.

Three details in that list are the difference between a green local run and a
red CI:

| | |
|---|---|
| `-- --check` on `fmt` | without it, `cargo fmt --all` *rewrites* your files and exits 0. It has told you nothing. |
| `-D warnings` on `clippy` | CI fails on a warning. A local run without this flag passes on code CI will reject. |
| `--locked` on the release build | it fails rather than silently updating `Cargo.lock`. A lockfile change should be a deliberate commit. |

`npm run build` runs `tsc --noEmit` before Vite, so it is the typecheck as well
as the build.

CI also runs things you cannot easily run locally and should know exist: an
aarch64 cross-compile (the Raspberry Pi target), a container that must **refuse
to start** without `CAP_NET_BIND_SERVICE`, an end-to-end DNS and web check
against the built image, an in-place upgrade of a v0 database, and a check that
a database from a *newer* Cogwheel is refused with a message naming both schema
versions.

### About the tests

The Rust workspace exercises the HTTP router, SQLite files, schema migrations,
the DNS protocol, cache, policy precedence, list parsing and retention. AI
review uses a stub OpenRouter service on loopback.

The web app includes Node tests for pure logic and browser tests for navigation,
recovery, responsive layouts and accessibility. [Run the browser suite](apps/cogwheel-web/README.md#check-a-change)
after changing the interface. It uses an isolated API fixture and the production
bundle. For UI reviews, follow the [design checklist](docs/DESIGN.md#8-review-checklist)
and capture screenshots with sample data.

A new feature comes with tests. A bug fix comes with the test that fails without
it. Two kinds of test in here are guards rather than coverage, and they fail on
purpose if you cross a line:

- `crate_path_dependencies_match_the_adr_boundaries` reads each crate's manifest
  and fails if the dependency graph drifts from
  [ADR 0001](docs/adr/0001-crate-boundaries.md).
- `hot_path_crates_remain_llm_and_network_independent` fails if
  `cogwheel-dns-core` gains an HTTP client or a model-API dependency.

If one of those fails, the fix is usually not the test.

---

## The repository

The [repository layout](README.md#repository-layout) links each application,
crate and operational directory. See the [web guide](apps/cogwheel-web/README.md)
for the dashboard's component, route and data boundaries.

The server composes four Rust libraries. The DNS resolver and list compiler
depend on the pure policy crate. Storage owns SQLite and migrations. See the
[architecture guide](docs/ARCHITECTURE.md) and [crate boundaries](docs/adr/0001-crate-boundaries.md)
before changing dependencies. Tests enforce the graph.

---

## Commits and pull requests

### Commits

Present tense, imperative, and about the change rather than about the process.
The "why" is the expensive part to recover later, so spend the words there.

```
Stop top_domains full-scanning the query log

The Overview page's top-ten queried and top-ten blocked were computed with a
GROUP BY over every row within the retention window — 250,000 of them at the
default cap — on every page load. The hourly rollup table already holds the
same aggregate, so read it instead. On a 250k-row log this is 480 ms to 3 ms.
```

`fix stuff`, `wip` and `address review` tell a future reader nothing.

### Pull requests

1. **What changed and why.** Link the issue if there is one.
2. **How you know it works.** Paste the real output, not a claim about it. A
   false green is worse than a known gap — if something is untested, or you
   could not verify it in your environment, say so. That is not a mark against
   the PR.
3. **Screenshots for UI changes.** Light and dark, and every state that has one:
   loading, empty, error, and the thing actually populated.
4. **Numbers for anything on the DNS path.** See below.
5. **What you decided not to do**, and why. Often the most useful part.

Keep them focused. A troubleshooting entry, a bug fix and a refactor are three
pull requests.

---

## What will get pushed back

- **A network call, a storage write or a model API on the DNS request path.**
  `cogwheel_policy::evaluate` is pure, the cache and the counters are in memory,
  and the only network call a query may make is to the configured upstream. A
  test in `cogwheel-dns-core` fails if the crate's manifest gains an HTTP client
  or an LLM dependency. A model API on the DNS path is still refused.
  [ADR 0002](docs/adr/0002-ai-review-tier.md) is the one admitted shape for AI
  off that path — opt-in, verdicts compiled into the policy as data, every one
  stored and undoable — so a new AI-assisted idea extends that record or argues
  a new ADR; it does not get a third way in.

- **A hot-path change without a measurement.** `scripts/bench/run.py` exists and
  documents its own measurement bugs; use it. "Should be faster" is not a
  number, and a 5 µs difference inside a 45 µs client round trip is inside the
  harness's own floor — [the spec's §12.3](docs/spec-dnsnet-plus-four.md)
  explains how to read it without fooling yourself.

- **A new user-facing setting.** The UI contract is deliberately small: five
  pages, and Settings is read-only. A setting is a promise to support a
  combination forever. Most proposed settings are a default someone disagrees
  with, and the right change is usually the default. AI review's set-up — its
  key, model and daily limit, on Lists — is the one feature configured in the
  UI, because it is the household's own consent and its own account, not the
  operator's; the operator's controls for it are still environment variables,
  and Settings still only shows them. It is not a precedent for the next
  setting.

- **A change to the crate dependency graph without an ADR.** Update
  [ADR 0001](docs/adr/0001-crate-boundaries.md) first, then the guard test, then
  the code, in the same change.

- **An accent colour used as an action, or colour as the only signal.** Red,
  yellow and green name a *state*, never a control, and a status is always a
  word as well as a dot. [DESIGN.md](docs/DESIGN.md) is what UI changes are
  reviewed against.

- **A status the code cannot verify.** A green tick that means "we did not
  check" is worse than no tick. The appliance reports "unknown" and "not yet
  ready" in several places precisely because those are the honest answers.

- **Behaviour that disagrees with the spec**, without the spec changing in the
  same pull request. See below.

---

## Before a tag

For maintainers. [docs/RELEASING.md](docs/RELEASING.md) describes the release
machinery; this is what has to be true before a `v*` tag is pushed, because the
workflow publishes whatever it is given.

### Every tag

- **The gate is green.** `sh scripts/verify.sh` with nothing skipped —
  `cargo audit` and `cargo deny check` in particular, which skip themselves
  when the tool is absent, and the Dockerfile check, which needs a daemon. A
  skip is not a pass, and a release is the one time that matters most.
  [The checks](#the-checks) has the reasoning.

- **The protected-name invariant holds.** A list naming a protected suffix is
  still installed, the names it hit are recorded in its `note`, and those names
  still resolve — because protection is enforced in `cogwheel_policy::evaluate`
  at query time, not by refusing the list. Covered by
  `a_protected_domain_outranks_a_blocklist_entry` in
  `crates/cogwheel-policy/src/tests.rs`.

- **An upgrade against a copy of the previous release's data directory has been
  run**, and the result verified with `scripts/verify-install.sh`. CI covers the
  v0→v1 case and covers that a database from a *newer* Cogwheel is refused with
  a message naming both versions; a real release should also be tried against a
  real household database.

- **The changelog section exists, is dated, and says whether the schema
  changed.**

- **What Unraid fetches from `main` is there, and parses.** Unraid reads the
  template and its icon from `raw.githubusercontent.com` on `main`, not from
  the image, and the Dockerfile bakes an icon URL into the image's metadata,
  where it cannot be corrected once published. "It serves 200" is not the
  check: a malformed SVG serves 200 too, and one did. CI's *Every shipped SVG
  and XML parses* step covers the tree; this covers what is actually on `main`,
  and exits non-zero on anything missing or malformed:

  ```sh
  python3 - <<'PY'
  import urllib.request, xml.dom.minidom
  base = 'https://raw.githubusercontent.com/thekozugroup/Cogwheel-DNS/main/deploy/unraid/'
  bad = False
  for name in ('cogwheel.xml', 'cogwheel.svg', 'cogwheel.png'):
      try:
          body = urllib.request.urlopen(base + name, timeout=20).read()
          if name.endswith('.png'):
              assert body.startswith(b'\x89PNG\r\n\x1a\n'), 'not a PNG'
          else:
              xml.dom.minidom.parseString(body)
          print('ok  ', name)
      except Exception as e:
          print('FAIL', name, '-', e)
          bad = True
  raise SystemExit(bad)
  PY
  ```

---

## Where the contracts live

| Document | What it decides |
|---|---|
| [`docs/spec-dnsnet-plus-four.md`](docs/spec-dnsnet-plus-four.md) | **The contract.** Every route and its shape, the schema and its migration, the precedence order, the per-device model, the query log, the configuration surface. If the code and this file disagree, one of them is a bug — decide which, and fix that one. |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | How a query becomes an answer, why the crates are split where they are, and — §1 — what Cogwheel deliberately is not. Read §1 before proposing a feature. |
| [`docs/DESIGN.md`](docs/DESIGN.md) | The visual contract: surfaces and themes, components, responsive layout, keyboard behavior and accessibility checks. **UI changes are reviewed against this.** |
| [`docs/adr/`](docs/adr/) | Decisions with reasons, kept because the reasoning is what is expensive to recover. |
| [`.env.example`](.env.example) | Every environment variable, its default, and why that is the default. |

Behaviour changes update the spec in the same pull request. Operator-facing
changes update [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md); anything that changes what a
household member sees updates [docs/USING.md](docs/USING.md); anything worth
knowing before upgrading goes in [CHANGELOG.md](CHANGELOG.md) under
`## [Unreleased]`.

Security issues go through [SECURITY.md](SECURITY.md), never a public issue.
