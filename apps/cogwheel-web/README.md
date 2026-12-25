# Cogwheel dashboard

[Cogwheel DNS](../../README.md) · [User guide](../../docs/USING.md) · [Design](../../docs/DESIGN.md)

The dashboard is a React 19 single-page application. The Rust service serves the
production bundle, API and Activity event stream from one origin. All assets,
including fonts, are local.

## Run locally

Use Node.js 22 and [rustup](https://rustup.rs/). Start each terminal at the repository root.
In the first terminal, run the server on loopback. Use a development database and
keep real household data and provider keys out of fixtures.

```sh
COGWHEEL_PROFILE=dev cargo run --locked -p cogwheel-server
```

Check `http://127.0.0.1:30080/health/ready`. In a second terminal start Vite.

```sh
cd apps/cogwheel-web
npm ci
npm run dev -- --host 127.0.0.1
```

Open [127.0.0.1:5174](http://127.0.0.1:5174). Vite proxies `/api` to the
server at `127.0.0.1:30080`. The DNS listeners use port `30053`. Use
`dig @127.0.0.1 -p 30053 example.com` to generate an Activity row.
A fresh database downloads its starter blocklist in the background.

To change the proxy target, set `VITE_COGWHEEL_API_TARGET` when starting Vite.
The live dashboard writes to that server, including when pausing filtering or clearing history.
Leave `VITE_COGWHEEL_API_BASE` unset for the normal same-origin build.

## Find the code

| Directory | Responsibility |
| --- | --- |
| [`src/routes/`](src/routes/) | Overview, Activity, Devices, Lists and Settings |
| [`src/components/layout/`](src/components/layout/) | Navigation, appearance and protection state |
| [`src/components/app/`](src/components/app/) | Shared forms, tables, feedback and dialogs |
| [`src/components/ui/`](src/components/ui/) | Low-level controls using Ark UI and Shark UI |
| [`src/data/`](src/data/) | Snapshot polling, local cache, mutations and recovery |
| [`src/lib/`](src/lib/) | Typed API client, domain logic and formatting |
| [`src/index.css`](src/index.css) | Material, typography, theme and accessibility tokens |
| [`test/browser/`](test/browser/) | Isolated sample household, browser checks and documentation captures |

## Check a change

From `apps/cogwheel-web`, install dependencies with `npm ci` and run the web checks.

```sh
npm run lint
npm test
npm run build
npx playwright install --only-shell chromium
npm run test:browser
```

The build checks TypeScript and writes hashed assets to `dist/`. Run it again after
each change. Playwright serves that directory on loopback, intercepts the API with
synthetic data and blocks external requests. It needs no running appliance or keys.
On Linux, Playwright may also need [browser system libraries](https://playwright.dev/docs/browsers#install-system-dependencies).

For a cross-browser pass, install the additional engines and run the same checks.

```sh
npx playwright install firefox webkit
npm run test:browser -- --browser=all
```

Refresh the four guide screenshots only when the views change. This command
overwrites the example PNGs under [docs/assets](../../docs/assets/).

```sh
UPDATE_SCREENSHOTS=1 npm run test:browser -- --grep capture
```

To exercise the API integration with a real development server, open
[the server on port 30080](http://127.0.0.1:30080) to check the production build.
If the server started before the first build, restart it from the repository root.
Run the [dashboard review](../../docs/DESIGN.md#8-review-checklist) before submitting UI changes.
