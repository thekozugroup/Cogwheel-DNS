import { AxeBuilder } from "@axe-core/playwright";
import { expect, test as base, type Page, type Request } from "@playwright/test";
import type { ServerResponse } from "node:http";
import { preview, type PreviewServer } from "vite";
import type { StreamQueryEvent } from "@/lib/api";
import { household, now } from "./household";

let server: PreviewServer;
let origin: string;
const activityStreams = new Set<ServerResponse>();

type Appliance = {
  data: typeof household;
  unavailable: Set<keyof typeof household>;
};

// Serve the existing production build. No Vite proxy, API keys or running
// appliance are needed. Each test has an isolated set of API responses.
const test = base.extend<{ appliance: Appliance }>({
  appliance: [async ({ page, context }, use) => {
    const data = structuredClone(household);
    const unavailable: Appliance["unavailable"] = new Set();
    const problems: string[] = [];
    page.on("pageerror", (error) => problems.push(error.message));
    await page.clock.setFixedTime(now * 1000);
    await context.route("**/*", (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== origin || request.method() !== "GET") {
        problems.push(request.method() + " " + url.pathname);
        return route.abort();
      }
      if (!url.pathname.startsWith("/api/") || url.pathname === "/api/v1/events/stream") return route.continue();
      const key = url.pathname.slice("/api/v1/".length) as keyof typeof household;
      if (!Object.hasOwn(data, key)) {
        problems.push("Missing fixture for " + key);
        return route.abort();
      }
      if (unavailable.has(key)) return route.fulfill({ status: 503, json: { error: "Unavailable" } });
      return route.fulfill({ json: { data: data[key] } });
    });
    await use({ data, unavailable });
    expect(problems).toEqual([]);
  }, { auto: true }],
});

test.use({ locale: "en-US", timezoneId: "UTC", reducedMotion: "reduce", serviceWorkers: "block" });

test.beforeAll(async () => {
  server = await preview({
    configFile: false,
    logLevel: "error",
    preview: { host: "127.0.0.1", port: 0 },
    plugins: [{
      name: "local-activity-stream",
      configurePreviewServer({ middlewares }) {
        middlewares.use("/api/v1/events/stream", (_request, response) => {
          response.writeHead(200, { "Content-Type": "text/event-stream" });
          response.write(": connected\n\n");
          activityStreams.add(response);
          response.once("close", () => activityStreams.delete(response));
        });
      },
    }],
  });
  origin = new URL(server.resolvedUrls!.local[0]).origin;
});

test.afterAll(async () => {
  await server?.close();
});

test("chart and domain actions work from the keyboard", async ({ page }) => {
  await page.goto(origin);
  const hour = page.getByRole("slider", { name: "Hour" });
  await hour.press("Home");
  await expect(hour).toHaveAttribute("aria-valuetext", /480 queries.*blocked/);
  await hour.press("ArrowRight");
  await expect(hour).toHaveAttribute("aria-valuenow", "1");
  await hour.press("End");
  await expect(hour).toHaveAttribute("aria-valuenow", "23");
  const actions = page.getByRole("button", { name: "Actions for icloud.com", exact: true });
  await actions.press("Enter");
  await expect(page.getByRole("menuitem", { name: "Why?" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(actions).toBeFocused();
});

test("no traffic shows setup, with no invented chart or blocked count", async ({ page, appliance }) => {
  const overview = appliance.data.overview;
  Object.assign(overview.last_24h, { queries: 0, blocked: 0, per_hour: [] });
  overview.top_blocked = overview.top_queried = [];
  await page.goto(origin);
  await expect(page.getByRole("heading", { name: "Cogwheel is ready" })).toBeVisible();
  await expect(page.getByText("192.168.1.2", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("slider")).toHaveCount(0);
});

test("setup and logging guidance fit at 320px with doubled text", async ({ page, appliance }) => {
  appliance.data.overview.top_blocked = appliance.data.overview.top_queried = [];
  appliance.data.settings.retention.history_days = 0;
  await page.setViewportSize({ width: 320, height: 680 });
  await page.goto(origin);
  await page.addStyleTag({ content: "html { font-size: 200% }" });
  const variable = page.getByText("COGWHEEL_RETENTION__HISTORY_DAYS", { exact: true });
  await expect(variable).toBeVisible();
  const fits = await variable.evaluate((element) => {
    const rect = element.getBoundingClientRect();
    const main = element.closest("main")!;
    return rect.right <= main.clientWidth && main.scrollWidth <= main.clientWidth;
  });
  expect(fits).toBe(true);
  Object.assign(appliance.data.overview.last_24h, { queries: 0, blocked: 0, per_hour: [] });
  appliance.data.overview.connect.targets = [];
  await page.getByRole("button", { name: "Reload", exact: true }).click();
  await expect(page.getByText("No address to advertise", { exact: true })).toBeVisible();
  const guidance = page.getByRole("main");
  await expect(guidance).not.toContainText(/top domains appear/i);
  expect(await guidance.evaluate((main) => main.scrollWidth <= main.clientWidth)).toBe(true);
});

test("development DNS stays on the host and shows the custom port", async ({ page, appliance }) => {
  const overview = appliance.data.overview;
  Object.assign(overview.last_24h, { queries: 0, blocked: 0, per_hour: [] });
  overview.connect = { targets: ["127.0.0.1"], port: 30053 };
  await page.goto(origin);
  await expect(page.getByText(/only on the host running Cogwheel/)).toBeVisible();
  await expect(page.getByText("dig @127.0.0.1 -p 30053 example.com")).toBeVisible();
  await expect(page.getByText("Android", { exact: true })).toHaveCount(0);
});

test("mixed DNS targets offer the LAN address to clients", async ({ page, appliance }) => {
  appliance.data.overview.connect = { targets: ["127.0.0.1", "cogwheel.lan", "192.0.2.5"], port: 5353 };
  await page.goto(origin);
  await expect(page.getByRole("button", { name: "Copy 192.0.2.5" })).toBeVisible();
  await page.getByRole("button", { name: /DNS server/ }).click();
  await expect(page.getByText(/This host only/)).toBeVisible();
  await expect(page.getByText(/Hostname · port 5353/)).toBeVisible();
  await expect(page.getByText(/From a client/)).toBeVisible();
  await expect(page.getByText(/dig @127/)).toHaveCount(0);
});

test("cached coverage cannot hide a partial outage or revive a stale pause", async ({ page, appliance }) => {
  await page.goto(origin);
  const protectedHeading = page.getByRole("heading", { name: "Your household is protected" });
  await expect(protectedHeading).toBeVisible();
  appliance.unavailable.add("devices");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Filtering active" })).toBeVisible();
  await expect(page.getByText(/Could not refresh devices/)).toBeVisible();
  await expect(protectedHeading).toHaveCount(0);
  // Keep the outage in place until Retry is activated so an automatic
  // five-second poll cannot remove the button just before the click.
  const retry = page.getByRole("button", { name: "Retry" });
  await retry.focus();
  appliance.unavailable.clear();
  await page.keyboard.press("Enter");
  await expect(protectedHeading).toBeVisible();
  const pause = page.getByRole("button", { name: "5 min", exact: true });
  await pause.click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  appliance.unavailable.add("overview");
  // A tab returning to the foreground immediately polls without a timer.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toBeHidden();
  await expect(pause).toHaveCount(0);
  await expect(page.getByText("Showing last-known data.")).toBeVisible();
  await expect(page.getByText("24,850 queries in the last 24 hours", { exact: true })).toBeVisible();
  appliance.unavailable.clear();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(protectedHeading).toBeVisible();
  await expect(dialog).toBeHidden();
});

test("system appearance follows the OS while the phone menu is closed", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(origin);
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  for (const colorScheme of ["dark", "light"] as const) {
    await page.emulateMedia({ colorScheme });
    await expect(page.locator("html")).toHaveAttribute("data-theme", colorScheme);
  }
  await menu.click();
  await page.getByRole("link", { name: "Lists", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Subscribed lists" })).toBeVisible();
  await expect(menu).toHaveAttribute("aria-expanded", "false");
});

test("Activity reads a deep link immediately and coalesces typed searches", async ({ page }) => {
  const searches: (string | null)[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/v1/queries") searches.push(url.searchParams.get("q"));
  });
  // Measure the debounce with a controlled clock, independent of CI speed.
  await page.clock.pauseAt(new Date((now + 60) * 1000));
  await page.goto(origin + "/activity?q=doubleclick");
  const search = page.getByRole("searchbox", { name: "Domain contains" });
  // React can briefly keep the lazy screen's fallback mounted. Advance
  // in small ticks so we can observe the very first history request.
  await expect.poll(async () => {
    await page.clock.runFor(40);
    return search.isVisible();
  }, { intervals: [40] }).toBe(true);
  await expect(search).toHaveValue("doubleclick");
  await page.clock.runFor(50);
  await expect.poll(() => searches).toEqual(["doubleclick"]);

  for (const value of ["m", "ma", "mail"]) {
    await search.fill(value);
    await expect(page).toHaveURL(origin + "/activity?q=" + value);
    await page.clock.runFor(100);
  }
  expect(searches).toEqual(["doubleclick"]);
  await page.clock.runFor(200);
  await expect.poll(() => searches).toEqual(["doubleclick", "mail"]);
});

test("Activity shows a linked IP without a device name and lets the user clear it", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 740 });
  const client = household.devices.unnamed_clients[0].ip;
  const device = page.getByRole("combobox", { name: "Device" });
  await page.goto(origin + "/activity?verdict=blocked&client=" + client);
  await expect(device).toHaveValue(client);
  await expect(device.locator("option:checked")).toHaveText(client);
  const refreshed = page.waitForRequest((request) => {
    const url = new URL(request.url());
    return url.pathname === "/api/v1/queries" && !url.searchParams.has("client");
  });
  await device.selectOption("all");
  await expect(device).toHaveValue("all");
  await expect(page).toHaveURL(origin + "/activity?verdict=blocked");
  expect(new URL((await refreshed).url()).searchParams.get("blocked")).toBe("true");
});

test("Activity keeps the full IPv6 filter readable on a small phone with enlarged text", async ({ page, appliance }) => {
  const ip = "2001:db8:2f0b:2890:dcbb:ba78:3210:8001";
  appliance.data.queries.rows = [];
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto(origin + "/activity?client=" + encodeURIComponent(ip));
  const device = page.getByRole("combobox", { name: "Device" });
  await expect(device).toHaveValue(ip);
  const address = page.locator("main p").filter({ hasText: ip });
  await expect(address).toHaveText(ip);
  for (const scale of [100, 200]) {
    await page.evaluate((value) => document.documentElement.style.setProperty("font-size", value + "%", "important"), scale);
    await address.scrollIntoViewIfNeeded();
    await expect(address).toBeInViewport({ ratio: 1 });
    expect(await address.evaluate((el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight)).toBe(true);
  }
  await device.selectOption("all");
  await expect(address).toHaveCount(0);
});

test("Activity drops unrelated results and their cursor when a new filter fails", async ({ page, appliance }) => {
  const history = appliance.data.queries;
  history.next_before = history.rows.at(-1)!.id;
  await page.goto(origin + "/activity");
  const older = page.getByRole("button", { name: /Load older than/ });
  await expect(older).toBeEnabled();
  appliance.unavailable.add("queries");
  await page.getByRole("searchbox", { name: "Domain contains" }).fill("absent.invalid");
  const retry = page.getByRole("button", { name: "Try again" });
  await expect(retry).toBeVisible();
  await expect(page.locator("main [data-row-actions]")).toHaveCount(0);
  await expect(older).toHaveCount(0);
  history.rows = [];
  history.next_before = null;
  appliance.unavailable.delete("queries");
  await retry.click();
  await expect(page.getByText("No queries match these filters")).toBeVisible();
});

// An aborted request has no response. Otherwise let the read and next
// render finish before checking that the replacement state survived it.
async function afterResponse(page: Page, request: Request) {
  await (await request.response())?.finished();
  await page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  }));
}

async function clearLog(page: Page) {
  await page.getByRole("button", { name: "Clear log", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Clear log", exact: true }).click();
}

for (const [change, lateStatus] of [["filter", 200], ["filter", 503], ["clear", 200]] as const) {
  test(`Activity ignores a late ${lateStatus} from Load older after a ${change}`, async ({ page, appliance }) => {
    const history = appliance.data.queries;
    history.next_before = history.rows.at(-1)!.id;
    let release!: () => void;
    const hold = new Promise<void>((resolve) => { release = resolve; });
    await page.route(origin + "/api/v1/queries**", async (route) => {
      const request = route.request();
      if (request.method() === "DELETE") return route.fulfill({ json: { data: { deleted: history.rows.length } } });
      const params = new URL(request.url()).searchParams;
      if (params.has("before")) {
        const row = { ...history.rows[0], id: 0, domain: "old.example.net" };
        await hold;
        if (lateStatus === 503) return route.fulfill({ status: 503, json: { error: "Unavailable" } });
        return route.fulfill({ json: { data: { ...history, rows: [row], next_before: null } } });
      }
      if (params.has("q")) return route.fulfill({ json: { data: { ...history, rows: [], next_before: null } } });
      return route.fallback();
    });
    await page.goto(origin + "/activity");
    const older = page.waitForRequest((request) => new URL(request.url()).searchParams.has("before"));
    await page.getByRole("button", { name: /Load older than/ }).click();
    const pending = await older;
    const empty = page.getByText(change === "filter" ? "No queries match these filters" : "Log cleared", { exact: true });
    try {
      if (change === "filter") {
        await page.getByRole("searchbox", { name: "Domain contains" }).fill("absent.invalid");
      } else await clearLog(page);
      await expect(empty).toBeVisible();
    } finally {
      release();
    }
    await afterResponse(page, pending);
    await expect(empty).toBeVisible();
    await expect(page.locator("main [data-row-actions]")).toHaveCount(0);
    await expect(page.getByText("Could not load older rows")).toHaveCount(0);
  });
}

for (const change of ["filter", "clear"] as const) {
  test(`Activity removes a query explanation after a ${change}`, async ({ page, appliance }) => {
    const { domain, list } = appliance.data.queries.rows[0];
    const result = { domain, verdict: "block", reason: "list", list, scope: "household", device_name: null, ai: null };
    let release!: () => void;
    const hold = new Promise<void>((resolve) => { release = resolve; });
    await page.route(origin + "/api/v1/check**", async (route) => {
      if (change === "clear") await hold;
      return route.fulfill({ json: { data: result } });
    });
    await page.route(origin + "/api/v1/queries", (route) => route.request().method() === "DELETE"
      ? route.fulfill({ json: { data: { deleted: appliance.data.queries.rows.length } } })
      : route.fallback());
    await page.goto(origin + "/activity");
    await page.getByRole("button", { name: `Actions for ${domain}`, exact: true }).first().click();
    const check = page.waitForRequest((request) => new URL(request.url()).pathname === "/api/v1/check");
    await page.getByRole("menuitem", { name: "Why?" }).click();
    const pending = await check;
    const explanation = page.getByText(domain + " — Blocked for everyone");
    try {
      if (change === "filter") {
        await expect(explanation).toBeVisible();
        appliance.data.queries.rows = [];
        await page.getByRole("searchbox", { name: "Domain contains" }).fill("absent.invalid");
        await expect(page.getByText("No queries match these filters")).toBeVisible();
      } else {
        await clearLog(page);
        await expect(page.getByText("Log cleared", { exact: true })).toBeVisible();
      }
    } finally {
      release();
    }
    await afterResponse(page, pending);
    await expect(explanation).toHaveCount(0);
    await expect(page.getByText("Could not check that domain")).toHaveCount(0);
  });
}

test("Activity holds a new query while the phone log is scrolled away from the first row", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 740 });
  await page.goto(origin + "/activity");
  const main = page.getByRole("main");
  const live = main.getByRole("switch", { name: "Live", exact: true });
  const newest = main.locator("[data-row-actions]").first();
  await expect(newest).toBeInViewport();
  await expect(live).toHaveAccessibleDescription(/^connected$/i);

  await main.evaluate((element) => { element.scrollTop = element.clientHeight; });
  await expect(newest).not.toBeInViewport();
  await expect(live).toHaveAccessibleDescription(/^holding\b/i);

  const query: StreamQueryEvent = {
    ts: now + 1, client: "192.168.1.42", deviceName: null, domain: "held-query.example.net",
    qtype: 1, blocked: false, reason: "no_match", list: null,
  };
  for (const stream of activityStreams) stream.write(`event: query\ndata: ${JSON.stringify(query)}\n\n`);
  const showNew = main.getByRole("button", { name: "Show 1 new", exact: true });
  const incoming = main.getByRole("button", { name: `Actions for ${query.domain}`, exact: true });
  await expect(showNew).toBeVisible();
  await expect(incoming).toHaveCount(0);

  await main.evaluate((element) => { element.scrollTop = 0; });
  await expect(live).toHaveAccessibleDescription(/^connected$/i);
  await expect(showNew).toHaveCount(0);
  await expect(newest.getByRole("button")).toHaveAccessibleName(`Actions for ${query.domain}`);
});

test("Activity holds only beyond eight pixels of desktop table scroll", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(origin + "/activity");
  const live = page.getByRole("switch", { name: "Live", exact: true });
  const table = page.locator('[data-slot="table-wrapper"]');
  await expect(live).toHaveAccessibleDescription(/^connected$/i);

  await table.evaluate((element) => { element.scrollTop = 9; });
  await expect(live).toHaveAccessibleDescription(/^holding\b/i);
  await table.evaluate((element) => { element.scrollTop = 8; });
  await expect(live).toHaveAccessibleDescription(/^connected$/i);
});

test("list controls wrap below the name at 320px with doubled text", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 680 });
  await page.goto(origin + "/lists");
  await page.addStyleTag({ content: "html { font-size: 200% }" });
  const name = page.getByText("HaGeZi Pro", { exact: true }).first();
  const actions = page.getByRole("button", { name: "Actions for HaGeZi Pro", exact: true });
  await expect(actions).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const fits = await name.evaluate((element) => {
    const line = parseFloat(getComputedStyle(element).lineHeight);
    return element.getBoundingClientRect().height <= line + 1;
  });
  expect(fits).toBe(true);
  expect((await actions.boundingBox())!.y).toBeGreaterThan((await name.boundingBox())!.y);
  await actions.press("Enter");
  await expect(page.getByRole("menu")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(actions).toBeFocused();
});

test("a rejected list change rolls back and leaves the error and Dismiss visible", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.goto(origin + "/lists");
  await page.addStyleTag({ content: "html { font-size: 200% }" });
  // Reject this one update locally. The default guard still blocks other writes.
  await page.route(origin + "/api/v1/lists/list-0", (route) =>
    route.fulfill({ status: 409, json: { error: "This list has changed." } }));
  const toggle = page.getByRole("switch", { name: "Enable oisd small" });
  await toggle.press("Space");
  const error = page.getByText("Could not disable the list");
  await expect(error).toBeVisible();
  await expect(toggle).toBeChecked();
  await page.locator('[data-slot="toast"]').evaluate((toast) => toast.scrollBy(0, 500));
  await expect(error).toBeInViewport({ ratio: 1 });
  const dismiss = page.getByRole("button", { name: "Dismiss" });
  await expect(dismiss).toBeInViewport({ ratio: 1 });
  await dismiss.click();
  await expect(error).toBeHidden();
});

test("a long error scrolls within the notification without moving Dismiss", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto(origin + "/lists");
  await page.route(origin + "/api/v1/lists/list-0", (route) =>
    route.fulfill({ status: 409, json: { error: "Details about a failed update. ".repeat(60) } }));
  await page.getByRole("switch", { name: "Enable oisd small" }).press("Space");
  const dismiss = page.getByRole("button", { name: "Dismiss" });
  await expect(dismiss).toBeInViewport({ ratio: 1 });
  const before = await dismiss.boundingBox();
  const scrolled = await page.locator('[data-slot="toast-description"]').evaluate((description) => {
    const toast = description.closest('[data-slot="toast"]')!;
    const edge = toast.getBoundingClientRect().bottom;
    const overflowed = description.getBoundingClientRect().bottom > edge;
    description.scrollIntoView({ block: "end" });
    return overflowed && description.getBoundingClientRect().bottom <= edge + 1;
  });
  expect(scrolled).toBe(true);
  expect(await dismiss.boundingBox()).toEqual(before);
});

async function checkAccessibility(page: Page) {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(result.violations.map(({ id, nodes }) => ({ id, targets: nodes.map((n) => n.target) }))).toEqual([]);
}

// Hold responses until the assertions finish, then return requests to the
// ordinary fixture and its same-origin checks. No fixed response delay.
async function whilePending(page: Page, pattern: string, check: () => Promise<void>) {
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(origin + pattern, async (route) => {
    await held;
    await route.fallback();
  });
  try {
    await check();
  } finally {
    release();
  }
}

for (const [path, name, expected] of [
  ["/", "Overview", "Your household is protected"],
  ["/activity", "Activity", "doubleclick.net"],
  ["/devices", "Devices", "Living room TV"],
  ["/lists", "Lists", "Set up AI review"],
  ["/settings", "Settings", "Upstream servers"],
]) {
  if (path !== "/") {
    test(path + " announces the destination while its script downloads", async ({ page }) => {
      await page.goto(origin);
      await expect(page.getByRole("slider", { name: "Hour" })).toBeVisible();
      await whilePending(page, "/assets/*.js", async () => {
        await page.getByRole("navigation").getByRole("link", { name, exact: true }).press("Enter");
        const main = page.getByRole("main");
        await expect(main.getByRole("progressbar", { name: "Loading" })).toHaveCount(1);
        await expect(main.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
        await expect(page).toHaveTitle(name + " · Cogwheel DNS");
      });
      await expect(page.getByText(expected, { exact: true }).first()).toBeVisible();
    });
  }

  test(path + " has an accessible loading state before data arrives", async ({ page }) => {
    const main = page.getByRole("main");
    const placeholder = main.locator('[data-slot="skeleton"]').first();
    const loading = main.getByRole("progressbar", { name: "Loading", exact: true });
    await whilePending(page, "/api/v1/**", async () => {
      await page.goto(origin + path);
      await expect(main.getByRole("button", { name: "Reload", exact: true })).toBeVisible();
      await expect(main.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
      await expect(placeholder).toBeVisible();
      await expect(loading).toHaveCount(1);
      if (path === "/") {
        await page.setViewportSize({ width: 320, height: 568 });
        await page.emulateMedia({ colorScheme: "dark" });
        await page.addStyleTag({ content: "html { font-size: 200% }" });
        await main.focus();
        await page.keyboard.press("PageDown");
        await expect.poll(() => main.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
      }
      await checkAccessibility(page);
    });
    await expect(page.getByText(expected, { exact: true }).first()).toBeVisible();
    await expect(placeholder).toBeHidden();
    await expect(loading).toHaveCount(0);
  });

  test(path + " keeps scrolling inside the dashboard at double text size", async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    const filter = path === "/activity" ? "?q=doubleclick&client=2001:db8:2f0b:2890:dcbb:ba78:3210:8001&verdict=blocked" : "";
    await page.goto(origin + path + filter);
    await page.addStyleTag({ content: "html { font-size: 200% }" });
    await expect(page.getByText(expected, { exact: true }).first()).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    // Pressing End before tabbing used to move the entire app off screen.
    await page.keyboard.press("End");
    const main = page.getByRole("main");
    await expect(main).toBeInViewport({ ratio: 1 });
    expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBe(568);
    await main.focus();
    await page.keyboard.press("PageDown");
    await expect.poll(() => main.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
  });

  test(path + " renders without page overflow or automated WCAG violations", async ({ page }) => {
    await page.goto(origin + path);
    await expect(page.getByText(expected, { exact: true }).first()).toBeVisible();
    await checkAccessibility(page);
    for (const width of [1280, 768, 390, 320]) {
      await page.setViewportSize({ width, height: 850 });
      await page.evaluate(() => document.fonts.ready);
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollHeight)).toBeLessThanOrEqual(850);
    }
  });
}

if (process.env.UPDATE_SCREENSHOTS === "1") {
  // Ask Chromium to repaint whole tiles. Partial repaints can leave slightly
  // different antialiasing around the Live switch after the log arrives.
  test.use({ launchOptions: { args: ["--disable-partial-raster"] } });

  for (const [name, path, width, height, colorScheme] of [
    ["overview", "/", 1440, 1000, "light"],
    ["overview-dark", "/", 1440, 1000, "dark"],
    ["activity", "/activity", 1440, 940, "light"],
    ["mobile", "/", 390, 844, "light"],
  ] as const) {
    test("capture " + name, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await page.emulateMedia({ colorScheme });
      await page.goto(origin + path);
      await expect(page.getByText("doubleclick.net", { exact: true }).first()).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({ path: "../../docs/assets/screenshot-" + name + ".png", animations: "disabled" });
    });
  }
}
