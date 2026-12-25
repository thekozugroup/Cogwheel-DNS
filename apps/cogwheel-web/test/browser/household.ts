import type { AiStatus, DeviceList, ListCatalogue, Overview, QueryPage, Rule, Settings } from "../../src/lib/api";
import { emptyOverview, emptySettings } from "../../src/lib/constants";

// Synthetic, repeatable data for browser tests and the screenshots in the guides.
export const now = Date.parse("2026-06-12T17:46:00Z") / 1000;
const hours = [
  480, 310, 195, 209, 304, 621, 890, 1194, 1487, 940, 757, 774,
  1024, 1622, 1300, 977, 1145, 1547, 1872, 2034, 1752, 1475, 1107, 834,
];
const perHour = hours.map((queries, i) => ({
  queries,
  hour: (Math.floor(now / 3600) - 23 + i) * 3600,
  blocked: Math.floor(queries * (0.255 + 0.1 * Math.sin(i * 2.41))),
}));

function ranked(...rows: [string, number][]) {
  return rows.map(([domain, count]) => ({ domain, count }));
}

const lists: ListCatalogue = {
  lists: [
    { name: "oisd small", url: "https://small.oisd.nl", rule_count: 56633 },
    { name: "HaGeZi Pro", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", rule_count: 112896 },
    { name: "StevenBlack", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", rule_count: 14850 },
  ].map((list, i) => ({
    ...list,
    id: "list-" + i, kind: i === 2 ? "hosts" : "adblock", enabled: true,
    last_ok_at: now - 1360 - i * 530, last_fetched_at: now - 1360 - i * 530,
    last_error: null, note: null, due: false,
  })),
  presets: [],
};

const devices: DeviceList = {
  devices: ["Studio MacBook", "Living room TV", "Kitchen speaker", "Work laptop", "Tablet", "Bedroom TV"]
    .map((name, i) => ({
      name, id: "device-" + i, ip_address: "192.168.1." + (10 + i), filtering: i !== 3,
      all_lists: true, lists: [], rules: [], last_seen_at: now - (5 + i * 168),
      queries_24h: [5600, 4931, 4005, 3570, 2746, 1769][i],
      blocked_24h: [1621, 1491, 1234, 0, 999, 659][i],
    })),
  unnamed_clients: [
    { ip: "192.168.1.32", queries_24h: 1631, blocked_24h: 263, last_seen_at: now - 103 },
    { ip: "192.168.1.37", queries_24h: 598, blocked_24h: 58, last_seen_at: now - 1131 },
  ],
};

const rules: Rule[] = [
  { id: 1, domain: "photos.example.net", action: "allow", device_id: null, device_name: null, created_at: now - 3785 },
];

const overview: Overview = {
  ...emptyOverview,
  runtime: {
    ...emptyOverview.runtime,
    queries_total: 157946, blocked_total: 37815, cache_hits_total: 110832,
    cache_hit_latency_avg_ns: 45400, cache_miss_latency_avg_ns: 13255320,
  },
  last_24h: {
    queries: perHour.reduce((sum, row) => sum + row.queries, 0),
    blocked: perHour.reduce((sum, row) => sum + row.blocked, 0),
    per_hour: perHour, active_clients: 8, named_devices: 6, unnamed_clients: 2,
  },
  lists: { enabled: 3, total: 3, rules_loaded: 184379, last_ok_at: now - 1360, downloaded: true },
  top_blocked: ranked(
    ["doubleclick.net", 1342], ["google-analytics.com", 988], ["ads.youtube.com", 755],
    ["app-measurement.com", 606], ["metrics.icloud.com", 413], ["adservice.google.com", 378],
    ["ads.facebook.com", 328], ["analytics.tiktok.com", 286], ["ads.twitter.com", 207], ["ads.linkedin.com", 168],
  ),
  top_queried: ranked(
    ["icloud.com", 2124], ["google.com", 1921], ["apple.com", 1773], ["youtube.com", 1628], ["github.com", 1382],
    ["doubleclick.net", 1342], ["spotify.com", 1292], ["netflix.com", 1148], ["google-analytics.com", 988], ["amazon.com", 963],
  ),
  connect: { targets: ["192.168.1.2"], port: 53 },
};

const settings: Settings = {
  ...emptySettings, version: "0.1.0", schema_version: 2, block_mode: "nxdomain",
  upstreams: [{ spec: "1.1.1.1:53", protocol: "UDP", encrypted: false }],
  http_bind: "0.0.0.0:8080", dns_udp_bind: "0.0.0.0:53", dns_tcp_bind: "0.0.0.0:53",
  advertised_targets: overview.connect.targets, refresh_interval_secs: 86400,
  retention: { history_days: 7, max_rows: 250000, prune_interval_secs: 3600 },
  db_path: "/data/cogwheel.db", db_size_bytes: 69145232, lists_dir: "/data/lists",
  protected_suffixes: ["local", "home.arpa"],
  ai: { ...emptySettings.ai, available: true, base_url: "https://openrouter.ai/api/v1", sends_to: "OpenRouter" },
};

const ai: AiStatus = {
  available: true, unavailable_reason: null, enabled: false, state: "off", model: null,
  zero_retention: true, sends_to: "OpenRouter", daily_limit_usd: 0.1,
  key: { source: "none", limit_usd: null, limit_remaining_usd: null, checked_at: null },
  today: { spent_usd: 0, requests: 0, overrides: 0, resets_at: now + 6000 },
  verdicts: { block: 0, allow: 0, ignore: 0, applied_block: 0, applied_allow: 0 },
  queue: { waiting: 0, dropped: 0 }, last_review_at: null, last_error: null,
};

const queries: QueryPage = {
  next_before: null, logging: true,
  rows: Array.from({ length: 48 }, (_, i) => {
    const device = devices.devices[i % 8];
    const blocked = device?.filtering !== false && i % 3 === 0;
    const domains = blocked ? overview.top_blocked : overview.top_queried;
    return {
      id: 48 - i, ts: now - 6 * i, client: device?.ip_address ?? devices.unnamed_clients[i % 2].ip,
      device_id: device?.id ?? null, device_name: device?.name ?? null,
      domain: domains[(i * 7) % (blocked ? 10 : 5)].domain, qtype: i % 4 === 1 ? 28 : 1,
      blocked, reason: blocked ? "list" : device?.filtering === false ? "unfiltered" : "no_match",
      list: blocked ? lists.lists[i % 2].name : null,
    };
  }),
};

export const household = { overview, devices, lists, rules, settings, queries, ai };
