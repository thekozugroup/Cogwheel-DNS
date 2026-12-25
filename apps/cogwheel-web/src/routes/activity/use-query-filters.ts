import React from "react";
import { useSearchParams } from "react-router-dom";
import { VERDICTS, type Filters, type Verdict } from "./model";

/** Keep the editable domain text separate from the trimmed query shared by
 * the URL, the history request and the live stream. A deep link can set any
 * combination of domain, device and verdict before the first read. */
export function useQueryFilters() {
  const [params, setParams] = useSearchParams();
  const [device, setDevice] = React.useState(() => params.get("client") || "all");
  const [verdict, setVerdict] = React.useState<Verdict>(() => {
    const asked = params.get("verdict");
    return VERDICTS.find((option) => option === asked) ?? "all";
  });
  const [search, setSearch] = React.useState(() => params.get("q") ?? "");
  const query = search.trim() || undefined;
  React.useEffect(() => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        const set = (key: string, value: string | null) => (value ? next.set(key, value) : next.delete(key));
        set("q", query ?? null);
        set("verdict", verdict === "all" ? null : verdict);
        set("client", device === "all" ? null : device);
        return next.toString() === current.toString() ? current : next;
      },
      { replace: true },
    );
  }, [device, query, setParams, verdict]);

  const filters = React.useMemo<Filters>(
    () => ({
      client: device !== "all" && device !== "unnamed" ? device : undefined,
      unnamed: device === "unnamed" ? true : undefined,
      blocked: verdict === "all" ? undefined : verdict === "blocked",
      q: query,
    }),
    [device, query, verdict],
  );

  const filtered = device !== "all" || verdict !== "all" || filters.q !== undefined;

  const clearFilters = React.useCallback(() => {
    setDevice("all");
    setVerdict("all");
    setSearch("");
  }, []);

  const [initiallyOpen] = React.useState(() => params.has("client") || params.has("verdict"));
  return {
    filters,
    filtered,
    clearFilters,
    fields: {
      device,
      initiallyOpen,
      onDevice: setDevice,
      onSearch: setSearch,
      onVerdict: setVerdict,
      search,
      verdict,
    },
  };
}
