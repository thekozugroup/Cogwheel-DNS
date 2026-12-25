import React from "react";
import { api, errorMessage } from "@/lib/api";
import { whySentence } from "@/lib/derive";
import { notify } from "@/lib/toast";
import type { Filters, Row } from "./model";

/** Only the latest Why? request belongs to the current view of the log. */
export function useQueryExplanation(filters: Filters) {
  const [why, setWhy] = React.useState<string | null>(null);
  const pending = React.useRef<AbortController | null>(null);
  const dismissWhy = React.useCallback(() => {
    pending.current?.abort();
    pending.current = null;
    setWhy(null);
  }, []);

  React.useLayoutEffect(() => {
    setWhy(null);
    return () => pending.current?.abort();
  }, [filters]);

  const explain = React.useCallback(async (row: Row) => {
    dismissWhy();
    const controller = new AbortController();
    pending.current = controller;
    try {
      const result = await api.check(row.domain, row.client, { signal: controller.signal });
      if (!controller.signal.aborted) setWhy(whySentence(row, result));
    } catch (cause) {
      if (!controller.signal.aborted) notify.error("Could not check that domain", errorMessage(cause));
    }
  }, [dismissWhy]);

  return { why, dismissWhy, explain };
}
