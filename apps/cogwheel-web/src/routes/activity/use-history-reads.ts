import React from "react";
import type { Filters } from "./model";

type Slot = "first" | "older";
type Read = { controller: AbortController; pending: boolean };
type Reads = Partial<Record<Slot, Read>>;

function abortReads(reads: Reads) {
  reads.first?.controller.abort();
  reads.older?.controller.abort();
  delete reads.first;
  delete reads.older;
}

/** A replacement invalidates pagination. Retain its signal even after the
 * response so a superseding read can also invalidate queued React updates. */
export function useHistoryReads(filters: Filters, attempt: number) {
  const active = React.useRef<Reads | null>(null);
  const [loadingOlder, setLoadingOlder] = React.useState(false);

  React.useLayoutEffect(() => {
    const reads: Reads = {};
    active.current = reads;
    setLoadingOlder(false);
    return () => {
      active.current = null;
      abortReads(reads);
    };
  }, [filters, attempt]);

  const cancelReads = React.useCallback(() => {
    if (!active.current) return false;
    abortReads(active.current);
    setLoadingOlder(false);
    return true;
  }, []);

  const beginRead = React.useCallback((kind: "history" | "refresh" | "older") => {
    const reads = active.current;
    if (!reads || (kind !== "history" && reads.first?.pending)) return;
    const slot: Slot = kind === "older" ? "older" : "first";
    if (slot === "older") {
      if (reads.older?.pending) return;
      reads.older?.controller.abort();
    } else {
      abortReads(reads);
    }
    const controller = new AbortController();
    reads[slot] = { controller, pending: true };
    setLoadingOlder(slot === "older");
    return {
      signal: controller.signal,
      finish() {
        const read = active.current?.[slot];
        if (read?.controller !== controller) return;
        read.pending = false;
        if (slot === "older") setLoadingOlder(false);
      },
    };
  }, []);

  return { beginRead, cancelReads, loadingOlder };
}
