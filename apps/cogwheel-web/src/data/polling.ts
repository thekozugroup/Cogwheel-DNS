import type { CogwheelStatus, ControlPlaneSnapshot } from "@/data/context";

type Field = keyof ControlPlaneSnapshot;

/** Per-session history. A successful overview cannot vouch for a failed device list. */
export function createPollTracker() {
  const updated: Partial<Record<Field, number>> = {};
  let failures: CogwheelStatus["failures"] = {};

  return {
    shouldPoll(field: Field) {
      return field === "overview" || field in failures;
    },

    record(field: Field, error: string | null, at: number) {
      if (error === null) updated[field] = at;
      // Status is shared by every screen. Repeated results must keep its identity.
      if ((failures[field] ?? null) === error) return;
      failures = { ...failures };
      if (error === null) delete failures[field];
      else failures[field] = error;
    },

    get failures() {
      return failures;
    },

    lastUpdatedAt(): number | null {
      const failed = Object.keys(failures) as Field[];
      if (failed.length === 0) return updated.overview ?? null;
      let oldest = Infinity;
      for (const field of failed) {
        const at = updated[field];
        if (at === undefined) return null;
        oldest = Math.min(oldest, at);
      }
      return oldest;
    },
  };
}
