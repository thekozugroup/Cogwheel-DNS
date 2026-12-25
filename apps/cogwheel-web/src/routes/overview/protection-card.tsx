import React from "react";
import { Link } from "react-router-dom";
import { ArrowUpRightIcon, PlayIcon, RotateCwIcon, ShieldCheckIcon, ShieldAlertIcon, ShieldIcon } from "lucide-react";
import type { Tone } from "@/components/app/status-indicator";
import { useProtectionSummary } from "@/components/layout/protection-state";
import { Button } from "@/components/ui/button";
import { IconButton } from "@/components/ui/icon-button";
import { useCogwheelActions, useCogwheelStatus, useSnapshot } from "@/data/context";
import { useProtectionActions } from "@/hooks/use-protection";
import { api } from "@/lib/api";
import { AI_STOPPED, aiBlockers, filteredSentence, usesNoLists } from "@/lib/derive";
import { formatCount, formatDuration, formatShare, pluralize } from "@/lib/format";
import { cn } from "@/lib/utils";

type Answer = {
  tone: Tone;
  headline: React.ReactNode;
  support: React.ReactNode;
  action?: React.ReactNode;
};

/** Keep the appliance's current state separate from its historical counts.
 * A paused or unreachable resolver can still have blocked queries today. */
function useAnswer(): Answer {
  const { lists, last_24h: day, ai } = useSnapshot("overview");
  const { devices } = useSnapshot("devices");
  const catalogue = useSnapshot("lists");
  const { busy, upstreamFailing } = useCogwheelStatus();
  const { mutate, reload } = useCogwheelActions();
  const { resume } = useProtectionActions();
  const { state, paused, remaining, offline, current, detailsKnown } = useProtectionSummary();

  if (!current) {
    return {
      tone: state.tone,
      headline: offline ? "Cogwheel is not answering" : state.label,
      support: state.detail,
      action: (
        <Button onClick={() => void reload()}>
          <RotateCwIcon aria-hidden /> Try again
        </Button>
      ),
    };
  }

  if (paused) {
    return {
      tone: "warn",
      headline: <>Protection is paused · <span className="tabular">{formatDuration(remaining)}</span> left</>,
      support: "All devices use unfiltered DNS until protection resumes.",
      action: (
        <Button isLoading={busy === "resume-runtime"} onClick={() => void resume()}>
          <PlayIcon aria-hidden /> Resume protection
        </Button>
      ),
    };
  }

  if (upstreamFailing) {
    return {
      tone: "bad",
      headline: "Lookups are failing",
      support: state.detail,
      action: <Button asChild><Link to="/settings">Check upstream settings</Link></Button>,
    };
  }

  if (lists.enabled === 0) {
    return {
      tone: "warn",
      headline: lists.total === 0 ? "No blocklists yet" : "Every blocklist is switched off",
      support: state.detail,
      action: <Button asChild><Link to="/lists">Go to Lists</Link></Button>,
    };
  }

  if (!lists.downloaded) {
    const refreshLists = () =>
      void mutate({
        key: "list-refresh-all",
        action: () => api.refreshLists(),
        successTitle: "Lists refreshed",
        successDetail: (results) =>
          results.length === 1 ? `Checked ${results[0].name}.` : `Checked ${results.length} lists.`,
        failureTitle: "Could not refresh lists",
      });

    return {
      tone: "warn",
      headline: "Your blocklists have not downloaded yet",
      support: `Until one does, only ${aiBlockers(ai)} blocking anything.`,
      action: (
        <Button isLoading={busy === "list-refresh-all"} onClick={refreshLists}>
          <RotateCwIcon aria-hidden /> Refresh lists
        </Button>
      ),
    };
  }

  if (day.queries === 0) {
    return {
      tone: "idle",
      headline: "Cogwheel is ready",
      support: `No queries in the last 24 hours. Connect a device below to filter its requests with ${pluralize(lists.enabled, "blocklist")}.`,
    };
  }

  if (!detailsKnown) return { tone: state.tone, headline: state.label, support: state.detail };

  const enabled = new Set(catalogue.lists.filter((list) => list.enabled).map((list) => list.id));
  return {
    tone: "good",
    headline: "Your household is protected",
    support: (
      <>
        {filteredSentence(
          devices.filter((device) => !device.filtering).map((device) => device.name),
          devices.filter((device) => device.filtering && usesNoLists(device, enabled)).map((device) => device.name),
          ai,
        )}
        {ai.applying && AI_STOPPED.has(ai.state) ? (
          <> AI review has stopped. Its verdicts still apply. <Link className="underline underline-offset-4" to="/lists">See Lists</Link>.</>
        ) : null}
      </>
    ),
  };
}

/* A static field of dotted paths across the protection surface. It's
   decorative, so changing the page size never changes a data encoding. */
const signal = (
  <svg
    aria-hidden
    className="pointer-events-none absolute inset-0 -z-10 size-full"
    fill="none"
    preserveAspectRatio="none"
    stroke="currentColor"
    strokeLinecap="round"
    viewBox="0 0 480 320"
  >
    {Array.from({ length: 26 }, (_, i) => (
      <path
        d={`M-20 ${148 + i * 5} C142 ${116 + i * 6} 288 ${314 - i * 6} 500 ${12 + i * 7}`}
        key={i}
        opacity={0.63 - Math.abs(i - 13) * 0.044}
        strokeDasharray="0.1 9"
        strokeWidth={1.5 + i * 0.03}
      />
    ))}
  </svg>
);

export function ProtectionCard() {
  const { tone, headline, support, action } = useAnswer();
  const { last_24h: day } = useSnapshot("overview");
  const headingId = React.useId();
  const traffic = day.queries > 0;
  const count = formatCount(day.blocked);
  const Icon = tone === "good" ? ShieldCheckIcon : tone === "idle" ? ShieldIcon : ShieldAlertIcon;

  return (
    <section
      aria-labelledby={headingId}
      className={cn(
        "protection-card @container/protection relative isolate flex min-w-0 flex-col overflow-hidden rounded-3xl p-panel",
        "text-white [overflow-wrap:anywhere]",
        traffic ? "min-h-[280px] gap-8" : "min-h-[220px] gap-6",
      )}
      data-tone={tone}
    >
      {signal}
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-base font-medium">
          <Icon aria-hidden className="size-5 shrink-0 @max-[13rem]/protection:hidden" />
          {traffic ? "Blocked queries" : "DNS protection"}
        </div>
        {traffic ? (
          <IconButton
            asChild
            className="size-[36px] bg-white/80 text-primary-foreground hover:bg-white hover:text-primary-foreground"
            label="Show blocked queries in Activity"
            tooltipPlacement="bottom"
          >
            <Link to="/activity?verdict=blocked"><ArrowUpRightIcon aria-hidden className="size-[18px]" /></Link>
          </IconButton>
        ) : null}
      </div>
      {traffic ? (
        <div className="-mt-5">
          <p className="query-count tabular" style={{ "--characters": count.length } as React.CSSProperties}>
            {count}
          </p>
          <p className="mt-1 text-sm">{formatShare(day.blocked, day.queries)} of all queries</p>
        </div>
      ) : null}
      <div className="protection-status relative mt-auto">
        <h2
          className={cn(
            "leading-tight",
            traffic ? "text-xl font-semibold" : "text-[clamp(1.375rem,5cqi,2.625rem)] font-medium tracking-tight",
          )}
          id={headingId}
        >
          {headline}
        </h2>
        <p className="mt-1.5 max-w-[62ch] text-pretty text-sm leading-relaxed">{support}</p>
        {action ? <div className="mt-4">{action}</div> : null}
      </div>
    </section>
  );
}
