import { Link } from "react-router-dom";
import { ActivityIcon, ArrowUpRightIcon, CalendarDaysIcon, LayersIcon, MonitorSmartphoneIcon } from "lucide-react";
import { api, type Overview } from "@/lib/api";
import { formatCount, formatRelative, pluralize } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useCogwheelActions, useCogwheelStatus, useSnapshot } from "@/data/context";
import { saveQuickRule } from "@/data/quick-rule";
import { notify } from "@/lib/toast";
import { IconButton } from "@/components/ui/icon-button";
import { Skeleton } from "@/components/ui/skeleton";
import { PageHeader, PageSections, PageShell } from "@/components/app/page";
import { StatTile } from "@/components/app/stat-tile";
import { emptyOverview } from "@/lib/constants";
import { ConnectCard, DnsSummary } from "./overview/connect";
import { DomainCard } from "./overview/domain-card";
import { HourStrip } from "./overview/hour-strip";
import { ProtectionCard } from "./overview/protection-card";
import "./overview/overview.css";

/** When a device has yet to use the resolver, show the address and setup
 * instructions first. A cleared log is different: the hourly rollups remain. */
export function OverviewScreen() {
  const overview = useSnapshot("overview");
  const settings = useSnapshot("settings");
  const { phase } = useCogwheelStatus();
  const { mutate } = useCogwheelActions();
  const day = overview.last_24h;
  const loading = phase === "loading";
  const never = overview === emptyOverview;
  const firstRun = !never && day.queries === 0;
  const logEmpty = overview.top_queried.length === 0;
  const loggingOff = settings.version !== "" && settings.retention.history_days === 0;

  const addRule = (domain: string, action: "allow" | "block") =>
    void saveQuickRule({ api, mutate, notify }, domain, action, "household");

  return (
    <PageShell>
      <PageHeader
        actions={
          <span className="frost inline-flex min-h-[44px] items-center gap-2 rounded-full bg-card px-4 text-sm font-medium @max-[22rem]/page:px-3">
            <CalendarDaysIcon aria-hidden className="size-4 @max-[22rem]/page:hidden" />
            <span className="@max-[22rem]/page:sr-only">Last 24 hours</span>
            <span aria-hidden className="hidden @max-[22rem]/page:inline">24h</span>
          </span>
        }
        title="Overview"
      />
      <PageSections>
        <div
          className={cn(
            "grid gap-gutter",
            (loading || day.queries > 0) && "@min-[42rem]/page:grid-cols-[minmax(0,0.82fr)_minmax(0,1.18fr)]",
          )}
        >
          {loading ? (
            <OverviewSkeleton />
          ) : (
            <>
              <ProtectionCard />
              {day.queries > 0 ? <Traffic overview={overview} /> : null}
            </>
          )}
        </div>

        {loading || never ? null : firstRun ? (
          <>
            <ConnectCard {...overview.connect} />
            <Note title="Waiting for the first query.">
              The hourly chart appears once a device uses Cogwheel for DNS.
            </Note>
          </>
        ) : (
          <>
            <NetworkSummary overview={overview} />
            {logEmpty ? (
              loggingOff ? (
                <Note title="Query logging is off.">
                  Rankings use the query log. To keep history, set{" "}
                  <code>COGWHEEL_<wbr />RETENTION__<wbr />HISTORY_<wbr />DAYS</code> above zero.{" "}
                  <Link className="underline underline-offset-4" to="/settings">See how to apply changes</Link>.
                </Note>
              ) : (
                <Note title="No domains to show yet.">
                  Rankings update about once a minute. The counts above still cover the last 24 hours.
                </Note>
              )
            ) : (
              <div className="@container">
                <div className="grid grid-cols-1 gap-gutter @4xl:grid-cols-2">
                  <DomainCard
                    blocked
                    empty={
                      day.blocked === 0
                        ? {
                            title: "Nothing blocked in the last 24 hours",
                            description: "No queries matched a blocking rule.",
                          }
                        : {
                            title: "No blocked domains to show yet",
                            description: "This ranking uses the query log and updates about once a minute.",
                          }
                    }
                    onAllow={(domain) => addRule(domain, "allow")}
                    onBlock={(domain) => addRule(domain, "block")}
                    rows={overview.top_blocked}
                    title="Top blocked"
                  />
                  <DomainCard
                    blocked={false}
                    empty={{
                      title: "No queries in the log yet",
                      description: "Names appear here as devices resolve through Cogwheel.",
                    }}
                    onAllow={(domain) => addRule(domain, "allow")}
                    onBlock={(domain) => addRule(domain, "block")}
                    rows={overview.top_queried}
                    title="Top queried"
                  />
                </div>
              </div>
            )}
          </>
        )}
      </PageSections>
    </PageShell>
  );
}

function OverviewSkeleton() {
  return (
    <>
      {[0, 1].map((key) => (
        <div aria-busy="true" aria-label="Loading" className="min-h-[280px] rounded-3xl bg-card p-panel" key={key}>
          <Skeleton className="h-6 w-2/3 max-w-52" />
          <Skeleton className="mt-5 h-12 w-1/2" />
          <Skeleton className="mt-14 h-5 w-3/4" />
          <Skeleton className="mt-3 h-4 w-full" />
        </div>
      ))}
    </>
  );
}

function Traffic({ overview }: { overview: Overview }) {
  const { last_24h: day, runtime } = overview;
  const count = formatCount(day.queries);
  return (
    <section aria-labelledby="hourly-title" className="traffic-panel @container/traffic flex min-w-0 flex-col rounded-3xl bg-card p-panel">
      <div className="flex min-w-0 items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-base font-medium tracking-tight" id="hourly-title">
          <ActivityIcon aria-hidden className="size-5 shrink-0 @max-[13rem]/traffic:hidden" /> Queries by hour
        </h2>
        <IconButton asChild className="size-[36px] bg-surface" label="View all queries in Activity" tooltipPlacement="bottom">
          <Link to="/activity"><ArrowUpRightIcon aria-hidden className="size-[18px]" /></Link>
        </IconButton>
      </div>
      <div className="mt-2 mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <p className="query-count tabular" style={{ "--characters": count.length } as React.CSSProperties}>
          {count}<span className="sr-only"> queries in the last 24 hours</span>
        </p>
        {runtime.queries_total > 0 && runtime.queries_total !== day.queries ? (
          <span className="tabular text-sm text-muted-foreground">{formatCount(runtime.queries_total)} since restart</span>
        ) : null}
      </div>
      <HourStrip blocked={day.blocked} buckets={day.per_hour} queries={day.queries} />
    </section>
  );
}

function NetworkSummary({ overview }: { overview: Overview }) {
  const { last_24h: day, lists } = overview;
  return (
    <div className="grid grid-cols-1 gap-gutter @min-[35rem]/page:grid-cols-2 @min-[53rem]/page:grid-cols-3">
      <StatTile
        detail={`${formatCount(day.named_devices)} named · ${formatCount(day.unnamed_clients)} unnamed`}
        icon={MonitorSmartphoneIcon}
        title={`${pluralize(day.active_clients, "device")} seen`}
        to="/devices"
      />
      <StatTile
        detail={<>{pluralize(lists.rules_loaded, "rule")} · {updatedLabel(lists.last_ok_at)}</>}
        icon={LayersIcon}
        title={lists.enabled < lists.total
          ? `${lists.enabled} of ${pluralize(lists.total, "blocklist")} on`
          : pluralize(lists.enabled, "blocklist")}
        to="/lists"
      />
      <DnsSummary {...overview.connect} />
    </div>
  );
}

function updatedLabel(lastOk: number | null): string {
  if (lastOk === null) return "No download yet";
  return Date.now() / 1000 - lastOk < 60 ? "Just updated" : formatRelative(lastOk);
}

/** One line standing in for a section that has nothing to show, and saying why. */
function Note({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <p className="min-w-0 rounded-3xl bg-card px-panel py-4 text-sm text-muted-foreground wrap-anywhere">
      <span className="font-medium text-foreground">{title}</span> {children}
    </p>
  );
}
