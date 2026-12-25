import React from "react";
import { Outlet, useLocation, useNavigate } from "react-router-dom";
import { RotateCwIcon, WifiOffIcon } from "lucide-react";
import { useCogwheelActions, useCogwheelStatus, useLastUpdatedAt, useSnapshot } from "@/data/context";
import { emptyOverview } from "@/lib/constants";
import { PRIMARY_NAV, isScreenShortcut, navItemForPath } from "@/lib/nav";
import { formatClock } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { SidebarInset, SidebarProvider, SidebarTrigger, useSidebar } from "@/components/ui/sidebar";
import { Toaster } from "@/components/ui/toast";
import { AppSidebar } from "@/components/layout/app-sidebar";
import { Mark } from "@/components/layout/mark";
import { ProtectionChip } from "@/components/layout/protection";
import { useProtectionSummary } from "@/components/layout/protection-state";

/** True when the event target is a place a bare keystroke means something else. */
function isTextEntry(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

/**
 * ⌘ + digit jumps between screens on a Mac (lib/nav.ts says why only there);
 * a bare `/` focuses the screen's search field everywhere.
 */
function Shortcuts() {
  const navigate = useNavigate();

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (isScreenShortcut(event)) {
        const destination = PRIMARY_NAV.find((item) => item.digit === event.key);
        if (destination) {
          event.preventDefault();
          navigate(destination.to);
        }
        return;
      }

      if (event.metaKey || event.ctrlKey || event.altKey || isTextEntry(event.target)) return;

      if (event.key === "/") {
        const search = document.querySelector<HTMLInputElement>('[data-screen-search="true"]');
        if (search) {
          event.preventDefault();
          search.focus();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [navigate]);

  return null;
}

/**
 * Persistent banner so a poll outage degrades the page instead of blanking it.
 *
 * The live region is always mounted and the banner is put into it, so its
 * arrival is announced; it is the one notice of an outage (there used to be a
 * toast as well, saying the same thing and then leaving while the outage
 * stayed).
 */
function StaleBanner() {
  const { stale, phase } = useCogwheelStatus();
  // The body is the only reader of the poll clock, and it is mounted only while
  // the data is stale: a healthy poll then renders no component at all.
  return (
    <div role="status">
      {stale && phase === "ready" ? (
        <div className="px-[16px] pb-2 sm:px-[24px] md:pt-4 md:pb-0 xl:px-[36px]">
          <StaleBannerBody />
        </div>
      ) : null}
    </div>
  );
}

function StaleBannerBody() {
  const { error, connected, failures } = useCogwheelStatus();
  const { reload } = useCogwheelActions();
  const lastUpdatedAt = useLastUpdatedAt();
  // Nothing has ever loaded, from the network or the cache: there is no
  // last-known data to be showing, and saying so was the first thing a person
  // read on an appliance that had never answered.
  const never = useSnapshot("overview") === emptyOverview;
  const summary = !connected && never
    ? "Cogwheel is not answering."
    : lastUpdatedAt || (!never && failures.overview)
      ? "Showing last-known data."
      : "Some data is unavailable.";
  const affected = Object.keys(failures);

  return (
    <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center gap-x-3 gap-y-1 rounded-2xl bg-warning/15 px-4 py-3">
      <WifiOffIcon aria-hidden className="size-4 shrink-0 text-warning-foreground" />
      <p className="min-w-0 flex-1 basis-36 text-foreground text-sm [overflow-wrap:anywhere]">
        <span className="font-medium">{summary}</span>{" "}
        {affected.length > 0 && connected ? `Could not refresh ${affected.join(", ")}. ` : null}
        {lastUpdatedAt ? `Last successful update ${formatClock(Math.floor(lastUpdatedAt / 1000))}. ` : null}
        {error}
      </p>
      <Button onClick={() => void reload()} size="sm" variant="outline">
        <RotateCwIcon aria-hidden />
        Retry
      </Button>
    </div>
  );
}

/** On desktop, the sidebar carries the navigation. Keep the top of the
 * workspace free unless the compact layout needs a warning or a retry. */
function TopBar() {
  const { isMobile, state: sidebar } = useSidebar();
  const { state } = useProtectionSummary();
  const warning = state.tone === "warn" || state.tone === "bad";

  return (
    <header className="@container/top z-20 max-h-[50dvh] shrink-0 overflow-y-auto">
      {isMobile ? (
        <div className="flex min-h-[64px] items-center gap-[12px] px-[16px] pt-[max(8px,env(safe-area-inset-top))] pb-[8px] sm:px-[24px]">
          <SidebarTrigger className="frost size-[44px] bg-card" size="icon-xl" />
          <span className={cn("flex min-w-0 items-center gap-[8px]", warning && "@max-[36rem]/top:hidden")}>
            <Mark className="size-[24px] shrink-0" />
            <span className="display-tight text-[min(1.125rem,25px)] font-semibold">Cogwheel</span>
          </span>
          <span className="ms-auto flex min-w-0 items-center">
            <ProtectionChip />
          </span>
        </div>
      ) : sidebar === "collapsed" && warning ? (
        <div className="flex justify-end px-[24px] pt-[16px] xl:px-[36px]">
          <ProtectionChip />
        </div>
      ) : null}
      <StaleBanner />
    </header>
  );
}

export function AppLayout() {
  const location = useLocation();
  const mainRef = React.useRef<HTMLElement>(null);

  // Route changes must reset the scroll position; the scroll container is
  // <main>, not the document, so the browser will not do it for us.
  React.useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 });
    const route = navItemForPath(location.pathname);
    document.title = route ? `${route.label} · Cogwheel DNS` : "Cogwheel DNS";
  }, [location.pathname]);

  return (
    <SidebarProvider>
      {/* First in DOM order, so the first Tab reaches it. Rendered inside the
          inset it would sit behind the whole sidebar — six focus stops past the
          point at which it would have been of any use.

          It moves focus itself rather than trusting the fragment: <main> is a
          scroll container inside the page, not the document, and a target that
          cannot take focus leaves the next Tab starting from the top again. */}
      <a
        className={cn(
          "sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50",
          "focus:rounded-full focus:bg-popover focus:px-3 focus:py-2 focus:text-sm",
        )}
        href="#main"
        onClick={(event) => {
          event.preventDefault();
          mainRef.current?.focus();
        }}
      >
        Skip to content
      </a>

      <AppSidebar />
      <SidebarInset>
        <TopBar />

        {/* Keep the page keyboard-scrollable. Positioning main keeps absolute
            screen-reader text inside its scroll area so the document stays put. */}
        <main className="relative min-h-0 flex-1 overflow-y-auto overscroll-contain focus-visible:-outline-offset-2" id="main" ref={mainRef} tabIndex={0}>
          <Outlet />
        </main>
      </SidebarInset>

      <Shortcuts />
      <Toaster />
    </SidebarProvider>
  );
}
