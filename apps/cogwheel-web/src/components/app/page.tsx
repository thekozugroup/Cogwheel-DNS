import React from "react";
import { RefreshCwIcon } from "lucide-react";
import { useCogwheelActions, useCogwheelStatus } from "@/data/context";
import { IconButton } from "@/components/ui/icon-button";
import { cn } from "@/lib/utils";

export function PageShell({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div
      className={cn(
        "group/page @container/page mx-auto w-full max-w-[1440px] px-[16px] pt-3 pb-[max(24px,env(safe-area-inset-bottom))]",
        "sm:px-[24px] md:pt-[32px] xl:px-[36px] xl:pt-[40px] xl:pb-[36px]",
        className,
      )}
    >
      {/* Several cards can load together. Expose one indeterminate progress bar
          until the last placeholder leaves the page. */}
      <progress aria-label="Loading" className="sr-only hidden group-has-[[data-slot=skeleton]]/page:block" />
      {children}
    </div>
  );
}

export function PageSections({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("flex min-w-0 flex-col gap-gutter", className)}>{children}</div>;
}

/** Refresh all five reads on request. The background poll only updates Overview. */
function ReloadButton() {
  const { reload } = useCogwheelActions();
  const { phase, busy, stale } = useCogwheelStatus();
  const [loading, setLoading] = React.useState(false);
  const [reported, setReported] = React.useState(false);

  React.useEffect(() => {
    if (!reported) return;
    if (stale) {
      setReported(false);
      return;
    }
    const timeout = window.setTimeout(() => setReported(false), 3000);
    return () => window.clearTimeout(timeout);
  }, [reported, stale]);

  const refresh = async () => {
    if (loading) return;
    setLoading(true);
    setReported(false);
    try {
      await reload();
      setReported(true);
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <IconButton
        className="frost size-[44px] bg-card hover:bg-surface"
        disabled={phase === "loading" || Boolean(busy)}
        isLoading={loading}
        label="Reload"
        onClick={() => void refresh()}
        size="icon-xl"
        tooltip="Reload dashboard data"
        tooltipPlacement="bottom"
      >
        <RefreshCwIcon aria-hidden className="size-[18px]" />
      </IconButton>
      <span className="sr-only" role="status">
        {reported && !stale ? "Dashboard data reloaded." : null}
      </span>
    </>
  );
}

export function PageHeader({
  title,
  description,
  actions,
  showReload = true,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  showReload?: boolean;
}) {
  return (
    <header className="mb-5 flex flex-wrap items-center justify-between gap-x-4 gap-y-3 @xl/page:mb-7">
      <h1 className="min-w-0 text-[2.125rem]/[1.08] font-[550] tracking-[-0.055em] text-foreground [overflow-wrap:anywhere] @xl/page:text-[2.75rem] @4xl/page:text-[3.25rem]">
        {title}
      </h1>
      {actions || showReload ? (
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {actions}
          {showReload ? <ReloadButton /> : null}
        </div>
      ) : null}
      {description ? <p className="basis-full text-sm text-muted-foreground @xl/page:text-base">{description}</p> : null}
    </header>
  );
}
