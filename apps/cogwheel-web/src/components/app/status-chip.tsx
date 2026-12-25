import type React from "react";
import { cn } from "@/lib/utils";
import { Status } from "@/components/ui/status";
import type { Tone } from "@/components/app/status-indicator";

const TONE: Record<Tone, { variant: "success" | "warning" | "destructive" | "default"; word: string }> = {
  good: { variant: "success", word: "OK" },
  warn: { variant: "warning", word: "Warning" },
  bad: { variant: "destructive", word: "Problem" },
  idle: { variant: "default", word: "Idle" },
};

/** Site-wide status with a text label and an optional action, such as Resume. */
export function StatusChip({
  tone,
  children,
  action,
  className,
}: {
  tone: Tone;
  /** The state in words. Put changing numbers in a `tabular` span. */
  children: React.ReactNode;
  /** The control that ends the state, e.g. a Resume button. */
  action?: React.ReactNode;
  className?: string;
}) {
  const { variant, word } = TONE[tone];

  return (
    <span className={cn("inline-flex min-w-0 flex-wrap items-center justify-end gap-2", className)}>
      <span
        className={cn(
          "inline-flex min-h-9 min-w-0 items-center gap-2 rounded-full bg-surface px-3 pointer-coarse:min-h-11",
          "font-medium text-foreground text-sm",
        )}
      >
        <Status size="sm" variant={variant} />
        {/* One inline run, so the gap between dot and words does not also
            open up between "Paused ·", the countdown and "left". */}
        <span className="min-w-0 [overflow-wrap:anywhere]">
          <span className="sr-only">{word}: </span>
          {children}
        </span>
      </span>
      {action}
    </span>
  );
}
