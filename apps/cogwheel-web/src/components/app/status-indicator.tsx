import { TONE_VARIANT } from "@/lib/derive";
import { cn } from "@/lib/utils";
import { Status } from "@/components/ui/status";

export type Tone = "good" | "warn" | "bad" | "idle";

const WORD: Record<Tone, string> = { good: "OK", warn: "Warning", bad: "Problem", idle: "Idle" };

/** A short, wrapping status label. Put longer details in the row itself. */
export function StatusPill({
  tone,
  label,
  verdict = false,
  className,
}: {
  tone: Tone;
  label: string;
  /**
   * The label is itself the meaning — a query's "Blocked", a rule's "Allow" —
   * so no hidden status word goes in front of it. A block rule is a decision,
   * not a problem, and was announced as "Problem: Block".
   */
  verdict?: boolean;
  className?: string;
}) {
  const variant = TONE_VARIANT[tone];
  const word = WORD[tone];

  return (
    <span
      className={cn(
        "inline-flex min-h-6 max-w-full items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium",
        {
          good: "bg-success/10 text-success-foreground",
          warn: "bg-warning/14 text-warning-foreground",
          bad: "bg-destructive/10 text-destructive-foreground",
          idle: "bg-muted text-foreground",
        }[tone],
        className,
      )}
    >
      <Status size="sm" variant={variant} />
      {verdict ? null : <span className="sr-only">{word}: </span>}
      {label}
    </span>
  );
}
