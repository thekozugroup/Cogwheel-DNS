import React from "react";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * Guard for anything irreversible. `description` must name the exact target —
 * "Delete OISD Big" reads very differently from "Delete this item" when the
 * wrong row is selected.
 */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  tone = "neutral",
  consequence,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  /**
   * The state the appliance will be in afterwards, which colours the
   * consequence line: `bad` for what is lost (a deleted list, a cleared log),
   * `warn` for what is degraded (a pause, a device left with no list), and
   * `neutral` for the rest. The pause said red for a state that is yellow
   * everywhere else in the product.
   */
  tone?: "bad" | "warn" | "neutral";
  /**
   * Extra line spelling out what changes on the appliance. Several lines when
   * one action changes several things — Clear log also empties part of the AI
   * list — each its own sentence in the same tinted aside.
   */
  consequence?: string | readonly string[];
  onConfirm: () => void | Promise<void>;
}) {
  const [working, setWorking] = React.useState(false);

  const confirm = async () => {
    if (working) return;
    setWorking(true);
    try {
      await onConfirm();
      onOpenChange(false);
    } finally {
      setWorking(false);
    }
  };

  return (
    <AlertDialog
      onOpenChange={(details) => {
        if (!working) onOpenChange(details.open);
      }}
      open={open}
    >
      <AlertDialogContent size="sm">
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        {consequence && consequence.length > 0 ? (
          <div className="px-panel pb-panel">
            <div
              className={cn(
                "space-y-2 rounded-xl p-3 text-sm",
                tone === "bad"
                  ? "bg-destructive/10 text-destructive-foreground"
                  : tone === "warn"
                    ? "bg-warning/12 text-warning-foreground"
                    : "bg-muted text-foreground",
              )}
            >
              {(typeof consequence === "string" ? [consequence] : consequence).map((line) => (
                <p key={line}>{line}</p>
              ))}
            </div>
          </div>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={working}>Cancel</AlertDialogCancel>
          <Button isLoading={working} onClick={confirm}>
            {confirmLabel}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
