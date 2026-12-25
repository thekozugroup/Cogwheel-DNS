import type React from "react";
import { ArrowUpRightIcon } from "lucide-react";
import { Link } from "react-router-dom";

/** The whole summary is a link. The arrow is decorative, so it never adds
 * a second focus stop or a nested button to a tile. */
export function StatTile({
  icon: Icon,
  title,
  detail,
  to,
}: {
  icon: React.ElementType;
  title: React.ReactNode;
  detail: React.ReactNode;
  to: string;
}) {
  return (
    <Link
      className="group flex min-w-0 items-center gap-3 rounded-3xl bg-card p-gutter transition-colors hover:bg-surface"
      to={to}
    >
      <span className="flex size-[44px] shrink-0 items-center justify-center rounded-full bg-surface @max-[14rem]/page:hidden">
        <Icon aria-hidden className="size-5 stroke-[1.7]" />
      </span>
      <span className="tabular min-w-0 [overflow-wrap:anywhere]">
        <span className="block text-base font-medium tracking-tight">{title}</span>
        <span className="block text-[0.8125rem] text-muted-foreground">{detail}</span>
      </span>
      <ArrowUpRightIcon aria-hidden className="ms-auto size-[18px] shrink-0 text-muted-foreground group-hover:text-foreground" />
    </Link>
  );
}
