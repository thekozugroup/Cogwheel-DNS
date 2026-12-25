"use client";

import { ark } from "@ark-ui/react/factory";
import type React from "react";
import { cn } from "@/lib/utils";

interface TableProps extends React.ComponentProps<typeof ark.table> {
  /**
   * Whether the table rows are hoverable.
   *
   * @default true
   */
  isHoverable?: boolean;
  /**
   * The variant of the table.
   *
   * @default "plain"
   */
  variant?: "plain" | "striped";
  /**
   * Classes for the scrolling wrapper. There is exactly one scroll container
   * around a table: a caller that caps the height puts the cap here rather
   * than on a second wrapper, because a sticky header sticks to its nearest
   * scrolling ancestor — with two, it stuck to the inner one, which never
   * scrolled, and the header left with the first row.
   */
  wrapperClassName?: string;
}

export const Table = (props: TableProps) => {
  const { variant = "plain", isHoverable = true, className, wrapperClassName, ...rest } = props;

  return (
    <div className={cn("relative w-full overflow-auto rounded-2xl", wrapperClassName)} data-slot="table-wrapper">
      <ark.table
        className={cn(
          "group/table",
          "w-full border-separate border-spacing-x-0 border-spacing-y-1",
          "caption-bottom",
          "text-foreground text-sm",
          className
        )}
        data-hoverable={isHoverable}
        data-slot="table"
        data-variant={variant}
        {...rest}
      />
    </div>
  );
};

export const TableHeader = (props: React.ComponentProps<typeof ark.thead>) => {
  const { className, ...rest } = props;

  return (
    <ark.thead className={className} data-slot="table-header" {...rest} />
  );
};

export interface TableBodyProps
  extends React.ComponentProps<typeof ark.tbody> {}

export const TableBody = (props: TableBodyProps) => {
  const { className, ...rest } = props;

  return (
    <ark.tbody className={className} data-slot="table-body" {...rest} />
  );
};

export const TableRow = (props: React.ComponentProps<typeof ark.tr>) => {
  const { className, ...rest } = props;

  return (
    <ark.tr
      className={cn(
        "data-[state=selected]:[&>td]:bg-accent",
        "group-data-[variant=striped]/table:even:[&>td]:bg-muted",
        "group-data-[hoverable=true]/table:hover:[&>td]:bg-accent",
        className
      )}
      data-slot="table-row"
      {...rest}
    />
  );
};

export const TableHead = (props: React.ComponentProps<typeof ark.th>) => {
  const { className, ...rest } = props;

  return (
    <ark.th
      className={cn(
        "h-9 px-3",
        "text-left align-middle",
        "font-medium text-muted-foreground",
        "rtl:text-right",
        "has-[[role=checkbox]]:ps-2 has-[[role=checkbox]]:pe-0",
        className
      )}
      data-slot="table-head"
      {...rest}
    />
  );
};

export const TableCell = (props: React.ComponentProps<typeof ark.td>) => {
  const { className, ...rest } = props;

  return (
    <ark.td
      className={cn(
        "whitespace-nowrap bg-surface px-3 py-2 align-middle",
        "first:rounded-s-xl last:rounded-e-xl",
        "has-[[role=checkbox]]:ps-2 has-[[role=checkbox]]:pe-0",
        className
      )}
      data-slot="table-cell"
      {...rest}
    />
  );
};
