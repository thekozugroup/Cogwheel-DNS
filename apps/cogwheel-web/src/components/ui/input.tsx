"use client";

import { FieldInput } from "@ark-ui/react/field";
import type React from "react";
import { tv, type VariantProps } from "tailwind-variants";
import { cn } from "@/lib/utils";

const inputVariants = tv({
  base: [
    "peer",
    "w-full min-w-0",
    "px-3.5",
    "bg-surface",
    "text-base md:text-sm",
    "rounded-lg border-b border-input",
    "placeholder:text-muted-foreground",
    "file:inline-flex file:h-7 file:items-center file:border-0",
    "file:font-medium file:text-foreground file:text-sm",
    "transition-[color,box-shadow]",
    "focus-visible:border-primary",
    // Use the readable foreground for errors and the accent for edges.
    "aria-invalid:border-destructive aria-invalid:text-destructive-foreground",
    "data-invalid:border-destructive data-invalid:text-destructive-foreground",
    "dark:aria-invalid:border-destructive-foreground",
    "dark:data-invalid:border-destructive-foreground dark:data-invalid:ring-destructive-foreground/40",
    "disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-64",
    "motion-reduce:transition-none!",
  ],
  variants: {
    size: {
      sm: ["h-8"],
      md: ["h-10"],
      lg: ["h-11"],
    },
  },
  defaultVariants: {
    size: "md",
  },
});

export interface InputProps
  extends Omit<React.ComponentProps<typeof FieldInput>, "size">,
    VariantProps<typeof inputVariants> {}

export const Input = (props: InputProps) => {
  const { size = "md", type = "text", className, ...rest } = props;

  return (
    <FieldInput
      className={cn(inputVariants({ size }), className)}
      data-size={size}
      data-slot="input"
      type={type}
      {...rest}
    />
  );
};
