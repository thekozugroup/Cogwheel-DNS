import { ark } from "@ark-ui/react/factory";
import type React from "react";
import { tv, type VariantProps } from "tailwind-variants";
import { cn } from "@/lib/utils";
import { Spinner } from "@/components/ui/spinner";

const buttonVariants = tv({
  base: [
    "relative",
    "inline-flex shrink-0 items-center justify-center gap-2",
    // A label wraps rather than running off its card. Buttons keep their one-
    // line size everywhere they fit — `shrink-0` stops a flex row from
    // squeezing them — and only a container narrower than the label, which is
    // a phone at 200% text, makes it take a second line. It used to be
    // `whitespace-nowrap` and a fixed height, and "Load older than 9:59:47 PM"
    // ran 168px past a 375px card. So the sizes below are minimum heights.
    "max-w-full font-medium text-sm",
    "rounded-full [overflow-wrap:anywhere]",
    // Everything a button animates, named rather than `transition-all`: the focus
    // outline is the one thing that must be there the instant the key is released,
    // and `all` was easing it in over 150 ms.
    "transition-[color,background-color,border-color,box-shadow,transform,opacity]",
    "disabled:pointer-events-none disabled:opacity-64",
    "data-disabled:pointer-events-none data-disabled:opacity-64",
    "aria-disabled:pointer-events-none aria-disabled:opacity-64",
    "data-[state=loading]:pointer-events-none",
    "aria-invalid:border-destructive",
    "[&_svg:not([class*='size-'])]:size-4 [&_svg]:pointer-events-none [&_svg]:shrink-0",
    "motion-reduce:transition-none!",
  ],
  variants: {
    variant: {
      default: "bg-primary text-primary-foreground hover:bg-primary/88",
      outline: "bg-muted text-foreground hover:bg-accent",
      // Consequences and the confirmation name what will be lost. A red
      // control would compete with a blocked or failed status beside it.
      destructive: "bg-muted text-foreground hover:bg-accent",
      secondary: "bg-secondary text-secondary-foreground hover:bg-accent",
      ghost: "hover:bg-accent hover:text-accent-foreground",
      link: "text-primary underline-offset-4 hover:underline",
    },
    size: {
      xs: ["min-h-7", "gap-1.5", "px-2.5 py-1", "text-xs", "[&_svg:not([class*='size-'])]:size-3"],
      sm: ["min-h-8", "px-3 py-1.5", "gap-1.5", "[&_svg:not([class*='size-'])]:size-3.5"],
      md: ["min-h-10", "px-4", "py-2"],
      lg: ["min-h-11", "px-5", "py-2"],
      xl: ["min-h-12", "text-base", "px-5", "py-2.5"],
      "icon-xs": "size-7",
      "icon-sm": "size-8",
      "icon-md": "size-9",
      "icon-lg": "size-10",
      "icon-xl": "size-11 [&_svg:not([class*='size-'])]:size-5",
    },
    clickEffect: {
      true: "active:not-aria-[haspopup]:scale-[0.98]",
    },
    pill: {
      true: [
        "rounded-full",
        "has-[>svg]:data-[size=xs]:pe-3",
        "has-[>svg]:data-[size=sm]:pe-3.5",
        "has-[>svg]:data-[size=md]:pe-4",
        "has-[>svg]:data-[size=lg]:pe-4.5",
        "has-[>svg]:data-[size=xl]:pe-5",
      ],
    },
  },
  defaultVariants: {
    variant: "default",
    size: "md",
    clickEffect: true,
    pill: false,
  },
});

export interface ButtonProps
  extends React.ComponentProps<typeof ark.button>,
    VariantProps<typeof buttonVariants> {
  /**
   * Apply a click effect to the button
   *
   * @default true
   */
  clickEffect?: boolean;
  /**
   * Show a loading indicator
   *
   * @default false
   */
  isLoading?: boolean;
}

export const Button = (props: ButtonProps) => {
  const {
    variant = "default",
    size = "md",
    clickEffect = true,
    pill = false,
    isLoading = false,
    className,
    children,
    ...rest
  } = props;

  return (
    <ark.button
      className={cn(
        buttonVariants({ variant, size, clickEffect, pill }),
        className
      )}
      data-size={size}
      data-slot="button"
      data-state={isLoading ? "loading" : "idle"}
      data-variant={variant}
      type="button"
      {...rest}
      aria-busy={isLoading}
      disabled={isLoading || rest.disabled}
      aria-disabled={isLoading || rest["aria-disabled"]}
    >
      {isLoading ? (
        <>
          <span aria-hidden className="invisible inline-flex items-center gap-2">
            {children}
          </span>

          <span className="sr-only">{children}</span>

          <span className="absolute inset-0 flex items-center justify-center">
            <Spinner aria-hidden />
          </span>
        </>
      ) : (
        children
      )}
    </ark.button>
  );
};
