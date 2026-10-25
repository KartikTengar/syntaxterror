import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";

import { cn } from "@/lib/utils";

/**
 * The badge primitive, ported from the Stitch export.
 *
 * The reference variants are the first four. The production status,
 * severity and provenance variants are kept on the same component and
 * expressed with the reference's tinted-background / coloured-label
 * pattern, so an existing forensic screen keeps its meaning without
 * introducing a second badge.
 */
const badgeVariants = cva(
  "inline-flex items-center justify-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium w-fit whitespace-nowrap shrink-0 [&>svg]:size-3 [&>svg]:pointer-events-none focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[3px] transition-[color,box-shadow] overflow-hidden",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-primary text-primary-foreground [a&]:hover:bg-primary/90",
        secondary:
          "border-transparent bg-secondary text-secondary-foreground [a&]:hover:bg-secondary/90",
        destructive:
          "border-transparent bg-destructive text-white [a&]:hover:bg-destructive/90 dark:bg-destructive/60",
        outline:
          "text-foreground [a&]:hover:bg-accent [a&]:hover:text-accent-foreground",

        /* Production semantic variants. */
        neutral: "border-transparent bg-muted text-muted-foreground",
        accent: "border-transparent bg-primary/10 text-primary",
        severityCritical:
          "border-transparent bg-severity-critical-bg text-severity-critical-fg",
        severityHigh:
          "border-transparent bg-severity-high-bg text-severity-high-fg",
        severityMedium:
          "border-transparent bg-severity-medium-bg text-severity-medium-fg",
        severityLow:
          "border-transparent bg-severity-low-bg text-severity-low-fg",
        severityInfo:
          "border-transparent bg-severity-info-bg text-severity-info-fg",
        severityNone:
          "border-transparent bg-severity-none-bg text-severity-none-fg",
        statusSucceeded:
          "border-transparent bg-status-succeeded-bg text-status-succeeded-fg",
        statusPartial:
          "border-transparent bg-status-partial-bg text-status-partial-fg",
        statusFailed:
          "border-transparent bg-status-failed-bg text-status-failed-fg",
        statusRunning:
          "border-transparent bg-status-running-bg text-status-running-fg",
        statusPending:
          "border-transparent bg-status-pending-bg text-status-pending-fg",
        statusSkipped:
          "border-transparent bg-status-skipped-bg text-status-skipped-fg",
        statusUnknown:
          "border-transparent bg-status-unknown-bg text-status-unknown-fg",
        statusTimeout:
          "border-transparent bg-status-timeout-bg text-status-timeout-fg",
        provenanceObserved:
          "border-transparent bg-provenance-observed-bg text-provenance-observed-fg",
        provenanceInferred:
          "border-transparent bg-provenance-inferred-bg text-provenance-inferred-fg",
        provenanceImported:
          "border-transparent bg-provenance-imported-bg text-provenance-imported-fg",
        provenanceSynthetic:
          "border-transparent bg-provenance-synthetic-bg text-provenance-synthetic-fg",
        provenanceHeuristic:
          "border-transparent bg-provenance-heuristic-bg text-provenance-heuristic-fg",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {
  asChild?: boolean;
}

function Badge({ className, variant, asChild = false, ...props }: BadgeProps) {
  const Comp = asChild ? Slot : "span";

  return (
    <Comp
      data-slot="badge"
      className={cn(badgeVariants({ variant }), className)}
      {...props}
    />
  );
}

export { Badge, badgeVariants };
