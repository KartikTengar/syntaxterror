import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

/**
 * The badge.
 *
 * A badge is never the only carrier of a meaning: the label text is the
 * meaning, and the colour is a reinforcement. `variant` therefore names
 * *what the badge is about* (severity, status, provenance) and never
 * "green" or "red".
 */
const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 text-2xs font-semibold uppercase tracking-wide whitespace-nowrap",
  {
    variants: {
      variant: {
        neutral: "border-border bg-surface-muted text-muted-foreground",
        accent: "border-transparent bg-primary-subtle text-primary",
        outline: "border-line-strong bg-transparent text-foreground",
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
      variant: "neutral",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

export { Badge, badgeVariants };
