"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

/**
 * The progress primitive.
 *
 * The Stitch export wraps `@radix-ui/react-progress`; the production
 * manifest does not carry that package, so this is the same markup and
 * the same classes rendered with the native progressbar role. The
 * indicator moves with the same transform, so nothing about the
 * appearance changes.
 */
export interface ProgressProps extends React.ComponentProps<"div"> {
  value?: number | null;
}

function Progress({ className, value, ...props }: ProgressProps) {
  const bounded = Math.min(100, Math.max(0, value ?? 0));
  return (
    <div
      data-slot="progress"
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={bounded}
      className={cn(
        "bg-primary/20 relative h-2 w-full overflow-hidden rounded-full",
        className,
      )}
      {...props}
    >
      <div
        data-slot="progress-indicator"
        className="bg-primary h-full w-full flex-1 transition-all"
        style={{ transform: `translateX(-${100 - bounded}%)` }}
      />
    </div>
  );
}

export { Progress };
