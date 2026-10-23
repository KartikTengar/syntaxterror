import * as React from "react";
import { AlertTriangle, Info, Loader2, WifiOff } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

/**
 * The state panel.
 *
 * Every screen in this interface has to be able to say one of several
 * *different* things, and the difference is not cosmetic: "there is
 * nothing here", "the request failed", "you are not allowed to see
 * this", "the service is unreachable", "the data is older than you
 * think" and "this feature does not exist yet" are six different facts
 * and the analyst reacts to each of them differently.
 *
 * A single generic error banner would flatten all six, and a wrong
 * reaction to a partial result is how an analyst comes to believe
 * something the system never said.
 */

export type StateKind =
  | "loading"
  | "empty"
  | "error"
  | "partial"
  | "offline"
  | "unauthorized"
  | "not_found"
  | "unavailable"
  | "not_implemented"
  | "stale";

const TONE: Record<
  StateKind,
  {
    border: string;
    icon: React.ComponentType<{ className?: string }>;
    label: string;
  }
> = {
  loading: {
    border: "border-border",
    icon: Loader2,
    label: "Loading",
  },
  empty: {
    border: "border-border",
    icon: Info,
    label: "Empty",
  },
  error: {
    border: "border-destructive/50",
    icon: AlertTriangle,
    label: "Failed",
  },
  partial: {
    border: "border-status-partial-fg/50",
    icon: AlertTriangle,
    label: "Partial result",
  },
  offline: {
    border: "border-status-partial-fg/50",
    icon: WifiOff,
    label: "Disconnected",
  },
  unauthorized: {
    border: "border-status-partial-fg/50",
    icon: AlertTriangle,
    label: "Not permitted",
  },
  not_found: {
    border: "border-border",
    icon: Info,
    label: "Not found",
  },
  unavailable: {
    border: "border-border",
    icon: Info,
    label: "Unavailable",
  },
  not_implemented: {
    border: "border-border",
    icon: Info,
    label: "Not available yet",
  },
  stale: {
    border: "border-status-partial-fg/50",
    icon: AlertTriangle,
    label: "Stale",
  },
};

export interface StatePanelProps {
  kind: StateKind;
  /** What happened, in the analyst's language. */
  title: string;
  /** Why it happened, or what it means. */
  description?: React.ReactNode;
  /** The action that might help, when one exists and is safe. */
  action?: { label: string; onClick: () => void; disabled?: boolean };
  /** A second, quieter action. */
  secondaryAction?: { label: string; onClick: () => void };
  className?: string;
  children?: React.ReactNode;
}

export function StatePanel({
  kind,
  title,
  description,
  action,
  secondaryAction,
  className,
  children,
}: StatePanelProps) {
  const tone = TONE[kind];
  const Icon = tone.icon;
  const isLoading = kind === "loading";
  return (
    <div
      role={kind === "error" ? "alert" : "status"}
      aria-live={kind === "loading" ? "polite" : undefined}
      className={cn(
        "flex flex-col items-start gap-2 rounded border border-dashed bg-surface-muted/50 px-4 py-5",
        tone.border,
        className,
      )}
    >
      <div className="flex items-start gap-2">
        <Icon
          className={cn(
            "mt-0.5 h-4 w-4 shrink-0",
            isLoading && "animate-spin",
            kind === "error" ? "text-destructive" : "text-muted-foreground",
          )}
          aria-hidden="true"
        />
        <div className="space-y-1">
          <p className="text-sm font-semibold text-foreground">
            <span className="sr-only">{tone.label}: </span>
            {title}
          </p>
          {description ? (
            <div className="max-w-prose text-xs leading-relaxed text-muted-foreground">
              {description}
            </div>
          ) : null}
        </div>
      </div>
      {children}
      {action || secondaryAction ? (
        <div className="flex items-center gap-2 pt-1">
          {action ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={action.onClick}
              disabled={action.disabled}
            >
              {action.label}
            </Button>
          ) : null}
          {secondaryAction ? (
            <Button size="sm" variant="ghost" onClick={secondaryAction.onClick}>
              {secondaryAction.label}
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/**
 * The inline note.
 *
 * It carries a caveat, a limitation or an interpretation. In this
 * interface a caveat is not a warning decoration: it is the sentence
 * that says what a number does *not* mean, and it is rendered next to
 * the number it qualifies.
 */
export function Callout({
  title,
  children,
  tone = "info",
  className,
}: {
  title?: string;
  children: React.ReactNode;
  tone?: "info" | "warning" | "critical";
  className?: string;
}) {
  const toneClass =
    tone === "critical"
      ? "border-destructive/50 bg-destructive-subtle"
      : tone === "warning"
        ? "border-status-partial-fg/50 bg-status-partial-bg"
        : "border-border bg-surface-muted";
  const textClass =
    tone === "critical"
      ? "text-destructive"
      : tone === "warning"
        ? "text-status-partial-fg"
        : "text-foreground";
  return (
    <div
      className={cn("rounded border px-3 py-2 text-xs", toneClass, className)}
    >
      {title ? (
        <p className={cn("mb-1 font-semibold", textClass)}>{title}</p>
      ) : null}
      <div className="leading-relaxed text-muted-foreground">{children}</div>
    </div>
  );
}
