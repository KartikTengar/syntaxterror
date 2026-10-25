import * as React from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

/**
 * The digest.
 *
 * A SHA-256 is 64 hex characters: too long to read and too important to
 * paraphrase. It is shown in full, in monospace, and it can be copied —
 * but the copy is an explicit action, never automatic, and the value is
 * only ever rendered after the backend has returned it or verified it.
 */
export function HashValue({
  value,
  label,
  className,
  copyable = true,
}: {
  value: string | null | undefined;
  label?: string;
  className?: string;
  copyable?: boolean;
}) {
  const [copied, setCopied] = React.useState(false);

  if (!value) {
    return (
      <span className={cn("text-xs text-muted-foreground", className)}>
        {label ? `${label}: ` : ""}
        Not available
      </span>
    );
  }

  return (
    <span className={cn("inline-flex items-center gap-1.5", className)}>
      <code
        className="dt-mono break-all text-code"
        title={value}
        aria-label={label ? `${label} ${value}` : value}
      >
        {value}
      </code>
      {copyable ? (
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label={label ? `Copy the ${label}` : "Copy the digest"}
          onClick={() => {
            void navigator.clipboard?.writeText(value).then(() => {
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1500);
            });
          }}
        >
          {copied ? (
            <Check
              className="h-3.5 w-3.5 text-status-succeeded-fg"
              aria-hidden="true"
            />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </Button>
      ) : null}
    </span>
  );
}

/**
 * The identifier chip.
 *
 * A case id, an artifact id, a job id. They are long, they are opaque,
 * and they are the thing an analyst pastes into a ticket — so they are
 * monospace and selectable, and they are labelled with what they are.
 */
export function Identifier({
  value,
  kind,
  className,
}: {
  value: string | null | undefined;
  kind:
    | "case"
    | "artifact"
    | "job"
    | "analysis"
    | "engine run"
    | "finding"
    | "comparison"
    | "graph edge";
  className?: string;
}) {
  if (!value) {
    return (
      <span className={cn("text-xs text-muted-foreground", className)}>
        No {kind} id
      </span>
    );
  }
  return (
    <code
      className={cn(
        "dt-mono inline-block rounded-sm border border-border bg-surface-muted px-1 py-0.5 text-code",
        className,
      )}
      title={`${kind} id ${value}`}
    >
      <span className="sr-only">{kind} id </span>
      {value}
    </code>
  );
}

/**
 * The technical metadata list.
 *
 * A definition list, because the pairs really are term/definition pairs
 * and a table of them reads as a spreadsheet. Unknown values say
 * "Not recorded" — they are never rendered as an empty cell, which
 * reads as "nothing was found".
 */
export function DetailList({
  items,
  className,
  columns = 2,
}: {
  items: { term: string; value: React.ReactNode; mono?: boolean }[];
  className?: string;
  columns?: 1 | 2;
}) {
  return (
    <dl
      className={cn(
        "grid gap-x-6 gap-y-2",
        columns === 2 ? "sm:grid-cols-2" : "grid-cols-1",
        className,
      )}
    >
      {items.map((item) => (
        <div key={item.term} className="min-w-0">
          <dt className="text-2xs uppercase tracking-wide text-muted-foreground">
            {item.term}
          </dt>
          <dd
            className={cn(
              "mt-0.5 break-words text-sm text-foreground",
              item.mono && "dt-mono",
            )}
          >
            {item.value ?? "Not recorded"}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * The metric.
 *
 * A number, and — always — where the number came from. A count without
 * a source is a claim without a witness, and the interface refuses to
 * make one. When the backend cannot supply the figure, the tile says
 * "Unavailable" instead of showing a zero.
 */
export function MetricTile({
  label,
  value,
  source,
  tone = "neutral",
  className,
}: {
  label: string;
  value: React.ReactNode;
  /** Where the number came from, in the analyst's language. */
  source: string;
  tone?: "neutral" | "warning" | "critical";
  className?: string;
}) {
  return (
    <div
      className={cn(
        "rounded border border-border bg-surface-raised px-3 py-2",
        className,
      )}
    >
      <p className="text-2xs uppercase tracking-wide text-muted-foreground">
        {label}
      </p>
      <p
        className={cn(
          "mt-1 text-xl font-semibold tabular-nums",
          tone === "warning"
            ? "text-status-partial-fg"
            : tone === "critical"
              ? "text-destructive"
              : "text-foreground",
        )}
      >
        {value}
      </p>
      <p className="mt-1 text-2xs leading-snug text-muted-foreground">
        {source}
      </p>
    </div>
  );
}
