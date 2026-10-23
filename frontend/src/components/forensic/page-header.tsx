import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * The page header.
 *
 * Every page starts with the same three things: what the page is, what
 * it is about, and — where the API supplies one — the identifier of the
 * thing it is about. An analyst reading a screenshot of the page should
 * be able to tell which case it belongs to.
 */
export function PageHeader({
  title,
  description,
  actions,
  context,
  className,
}: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  /** The identifier line, e.g. the case id. */
  context?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-wrap items-start justify-between gap-3 border-b border-border bg-surface px-4 py-3",
        className,
      )}
    >
      <div className="min-w-0 space-y-1">
        <h1 className="text-base font-semibold tracking-tight text-foreground">
          {title}
        </h1>
        {description ? (
          <div className="max-w-3xl text-xs leading-relaxed text-muted-foreground">
            {description}
          </div>
        ) : null}
        {context ? (
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            {context}
          </div>
        ) : null}
      </div>
      {actions ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {actions}
        </div>
      ) : null}
    </div>
  );
}

/** The body of a page: a consistent gutter and a maximum reading width. */
export function PageBody({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn("mx-auto w-full max-w-[1600px] space-y-4 p-4", className)}
    >
      {children}
    </div>
  );
}

/**
 * The section heading.
 *
 * The `<h2>` is real: the page has a hierarchy, and a screen reader
 * user navigates by it.
 */
export function SectionHeading({
  children,
  className,
  id,
}: {
  children: React.ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <h2
      id={id}
      className={cn(
        "text-xs font-semibold uppercase tracking-wide text-muted-foreground",
        className,
      )}
    >
      {children}
    </h2>
  );
}
