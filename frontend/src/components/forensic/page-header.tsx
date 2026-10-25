import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * The page header.
 *
 * It is the main card's header in the reference composition: the page
 * title, a one-line description of what the page is for, and the actions
 * that belong to it. The reference calls this the main-content header;
 * production keeps the same element at the top of every page so that a
 * page rendered on its own (and in its tests) still has its title.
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
    <header
      className={cn(
        "flex min-h-16 shrink-0 flex-wrap items-center justify-between gap-4 border-b border-border bg-card px-6 py-3",
        className,
      )}
    >
      <div className="min-w-0">
        <h1 className="text-lg font-semibold tracking-tight text-foreground">
          {title}
        </h1>
        {description ? (
          <div className="mt-0.5 line-clamp-2 max-w-3xl text-sm leading-snug text-muted-foreground">
            {description}
          </div>
        ) : null}
        {context ? (
          <div className="mt-1 flex flex-wrap items-center gap-2">
            {context}
          </div>
        ) : null}
      </div>
      {actions ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {actions}
        </div>
      ) : null}
    </header>
  );
}

/**
 * The body of a page: the main card's scroll region and the reference's
 * 24px gutter.
 */
export function PageBody({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "min-h-0 w-full flex-1 space-y-5 overflow-y-auto p-6",
        className,
      )}
    >
      {children}
    </div>
  );
}

/**
 * The section heading.
 *
 * The `<h2>` is real: the page has a hierarchy, and a screen reader user
 * navigates by it. The treatment matches the reference's small uppercase
 * labels rather than competing with the card titles.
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
