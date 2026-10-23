import * as React from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

/**
 * The pagination control.
 *
 * It follows the API's contract: an offset, a limit and a total that is
 * the count of the *matching* records. The control computes the page
 * numbers from the total it is given; it never fetches.
 *
 * The whole control is a `<nav>` with an accessible name, and its
 * buttons are real buttons, so it is usable with a keyboard alone.
 */
export interface PaginationProps {
  /** The total number of matching records. */
  total: number;
  /** The current offset. */
  offset: number;
  /** The page size. */
  limit: number;
  /**
   * How many records this page actually holds.
   *
   * The last page of a listing is usually short, and a control that
   * said "1–25 of 26" while showing three records would be lying about
   * what is on the screen. When the count is known it is used.
   */
  itemCount?: number;
  onOffsetChange: (offset: number) => void;
  /** What is being paged. Used in the accessible name. */
  itemLabel?: string;
  className?: string;
}

export function Pagination({
  total,
  offset,
  limit,
  itemCount,
  onOffsetChange,
  itemLabel = "records",
  className,
}: PaginationProps) {
  const pageSize = Math.max(1, limit);
  const page = Math.floor(offset / pageSize) + 1;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const first = total === 0 ? 0 : offset + 1;
  const last =
    itemCount !== undefined
      ? Math.min(total, offset + itemCount)
      : Math.min(total, offset + pageSize);

  const pages = pageWindow(page, pageCount);

  return (
    <nav
      aria-label={`${itemLabel} pagination`}
      className={cn(
        "flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground",
        className,
      )}
    >
      <p aria-live="polite">
        {total === 0
          ? `No ${itemLabel}`
          : `${first}–${last} of ${total} ${itemLabel}`}
      </p>
      <div className="flex items-center gap-1">
        <Button
          size="sm"
          variant="outline"
          onClick={() => onOffsetChange(Math.max(0, offset - pageSize))}
          disabled={offset <= 0}
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="sr-only sm:not-sr-only">Previous</span>
        </Button>
        {pages.map((entry, index) =>
          entry === null ? (
            <span
              key={`gap-${index}`}
              className="px-1 text-muted-foreground"
              aria-hidden="true"
            >
              …
            </span>
          ) : (
            <Button
              key={entry}
              size="sm"
              variant={entry === page ? "default" : "ghost"}
              aria-current={entry === page ? "page" : undefined}
              aria-label={`Page ${entry}`}
              onClick={() => onOffsetChange((entry - 1) * pageSize)}
            >
              {entry}
            </Button>
          ),
        )}
        <Button
          size="sm"
          variant="outline"
          onClick={() => onOffsetChange(offset + pageSize)}
          disabled={offset + pageSize >= total}
        >
          <span className="sr-only sm:not-sr-only">Next</span>
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>
    </nav>
  );
}

/**
 * The page numbers to show: the current page, its neighbours and the
 * first and last page, with a gap where the pages were skipped.
 */
function pageWindow(page: number, pageCount: number): (number | null)[] {
  if (pageCount <= 7) {
    return Array.from({ length: pageCount }, (_, index) => index + 1);
  }
  const pages: (number | null)[] = [1];
  const start = Math.max(2, page - 1);
  const end = Math.min(pageCount - 1, page + 1);
  if (start > 2) pages.push(null);
  for (let index = start; index <= end; index += 1) pages.push(index);
  if (end < pageCount - 1) pages.push(null);
  pages.push(pageCount);
  return pages;
}
