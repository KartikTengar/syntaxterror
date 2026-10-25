"use client";

import * as React from "react";
import Link from "next/link";
import {
  Activity,
  ArrowUpRight,
  BadgeCheck,
  FileText,
  FolderKanban,
  ListChecks,
  Network,
  PackageSearch,
  Search,
} from "lucide-react";

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useCases } from "@/lib/api/hooks";

const SHORTCUTS = [
  { href: "/artifacts", label: "Artifacts / APKs", icon: PackageSearch },
  { href: "/analyses", label: "Analyses", icon: Activity },
  { href: "/findings", label: "Findings", icon: ListChecks },
  { href: "/evidence", label: "Evidence graph", icon: Network },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/verification", label: "Verification", icon: BadgeCheck },
];

/**
 * The global search.
 *
 * The reference has a search control in the rail. Production makes it
 * real: it filters the cases the API returned for this caller and offers
 * the workspace sections as direct destinations. It never downloads
 * every case, and it says so when the list is only the first page.
 */
export function SearchDialog({
  open,
  onOpenChange,
  onNavigate,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onNavigate?: () => void;
}) {
  const [query, setQuery] = React.useState("");
  const cases = useCases({ limit: 50 });

  // The query is cleared as part of closing, not by an effect that
  // watches the closed state: closing is an event, not a render.
  const handleOpenChange = (next: boolean) => {
    if (!next) setQuery("");
    onOpenChange(next);
  };

  const results = React.useMemo(() => {
    const items = cases.data?.items ?? [];
    const needle = query.trim().toLowerCase();
    if (!needle) return items.slice(0, 6);
    return items
      .filter((record) =>
        [
          record.name,
          record.description ?? "",
          record.id,
          record.created_by,
          ...record.tags,
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle),
      )
      .slice(0, 12);
  }, [cases.data, query]);

  const close = () => {
    handleOpenChange(false);
    onNavigate?.();
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="p-0">
        <DialogHeader className="pr-12">
          <DialogTitle>Search</DialogTitle>
          <DialogDescription>
            Search the cases you can reach, or jump to a workspace section.
          </DialogDescription>
        </DialogHeader>

        <div className="border-b border-border px-6 py-4">
          <label htmlFor="global-search" className="sr-only">
            Search cases
          </label>
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              id="global-search"
              autoFocus
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search cases, APKs..."
              className="pl-9"
            />
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            {cases.data
              ? `Searching the ${cases.data.items.length} cases loaded from the API.`
              : "Loading the cases you can reach…"}
          </p>
        </div>

        <div className="max-h-[45vh] overflow-y-auto px-3 py-3">
          <p className="px-3 pb-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            Cases
          </p>
          {cases.error ? (
            <p className="px-3 py-2 text-sm text-muted-foreground">
              The case list did not answer. The API’s session and case
              permissions are unchanged.
            </p>
          ) : results.length === 0 ? (
            <p className="px-3 py-2 text-sm text-muted-foreground">
              {cases.isPending
                ? "Loading…"
                : query.trim()
                  ? `No case matches “${query.trim()}”.`
                  : "There are no cases yet."}
            </p>
          ) : (
            <ul className="space-y-0.5">
              {results.map((record) => (
                <li key={record.id}>
                  <Link
                    href={`/cases/${encodeURIComponent(record.id)}`}
                    onClick={close}
                    className="flex items-center gap-3 rounded-lg px-3 py-2.5 transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
                  >
                    <FolderKanban
                      className="size-4 shrink-0 text-primary"
                      aria-hidden="true"
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">
                        {record.name}
                      </span>
                      <span className="block truncate font-mono text-xs text-muted-foreground">
                        {record.id}
                      </span>
                    </span>
                    <ArrowUpRight
                      className="size-4 shrink-0 text-muted-foreground"
                      aria-hidden="true"
                    />
                  </Link>
                </li>
              ))}
            </ul>
          )}

          <p className="px-3 pb-2 pt-4 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            Workspace
          </p>
          <ul className="grid gap-0.5 sm:grid-cols-2">
            {SHORTCUTS.map((shortcut) => {
              const Icon = shortcut.icon;
              return (
                <li key={shortcut.href}>
                  <Link
                    href={shortcut.href}
                    onClick={close}
                    className="flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
                  >
                    <Icon
                      className="size-4 shrink-0 text-muted-foreground"
                      aria-hidden="true"
                    />
                    {shortcut.label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      </DialogContent>
    </Dialog>
  );
}
