"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUpRight, FolderKanban } from "lucide-react";

import { Button } from "@/components/ui/button";
import { StatePanel } from "@/components/forensic/state-panel";
import { useActiveCase } from "@/components/shell/active-case";

/**
 * The case scope.
 *
 * The production API is case-scoped, while the reference navigation is
 * global. This bar is the adapter made visible: it names the case the
 * global screen is reading and lets the analyst switch it. Switching is
 * a presentation preference stored in the browser; it never widens what
 * the API will answer for this caller.
 */
export function CaseScopeBar({ note }: { note?: React.ReactNode }) {
  const { activeId, activeCase, cases, casesLoading, select } = useActiveCase();

  const selectedInList = cases.some((record) => record.id === activeId);

  return (
    <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border bg-card px-4 py-3">
      <FolderKanban
        className="size-4 shrink-0 text-primary"
        aria-hidden="true"
      />
      <label
        htmlFor="active-case"
        className="text-xs font-medium uppercase tracking-wide text-muted-foreground"
      >
        Active case
      </label>
      <select
        id="active-case"
        value={activeId ?? ""}
        onChange={(event) => select(event.target.value || null)}
        disabled={casesLoading || cases.length === 0}
        className="h-8 min-w-[220px] max-w-full rounded-lg border border-border bg-background px-2.5 text-sm text-foreground transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
      >
        {!activeId ? <option value="">No case selected</option> : null}
        {activeId && !selectedInList ? (
          <option value={activeId}>{activeCase?.name ?? activeId}</option>
        ) : null}
        {cases.map((record) => (
          <option key={record.id} value={record.id}>
            {record.name}
          </option>
        ))}
      </select>
      {activeId ? (
        <Button asChild size="sm" variant="ghost" className="gap-1.5">
          <Link href={`/cases/${encodeURIComponent(activeId)}`}>
            Open case
            <ArrowUpRight className="size-4" aria-hidden="true" />
          </Link>
        </Button>
      ) : null}
      {note ? (
        <span className="ml-auto text-xs text-muted-foreground">{note}</span>
      ) : null}
    </div>
  );
}

/**
 * Resolve the active case before rendering a case-scoped screen.
 *
 * Every state is shown as what it is: resolving, no case at all, or a
 * selected case. A screen that rendered its empty tables while the case
 * list was still loading would look like an empty investigation.
 */
export function CaseScope({
  children,
  note,
}: {
  children: (caseId: string) => React.ReactNode;
  note?: React.ReactNode;
}) {
  const { activeId, casesLoading, activeLoading } = useActiveCase();

  let content: React.ReactNode;
  if (!activeId) {
    content =
      casesLoading || activeLoading ? (
        <StatePanel kind="loading" title="Resolving the active case…" />
      ) : (
        <StatePanel
          kind="empty"
          title="There is no case to scope this view."
          description="This screen reads the persisted records of one case. Create a case, then return here."
        >
          <Button asChild size="sm" variant="secondary">
            <Link href="/cases/new">Create a case</Link>
          </Button>
        </StatePanel>
      );
  } else {
    content = children(activeId);
  }

  return (
    <div className="space-y-5">
      <CaseScopeBar note={note} />
      {content}
    </div>
  );
}
