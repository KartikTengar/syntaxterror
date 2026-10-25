"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";

/**
 * The case tabs.
 *
 * The tabs are links, not buttons: every section has its own URL, so an
 * analyst can bookmark one, send it to a colleague, or reload it and
 * get the same view. The tab bar is a `<nav>` with an accessible name,
 * and the current tab is marked with `aria-current`.
 */

export interface CaseTab {
  href: string;
  label: string;
  /** A short explanation of what the section is for. */
  title?: string;
}

export function caseTabs(caseId: string): CaseTab[] {
  const base = `/cases/${encodeURIComponent(caseId)}`;
  return [
    {
      href: base,
      label: "Overview",
      title: "The case, its evidence and its state",
    },
    {
      href: `${base}/artifacts`,
      label: "Artifacts",
      title: "The stored evidence and its integrity",
    },
    {
      href: `${base}/analysis`,
      label: "Analysis",
      title: "Jobs, engine runs and their outcomes",
    },
    {
      href: `${base}/findings`,
      label: "Findings",
      title: "What the engines observed",
    },
    {
      href: `${base}/coverage`,
      label: "Coverage",
      title: "What was analysed, and what was not",
    },
    {
      href: `${base}/intelligence`,
      label: "Intelligence",
      title: "Offline indicators, consented lookups and rule packs",
    },
    {
      href: `${base}/graph`,
      label: "Graph",
      title: "Relationships between the indicators",
    },
    {
      href: `${base}/compare`,
      label: "Compare",
      title: "Two artifacts, side by side",
    },
    { href: `${base}/traces`, label: "Traces", title: "The dynamic timeline" },
    {
      href: `${base}/provenance`,
      label: "Provenance",
      title: "Lineage, integrity and the trail",
    },
    { href: `${base}/reports`, label: "Reports", title: "Exports and reports" },
    {
      href: `${base}/ai`,
      label: "AI Analyst",
      title: "Provenance-labelled model analysis of this case's report",
    },
  ];
}

export function CaseTabBar({ caseId }: { caseId: string }) {
  const pathname = usePathname();
  const tabs = caseTabs(caseId);

  return (
    <nav
      aria-label="Case sections"
      className="overflow-x-auto border-b border-border bg-card scrollbar-thin"
    >
      <ul className="flex min-w-max items-center gap-0 px-4">
        {tabs.map((tab) => {
          const current = pathname === tab.href;
          return (
            <li key={tab.href}>
              <Link
                href={tab.href}
                title={tab.title}
                aria-current={current ? "page" : undefined}
                className={cn(
                  "inline-block whitespace-nowrap border-b-2 px-3 py-2 text-sm transition-colors dt-focus-ring",
                  current
                    ? "border-primary font-medium text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                {tab.label}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
