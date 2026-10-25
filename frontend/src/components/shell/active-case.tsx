"use client";

import * as React from "react";
import { usePathname } from "next/navigation";

import { useCase, useCases } from "@/lib/api/hooks";
import type { Case } from "@/lib/api/types";

/**
 * The active case.
 *
 * The DroidTrace API is case-scoped: an artifact, a job, a finding and a
 * report all hang off a case. The reference navigation, however, is
 * global. This provider is the adapter between the two.
 *
 * The active case is resolved in this order:
 *
 * 1. the case in the current `/cases/<id>/...` route;
 * 2. the case the analyst last selected;
 * 3. the most recent case the API returned for this caller.
 *
 * The selection is persisted locally only. It is a presentation
 * preference, not an authorization decision: every request is still
 * scoped to the case id and the API still refuses a case that is not the
 * caller's.
 */
export const ACTIVE_CASE_STORAGE_KEY = "droidtrace-active-case";
const ACTIVE_CASE_EVENT = "droidtrace-active-case-change";

interface ActiveCaseContextValue {
  activeId: string | null;
  activeCase: Case | null;
  cases: Case[];
  casesTotal: number;
  casesLoading: boolean;
  activeLoading: boolean;
  activeError: unknown;
  select: (caseId: string | null) => void;
  clear: () => void;
}

const ActiveCaseContext = React.createContext<ActiveCaseContextValue | null>(
  null,
);

function caseIdFromPathname(pathname: string): string | null {
  const match = /^\/cases\/([^/]+)/.exec(pathname);
  const segment = match?.[1];
  if (!segment) return null;
  if (segment === "new") return null;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function readStoredCase(): string | null {
  try {
    return window.localStorage.getItem(ACTIVE_CASE_STORAGE_KEY);
  } catch {
    return null;
  }
}

function subscribe(callback: () => void): () => void {
  window.addEventListener("storage", callback);
  window.addEventListener(ACTIVE_CASE_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(ACTIVE_CASE_EVENT, callback);
  };
}

function writeStoredCase(caseId: string | null) {
  try {
    if (caseId) {
      window.localStorage.setItem(ACTIVE_CASE_STORAGE_KEY, caseId);
    } else {
      window.localStorage.removeItem(ACTIVE_CASE_STORAGE_KEY);
    }
  } catch {
    /* Storage is a convenience; the route is still authoritative. */
  }
  window.dispatchEvent(new Event(ACTIVE_CASE_EVENT));
}

export function ActiveCaseProvider({
  children,
}: {
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const routeId = React.useMemo(() => caseIdFromPathname(pathname), [pathname]);

  const stored = React.useSyncExternalStore(
    subscribe,
    readStoredCase,
    () => null,
  );

  React.useEffect(() => {
    if (!routeId) return;
    let current: string | null = null;
    try {
      current = window.localStorage.getItem(ACTIVE_CASE_STORAGE_KEY);
    } catch {
      current = null;
    }
    if (current !== routeId) {
      writeStoredCase(routeId);
    }
  }, [routeId]);

  const casesQuery = useCases({ limit: 50 });
  const firstId = casesQuery.data?.items[0]?.id ?? null;
  const activeId = routeId ?? stored ?? firstId;

  const activeQuery = useCase(activeId);

  const select = React.useCallback((caseId: string | null) => {
    writeStoredCase(caseId);
  }, []);

  const clear = React.useCallback(() => select(null), [select]);

  const value = React.useMemo<ActiveCaseContextValue>(
    () => ({
      activeId,
      activeCase: activeQuery.data ?? null,
      cases: casesQuery.data?.items ?? [],
      casesTotal: casesQuery.data?.total ?? 0,
      casesLoading: casesQuery.isPending,
      // A disabled query stays "pending" forever: there is no request to
      // settle. Loading the active case is only a real state when there
      // is a case to load.
      activeLoading: Boolean(activeId) && activeQuery.isPending,
      activeError: activeQuery.error,
      select,
      clear,
    }),
    [
      activeId,
      activeQuery.data,
      activeQuery.error,
      activeQuery.isPending,
      casesQuery.data,
      casesQuery.isPending,
      clear,
      select,
    ],
  );

  return (
    <ActiveCaseContext.Provider value={value}>
      {children}
    </ActiveCaseContext.Provider>
  );
}

export function useActiveCase(): ActiveCaseContextValue {
  const value = React.useContext(ActiveCaseContext);
  if (!value) {
    throw new Error("useActiveCase must be used inside an ActiveCaseProvider.");
  }
  return value;
}
