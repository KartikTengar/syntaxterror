"use client";

import * as React from "react";
import Link from "next/link";

import { CaseTabBar } from "@/components/shell/case-tabs";
import { Identifier } from "@/components/forensic/identifiers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { StatePanel } from "@/components/forensic/state-panel";
import { useCase } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";

/**
 * The case workspace shell.
 *
 * Every page of a case sits under the same header: the case's name, its
 * identifier, its owner, and the sections it holds. The header is
 * loaded from the API, so a case that is not the caller's produces a
 * distinct, honest state on every section rather than an empty page.
 */
export function CaseWorkspaceShell({
  caseId,
  children,
}: {
  caseId: string;
  children: React.ReactNode;
}) {
  const query = useCase(caseId);

  if (query.isPending) {
    return (
      <div className="p-6">
        <StatePanel kind="loading" title="Loading the case…" />
      </div>
    );
  }

  if (query.error instanceof ApiError && query.error.isNotFound) {
    return (
      <div className="p-6">
        <StatePanel
          kind="not_found"
          title="This case does not exist, or it belongs to another case."
          description="The API answers the same way for a case that is absent and for a case owned by somebody else, so that a case id cannot be probed."
          action={{ label: "Back to the case list", onClick: () => undefined }}
          secondaryAction={{ label: "Case list", onClick: () => undefined }}
        >
          <Button asChild size="sm" variant="secondary">
            <Link href="/cases">Go to the case list</Link>
          </Button>
        </StatePanel>
      </div>
    );
  }

  if (query.error) {
    const error = query.error;
    return (
      <div className="p-6">
        <StatePanel
          kind={
            error instanceof ApiError && error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={
            error instanceof ApiError
              ? error.displayMessage
              : "The case could not be loaded."
          }
          description={
            error instanceof ApiError && error.correlationId
              ? `Correlation id: ${error.correlationId}`
              : undefined
          }
          action={
            error instanceof ApiError && error.isWorthRetrying
              ? { label: "Try again", onClick: () => void query.refetch() }
              : undefined
          }
        />
      </div>
    );
  }

  const record = query.data;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-16 shrink-0 flex-wrap items-start justify-between gap-3 border-b border-border bg-card px-6 py-4">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-lg font-semibold tracking-tight">
              {record.name}
            </h1>
            {record.legal_hold ? (
              <Badge variant="statusPartial">Legal hold</Badge>
            ) : null}
            {record.deleted_at ? (
              <Badge variant="statusSkipped">Archived</Badge>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <Identifier value={record.id} kind="case" />
            <span>
              Owner:{" "}
              <span className="dt-mono text-foreground">
                {record.created_by}
              </span>
            </span>
            {record.tags.length > 0 ? (
              <span className="flex flex-wrap items-center gap-1">
                {record.tags.map((tag) => (
                  <Badge key={tag} variant="neutral">
                    {tag}
                  </Badge>
                ))}
              </span>
            ) : null}
          </div>
          {record.description ? (
            <p className="max-w-3xl text-xs leading-relaxed text-muted-foreground">
              {record.description}
            </p>
          ) : null}
        </div>
      </div>
      <CaseTabBar caseId={caseId} />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">{children}</div>
    </div>
  );
}
