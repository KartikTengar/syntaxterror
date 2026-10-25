"use client";

import * as React from "react";
import Link from "next/link";
import { Activity, FileCheck2, ShieldCheck } from "lucide-react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/forensic/status-badge";
import { useArtifacts, useFindings, useJobs } from "@/lib/api/hooks";
import { useActiveCase } from "@/components/shell/active-case";

/**
 * The contextual inspector, ported from the Stitch export.
 *
 * The reference shows workspace context and evidence status in a 280px
 * panel. The production version fills the same three context rows from
 * the active case and fills the evidence list from the artifacts the API
 * actually returned. Nothing is asserted as verified here; verification
 * is an explicit action on the Verification screen.
 */
export function RightPanel() {
  const { activeId, activeCase, casesLoading } = useActiveCase();
  const artifacts = useArtifacts(activeId, { limit: 3 });
  const jobs = useJobs(
    { case_id: activeId ?? undefined, limit: 1 },
    { enabled: Boolean(activeId) },
  );
  const latestJob = jobs.data?.items[0] ?? null;
  const findings = useFindings(latestJob?.id ?? null, { limit: 1 });

  const selectedArtifact = artifacts.data?.items[0] ?? null;
  const caseLabel = activeCase?.name ?? (casesLoading ? "Loading…" : "No case");

  return (
    <aside className="hidden h-full w-[280px] shrink-0 overflow-y-auto rounded-2xl border border-border bg-card p-4 shadow-lg shadow-black/20 xl:block">
      <div className="flex flex-col gap-4">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Activity className="size-4 text-primary" />
              Workspace context
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <div className="flex items-center justify-between gap-2">
              <span className="shrink-0 text-muted-foreground">
                Active case
              </span>
              <span
                className="max-w-36 truncate text-right font-mono text-xs"
                title={activeCase?.id ?? undefined}
              >
                {caseLabel}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="shrink-0 text-muted-foreground">
                Selected APK
              </span>
              <span
                className="max-w-32 truncate text-right text-xs"
                title={selectedArtifact?.original_filename}
              >
                {selectedArtifact?.original_filename ??
                  (artifacts.isPending && activeId ? "…" : "None")}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="shrink-0 text-muted-foreground">
                Latest findings
              </span>
              <span className="text-xs tabular-nums">
                {latestJob
                  ? findings.isPending
                    ? "…"
                    : findings.data?.total ?? "Unavailable"
                  : "No run"}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheck className="size-4 text-primary" />
              Evidence status
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {!activeId ? (
              <p className="text-xs leading-relaxed text-muted-foreground">
                Select a case to see the evidence it holds.
              </p>
            ) : artifacts.isPending ? (
              <p className="text-xs text-muted-foreground">
                Loading the evidence…
              </p>
            ) : artifacts.error ? (
              <p className="text-xs text-muted-foreground">
                The artifact list did not answer.
              </p>
            ) : artifacts.data.items.length === 0 ? (
              <p className="text-xs leading-relaxed text-muted-foreground">
                No artifact has been acquired for this case.
              </p>
            ) : (
              artifacts.data.items.map((item) => (
                <div key={item.id} className="flex items-start gap-2">
                  <FileCheck2 className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <p
                      className="truncate text-sm"
                      title={item.original_filename}
                    >
                      {item.original_filename}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {formatBytes(item.size_bytes)} · {item.status}
                    </p>
                  </div>
                  <StatusBadge status={item.status} />
                </div>
              ))
            )}
            <Button asChild variant="outline" size="sm" className="w-full">
              <Link href="/verification">
                <ShieldCheck className="size-4" aria-hidden="true" />
                Open verification
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    </aside>
  );
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return "unrecorded";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
