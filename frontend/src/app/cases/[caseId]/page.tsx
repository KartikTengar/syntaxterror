"use client";

import * as React from "react";
import Link from "next/link";
import { Package, Upload } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageBody } from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { Identifier } from "@/components/forensic/identifiers";
import { AnalysisSurfaceView } from "@/components/forensic/analysis-surface";
import { StatusBadge } from "@/components/forensic/status-badge";
import { useAnalysisSurface, useArtifacts, useJobs } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";

/**
 * The case workspace overview.
 *
 * It answers the four questions an analyst opens a case to answer:
 * what is in it, what ran, what came back, and what is still missing.
 * Every number is the API's.
 */
export default function CaseOverviewPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const surface = useAnalysisSurface(caseId);
  const artifacts = useArtifacts(caseId, { limit: 5 });
  const jobs = useJobs({ case_id: caseId, limit: 5 });

  return (
    <PageBody>
      {surface.isPending ? (
        <StatePanel kind="loading" title="Loading the analysis surface…" />
      ) : surface.error ? (
        <StatePanel
          kind={
            surface.error instanceof ApiError &&
            (surface.error.isUnauthenticated || surface.error.isForbidden)
              ? "unauthorized"
              : "error"
          }
          title={
            surface.error instanceof ApiError
              ? surface.error.displayMessage
              : "The analysis surface could not be loaded."
          }
          action={
            surface.error instanceof ApiError && surface.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void surface.refetch() }
              : undefined
          }
        />
      ) : (
        <AnalysisSurfaceView surface={surface.data} caseId={caseId} />
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <section aria-labelledby="case-artifacts" className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h2
              id="case-artifacts"
              className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
            >
              Artifacts
            </h2>
            <Button asChild size="sm" variant="ghost">
              <Link href={`/cases/${encodeURIComponent(caseId)}/artifacts`}>
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                Manage
              </Link>
            </Button>
          </div>
          <div className="rounded border border-border bg-surface-raised">
            {artifacts.isPending ? (
              <div className="p-3">
                <StatePanel kind="loading" title="Loading the artifacts…" />
              </div>
            ) : artifacts.error ? (
              <div className="p-3">
                <StatePanel
                  kind="error"
                  title={
                    artifacts.error instanceof ApiError
                      ? artifacts.error.displayMessage
                      : "The artifacts could not be loaded."
                  }
                />
              </div>
            ) : artifacts.data.total === 0 ? (
              <div className="p-3">
                <StatePanel
                  kind="empty"
                  title="No artifact has been uploaded."
                  description="Nothing has been analysed in this case yet."
                >
                  <Button asChild size="sm" variant="secondary">
                    <Link
                      href={`/cases/${encodeURIComponent(caseId)}/artifacts`}
                    >
                      Upload an artifact
                    </Link>
                  </Button>
                </StatePanel>
              </div>
            ) : (
              <Table>
                <caption className="sr-only">
                  The artifacts of this case, most recent first.
                </caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>File</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead className="text-right">Size</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {artifacts.data.items.map((artifact) => (
                    <TableRow key={artifact.id}>
                      <TableCell>
                        <span className="flex items-center gap-1.5">
                          <Package
                            className="h-3.5 w-3.5 text-muted-foreground"
                            aria-hidden="true"
                          />
                          <span className="dt-mono text-xs">
                            {artifact.original_filename}
                          </span>
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge variant="neutral">{artifact.status}</Badge>
                      </TableCell>
                      <TableCell className="text-right text-xs tabular-nums text-muted-foreground">
                        {formatBytes(artifact.size_bytes)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        </section>

        <section aria-labelledby="case-runs" className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h2
              id="case-runs"
              className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
            >
              Analysis runs
            </h2>
            <Button asChild size="sm" variant="ghost">
              <Link href={`/cases/${encodeURIComponent(caseId)}/analysis`}>
                Manage
              </Link>
            </Button>
          </div>
          <div className="rounded border border-border bg-surface-raised">
            {jobs.isPending ? (
              <div className="p-3">
                <StatePanel kind="loading" title="Loading the runs…" />
              </div>
            ) : jobs.error ? (
              <div className="p-3">
                <StatePanel
                  kind="error"
                  title={
                    jobs.error instanceof ApiError
                      ? jobs.error.displayMessage
                      : "The runs could not be loaded."
                  }
                />
              </div>
            ) : jobs.data.total === 0 ? (
              <div className="p-3">
                <StatePanel
                  kind="empty"
                  title="No analysis has been submitted for this case."
                  description="An analysis has to be started explicitly; the interface never starts one on its own."
                />
              </div>
            ) : (
              <Table>
                <caption className="sr-only">
                  The analysis runs of this case.
                </caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Run</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Artifact</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {jobs.data.items.map((job) => (
                    <TableRow key={job.id}>
                      <TableCell>
                        <Identifier value={job.id} kind="job" />
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={job.status} />
                      </TableCell>
                      <TableCell>
                        <Identifier value={job.artifact_id} kind="artifact" />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        </section>
      </div>
    </PageBody>
  );
}

/** A byte count, in the units an analyst reads. */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return "unrecorded";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
