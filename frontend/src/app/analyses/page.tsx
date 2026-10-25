"use client";

import * as React from "react";
import Link from "next/link";
import { Activity, ArrowUpRight, Cpu, ListChecks } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import { Identifier } from "@/components/forensic/identifiers";
import { OutcomeBadge, StatusBadge } from "@/components/forensic/status-badge";
import { CaseScope } from "@/components/shell/case-scope";
import { useActiveCase } from "@/components/shell/active-case";
import { useJobs, useQueue } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { JOB_STATUSES, humanise } from "@/lib/api/vocabulary";
import type { Job } from "@/lib/api/types";

/**
 * The analysis runs.
 *
 * A run is a job: one artifact, several engines. The status is the
 * job's lifecycle; the outcome of each engine is shown beside it,
 * because "the job succeeded" and "the engine ran and reported nothing"
 * are different facts. Nothing here starts a run; starting one is an
 * explicit action on the case's analysis screen.
 */
export default function AnalysesPage() {
  const { activeId } = useActiveCase();

  return (
    <>
      <PageHeader
        title="Analyses"
        description="The persisted analysis runs of the active case, their engine outcomes and the findings each engine recorded."
        actions={
          activeId ? (
            <Button asChild size="sm" className="gap-2">
              <Link href={`/cases/${encodeURIComponent(activeId)}/analysis`}>
                <Activity className="size-4" aria-hidden="true" />
                Open analysis
              </Link>
            </Button>
          ) : null
        }
      />
      <PageBody>
        <CaseScope note="Runs are read from the active case.">
          {(caseId) => <AnalysisRuns key={caseId} caseId={caseId} />}
        </CaseScope>
      </PageBody>
    </>
  );
}

function AnalysisRuns({ caseId }: { caseId: string }) {
  const [status, setStatus] = React.useState("all");
  const [offset, setOffset] = React.useState(0);
  const limit = 20;
  const jobs = useJobs({
    case_id: caseId,
    status: status === "all" ? undefined : status,
    limit,
    offset,
  });
  const queue = useQueue();

  return (
    <div className="grid gap-5 2xl:grid-cols-[minmax(0,1fr)_300px]">
      <Card className="min-w-0">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <CardTitle>Analysis runs</CardTitle>
            <div className="flex items-center gap-2">
              <label
                htmlFor="run-status"
                className="text-xs text-muted-foreground"
              >
                Status
              </label>
              <select
                id="run-status"
                value={status}
                onChange={(event) => {
                  setStatus(event.target.value);
                  setOffset(0);
                }}
                className="h-8 rounded-lg border border-border bg-background px-2 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="all">All runs</option>
                {JOB_STATUSES.map((value) => (
                  <option key={value} value={value}>
                    {humanise(value)}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            {jobs.data
              ? `${jobs.data.total} run${jobs.data.total === 1 ? "" : "s"} match this filter.`
              : "Reading the runs…"}
          </p>
        </CardHeader>
        <CardContent className="p-0">
          {jobs.isPending ? (
            <div className="p-6">
              <StatePanel kind="loading" title="Loading the analysis runs…" />
            </div>
          ) : jobs.error ? (
            <div className="p-6">
              <StatePanel
                kind={
                  jobs.error instanceof ApiError && jobs.error.isUnauthenticated
                    ? "unauthorized"
                    : "error"
                }
                title={
                  jobs.error instanceof ApiError
                    ? jobs.error.displayMessage
                    : "The analysis runs could not be loaded."
                }
                action={
                  jobs.error instanceof ApiError && jobs.error.isWorthRetrying
                    ? {
                        label: "Try again",
                        onClick: () => void jobs.refetch(),
                      }
                    : undefined
                }
              />
            </div>
          ) : jobs.data.items.length === 0 ? (
            <div className="p-6">
              <StatePanel
                kind="empty"
                title={
                  status === "all"
                    ? "No analysis has been submitted for this case."
                    : `No run is ${humanise(status).toLowerCase()}.`
                }
                description="A run is started explicitly, by a person, against an artifact they have chosen."
              >
                <Button asChild size="sm" variant="secondary">
                  <Link href={`/cases/${encodeURIComponent(caseId)}/analysis`}>
                    Open the analysis screen
                  </Link>
                </Button>
              </StatePanel>
            </div>
          ) : (
            <>
              <ul className="divide-y divide-border">
                {jobs.data.items.map((job) => (
                  <RunRow key={job.id} job={job} caseId={caseId} />
                ))}
              </ul>
              <div className="border-t border-border px-6 py-3">
                <Pagination
                  total={jobs.data.total}
                  offset={offset}
                  limit={limit}
                  itemCount={jobs.data.items.length}
                  onOffsetChange={setOffset}
                  itemLabel="runs"
                />
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <div className="space-y-5">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Cpu className="size-4 text-primary" aria-hidden="true" />
              Queue state
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {queue.isPending ? (
              <StatePanel kind="loading" title="Reading the queue…" />
            ) : queue.error ? (
              <StatePanel
                kind="error"
                title="The queue endpoint did not answer."
                action={{
                  label: "Try again",
                  onClick: () => void queue.refetch(),
                }}
              />
            ) : (
              <>
                <QueueRow label="Queued" value={queue.data.queue_depth} />
                <QueueRow label="Running" value={queue.data.active_jobs} />
                <QueueRow label="Failed" value={queue.data.failed_jobs} />
                <QueueRow label="Timed out" value={queue.data.timed_out_jobs} />
                <p className="pt-1 text-xs leading-relaxed text-muted-foreground">
                  The queue is deployment-wide. It is read from GET
                  /api/v1/analysis/queue and is not filtered by case.
                </p>
              </>
            )}
          </CardContent>
        </Card>

        <Callout title="A terminal job is not a verdict">
          A partial run analysed some modules and not others. Read the coverage
          and the engine outcomes before reading the findings.
        </Callout>
      </div>
    </div>
  );
}

function RunRow({ job, caseId }: { job: Job; caseId: string }) {
  const findings = job.tasks.reduce(
    (total, task) => total + task.findings_count,
    0,
  );

  return (
    <li className="space-y-3 px-6 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={job.status} />
            <Identifier value={job.id} kind="job" />
          </div>
          <p className="mt-1.5 text-xs text-muted-foreground">
            Artifact{" "}
            <span className="dt-mono text-foreground">{job.artifact_id}</span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-right text-xs text-muted-foreground">
            <span className="block tabular-nums text-foreground">
              {findings} finding{findings === 1 ? "" : "s"}
            </span>
            {job.started_at
              ? `Started ${formatDate(job.started_at)}`
              : "Not started"}
          </span>
          <Button asChild size="sm" variant="ghost" className="gap-1">
            <Link
              href={`/cases/${encodeURIComponent(caseId)}/findings?job=${encodeURIComponent(job.id)}`}
            >
              <ListChecks className="size-4" aria-hidden="true" />
              Findings
            </Link>
          </Button>
          <Button asChild size="sm" variant="outline" className="gap-1">
            <Link href={`/cases/${encodeURIComponent(caseId)}/analysis`}>
              Inspect
              <ArrowUpRight className="size-4" aria-hidden="true" />
            </Link>
          </Button>
        </div>
      </div>

      {job.tasks.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          The job has no engine task yet.
        </p>
      ) : (
        <ul className="flex flex-wrap gap-2">
          {job.tasks.map((task) => (
            <li
              key={task.id}
              className="rounded-lg border border-border bg-muted/30 px-2.5 py-1.5"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs font-medium">{task.engine}</span>
                <Badge variant="neutral">{task.engine_version}</Badge>
                <OutcomeBadge outcome={task.outcome} />
              </div>
              <p className="mt-1 text-2xs text-muted-foreground">
                {task.findings_count} finding
                {task.findings_count === 1 ? "" : "s"}
                {task.skipped_reasons.length > 0
                  ? ` · ${task.skipped_reasons.join("; ")}`
                  : ""}
              </p>
            </li>
          ))}
        </ul>
      )}

      {job.cancel_reason ? (
        <p className="text-xs text-warning">
          Cancellation reason: {job.cancel_reason}
        </p>
      ) : null}
      <p className="text-2xs text-muted-foreground">
        {job.analysis_completed
          ? "The API reports the analysis complete."
          : "The API does not report the analysis complete."}{" "}
        {job.requested_by ? `Requested by ${job.requested_by}.` : ""}
        {job.retry_count > 0 ? ` Retried ${job.retry_count} time(s).` : ""}
      </p>
    </li>
  );
}

function QueueRow({ label, value }: { label: string; value: number }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-muted-foreground">{label}</span>
      <span className="tabular-nums">{value}</span>
    </div>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 16) + "Z";
}
