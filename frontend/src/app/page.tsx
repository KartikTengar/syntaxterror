"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowRight } from "lucide-react";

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
import {
  PageBody,
  PageHeader,
  SectionHeading,
} from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { MetricTile } from "@/components/forensic/identifiers";
import { StatusBadge, OutcomeBadge } from "@/components/forensic/status-badge";
import {
  useAnalysisSurface,
  useCases,
  useHealth,
  useJobs,
  useQueue,
  useSession,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";

/**
 * The dashboard.
 *
 * Everything on it is read from the API, and every number says where it
 * came from. There is no activity chart that is not data, no total that
 * was counted by the interface, and no "0 issues" that means "the
 * request failed".
 */
export default function DashboardPage() {
  const session = useSession();
  const cases = useCases({ limit: 1 });
  const jobs = useJobs(
    { limit: 10 },
    { enabled: session.status === "authenticated" },
  );
  const queue = useQueue();
  const health = useHealth();

  const anonymous = session.status === "anonymous";

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="The state of the deployment: the cases you can reach, the work in flight, and the health of the services behind them."
        actions={
          <Button asChild size="sm">
            <Link href="/cases/new">New case</Link>
          </Button>
        }
      />
      <PageBody>
        {anonymous ? (
          <StatePanel
            kind="unauthorized"
            title="This deployment requires an API key."
            description="Sign in with the key the deployment was configured with. Nothing is shown until the API identifies the caller."
            action={{
              label: "Go to the sign-in page",
              onClick: () => undefined,
            }}
          >
            <Button asChild size="sm" variant="secondary">
              <Link href="/sign-in">Sign in</Link>
            </Button>
          </StatePanel>
        ) : null}

        <section aria-labelledby="dashboard-metrics" className="space-y-2">
          <SectionHeading id="dashboard-metrics">Cases and work</SectionHeading>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <MetricTile
              label="Cases you can reach"
              value={
                cases.isPending
                  ? "…"
                  : cases.error
                    ? "Unavailable"
                    : cases.data?.total
              }
              source={
                cases.error
                  ? "The API did not answer the case listing."
                  : "The total of GET /api/v1/cases, which is filtered by ownership before it is counted."
              }
            />
            <MetricTile
              label="Jobs in the queue"
              value={
                queue.isPending
                  ? "…"
                  : queue.error
                    ? "Unavailable"
                    : queue.data?.queue_depth
              }
              source={
                queue.error
                  ? "The queue endpoint did not answer."
                  : "The depth reported by GET /api/v1/analysis/queue for the caller."
              }
            />
            <MetricTile
              label="Jobs running"
              value={
                queue.isPending
                  ? "…"
                  : queue.error
                    ? "Unavailable"
                    : queue.data?.active_jobs
              }
              source={
                queue.error
                  ? "The queue endpoint did not answer."
                  : "The active count of the same queue response."
              }
            />
            <MetricTile
              label="Failed jobs"
              value={
                queue.isPending
                  ? "…"
                  : queue.error
                    ? "Unavailable"
                    : queue.data?.failed_jobs
              }
              tone={queue.data?.failed_jobs ? "warning" : "neutral"}
              source={
                queue.error
                  ? "The queue endpoint did not answer."
                  : "The failed count of the same queue response."
              }
            />
          </div>
        </section>

        <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
          <section aria-labelledby="recent-runs" className="space-y-2 rounded border border-border bg-surface-raised">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-3 py-2">
              <h2 id="recent-runs" className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Recent analysis runs
              </h2>
              <Button asChild size="sm" variant="ghost">
                <Link href="/cases">
                  All cases
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </Button>
            </div>
            <div className="p-3">
              {jobs.isPending ? (
                <StatePanel kind="loading" title="Loading the recent runs…" />
              ) : jobs.error ? (
                <StatePanel
                  kind={
                    jobs.error instanceof ApiError &&
                    jobs.error.isUnauthenticated
                      ? "unauthorized"
                      : "error"
                  }
                  title={
                    jobs.error instanceof ApiError
                      ? jobs.error.displayMessage
                      : "The runs could not be loaded."
                  }
                  action={
                    jobs.error instanceof ApiError &&
                    jobs.error.isWorthRetrying
                      ? {
                          label: "Try again",
                          onClick: () => void jobs.refetch(),
                        }
                      : undefined
                  }
                />
              ) : jobs.data.items.length === 0 ? (
                <StatePanel
                  kind="empty"
                  title="No analysis has been submitted."
                  description="Nothing has run yet. That is not the same as a run that found nothing."
                />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Job</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Engines</TableHead>
                      <TableHead className="text-right">Findings</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {jobs.data.items.map((job) => (
                      <TableRow key={job.id}>
                        <TableCell>
                          <Link
                            href={`/cases/${encodeURIComponent(job.case_id)}/analysis`}
                            className="dt-mono text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
                          >
                            {job.id.slice(0, 8)}
                          </Link>
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={job.status} />
                        </TableCell>
                        <TableCell>
                          <span className="flex flex-wrap gap-1">
                            {job.tasks.length === 0 ? (
                              <span className="text-xs text-muted-foreground">
                                No engine task
                              </span>
                            ) : (
                              job.tasks.map((task) => (
                                <Badge
                                  key={task.id}
                                  variant="neutral"
                                  title={`${task.engine} ${task.engine_version} — ${task.outcome}`}
                                >
                                  {task.engine}:{" "}
                                  {task.outcome.replace(/_/g, " ")}
                                </Badge>
                              ))
                            )}
                          </span>
                        </TableCell>
                        <TableCell className="text-right tabular-nums">
                          {job.tasks.reduce(
                            (total, task) => total + task.findings_count,
                            0,
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </section>

          <div className="space-y-4">
            <ServiceHealthCard health={health} />
            <section aria-labelledby="outcome-vocab" className="space-y-2 rounded border border-border bg-surface-raised">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-3 py-2">
                <h2 id="outcome-vocab" className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Outcome vocabulary
                </h2>
              </div>
              <div className="p-3 space-y-2 text-xs leading-relaxed text-muted-foreground">
                <p>
                  An engine that <strong>ran and reported nothing</strong> is
                  not an engine that failed. The interface keeps the two apart,
                  and it never renders a failed engine as a clean one.
                </p>
                <ul className="space-y-1">
                  <li>
                    <OutcomeBadge outcome="succeeded_no_findings" /> — the
                    engine worked and observed nothing.
                  </li>
                  <li>
                    <OutcomeBadge outcome="tool_failure" /> — the engine did not
                    produce a result.
                  </li>
                  <li>
                    <OutcomeBadge outcome="unsupported_input" /> — the input was
                    outside what the engine can read.
                  </li>
                  <li>
                    <OutcomeBadge outcome="partial" /> — some of the analysis
                    completed.
                  </li>
                </ul>
              </div>
            </section>
          </div>
        </div>
      </PageBody>
    </>
  );
}

/**
 * The service health card.
 *
 * It shows what the health endpoint reports and nothing more. It does
 * not invent a CPU figure, a memory figure or a job count, because the
 * endpoint does not supply them.
 */
function ServiceHealthCard({
  health,
}: {
  health: ReturnType<typeof useHealth>;
}) {
  const services = health.data?.services ?? null;
  return (
    <section aria-labelledby="service-health" className="space-y-2 rounded border border-border bg-surface-raised">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-3 py-2">
        <h2 id="service-health" className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Service health
        </h2>
        <Button asChild size="sm" variant="ghost">
          <Link href="/health">Details</Link>
        </Button>
      </div>
      <div className="p-3 space-y-2">
        {health.isPending ? (
          <StatePanel kind="loading" title="Checking the services…" />
        ) : health.error ? (
          <StatePanel
            kind="error"
            title="The health endpoint did not answer."
            action={{
              label: "Try again",
              onClick: () => void health.refetch(),
            }}
          />
        ) : (
          <>
            <div className="flex items-center gap-2">
              <Badge
                variant={
                  health.data?.status === "ok"
                    ? "statusSucceeded"
                    : "statusPartial"
                }
              >
                {health.data?.status ?? "unknown"}
              </Badge>
              <span className="text-xs text-muted-foreground">
                version {health.data?.version ?? "unrecorded"}
              </span>
            </div>
            <ul className="space-y-1 text-xs">
              {services ? (
                Object.entries(services).map(([name, status]) => (
                  <li key={name} className="flex items-center justify-between">
                    <span className="text-muted-foreground">{name}</span>
                    <Badge
                      variant={
                        status === "healthy"
                          ? "statusSucceeded"
                          : "statusFailed"
                      }
                    >
                      {status}
                    </Badge>
                  </li>
                ))
              ) : (
                <li className="text-xs text-muted-foreground">
                  The endpoint did not report the state of each service.
                </li>
              )}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}