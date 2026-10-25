"use client";

import * as React from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CircleDashed,
  FolderOpen,
  Plus,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { StatusBadge } from "@/components/forensic/status-badge";
import {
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
 * The composition is the reference's: four summary cards, a recent-work
 * card beside the service state, and a recent-cases card beside the
 * reading guide. Everything on it is read from the API, and every number
 * says where it came from. There is no activity chart that is not data,
 * no total that was counted by the interface, and no "0 issues" that
 * means "the request failed".
 */
export default function DashboardPage() {
  const session = useSession();
  const cases = useCases({ limit: 3 });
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
        title="Investigation overview"
        description="A focused view of active DroidTrace work: the cases you can reach, the work in flight, and the health of the services behind them."
        actions={
          <Button asChild size="sm" className="gap-2">
            <Link href="/cases/new">
              <Plus className="size-4" aria-hidden="true" />
              New case
            </Link>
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

        <section aria-labelledby="dashboard-metrics" className="space-y-3">
          <h2 id="dashboard-metrics" className="sr-only">
            Cases and work
          </h2>
          <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-4">
            <StatCard
              icon={FolderOpen}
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
            <StatCard
              icon={Activity}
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
            <StatCard
              icon={Activity}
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
            <StatCard
              icon={AlertTriangle}
              label="Failed jobs"
              tone={queue.data?.failed_jobs ? "warning" : "neutral"}
              value={
                queue.isPending
                  ? "…"
                  : queue.error
                    ? "Unavailable"
                    : queue.data?.failed_jobs
              }
              source={
                queue.error
                  ? "The queue endpoint did not answer."
                  : "The failed count of the same queue response."
              }
            />
          </div>
        </section>

        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
          <Card className="min-w-0">
            <CardHeader className="border-b pb-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle>Recent analysis runs</CardTitle>
                <Button asChild size="sm" variant="ghost">
                  <Link href="/cases">
                    All cases
                    <ArrowRight className="size-4" aria-hidden="true" />
                  </Link>
                </Button>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              {jobs.isPending ? (
                <div className="p-6">
                  <StatePanel kind="loading" title="Loading the recent runs…" />
                </div>
              ) : jobs.error ? (
                <div className="p-6">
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
                </div>
              ) : jobs.data.items.length === 0 ? (
                <div className="p-6">
                  <StatePanel
                    kind="empty"
                    title="No analysis has been submitted."
                    description="Nothing has run yet. That is not the same as a run that found nothing."
                  />
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Job</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Engines</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {jobs.data.items.map((job) => (
                      <TableRow key={job.id}>
                        <TableCell>
                          <Link
                            href={`/cases/${encodeURIComponent(job.case_id)}/analysis`}
                            className="dt-mono rounded text-primary underline-offset-2 hover:underline dt-focus-ring"
                          >
                            {job.id.slice(0, 8)}
                          </Link>
                          <p className="mt-0.5 text-2xs text-muted-foreground">
                            {job.tasks.reduce(
                              (total, task) => total + task.findings_count,
                              0,
                            )}{" "}
                            finding
                            {job.tasks.reduce(
                              (total, task) => total + task.findings_count,
                              0,
                            ) === 1
                              ? ""
                              : "s"}
                          </p>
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
                                  variant="secondary"
                                  title={`${task.engine} ${task.engine_version} — ${task.outcome}`}
                                >
                                  {task.engine}:{" "}
                                  {task.outcome.replace(/_/g, " ")}
                                </Badge>
                              ))
                            )}
                          </span>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <ServiceHealthCard health={health} />
        </div>

        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
          <Card className="min-w-0">
            <CardHeader className="border-b pb-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle>Recent cases</CardTitle>
                <Button asChild size="sm" variant="ghost">
                  <Link href="/cases">All cases</Link>
                </Button>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              {cases.isPending ? (
                <div className="p-6">
                  <StatePanel kind="loading" title="Loading the cases…" />
                </div>
              ) : cases.error ? (
                <div className="p-6">
                  <StatePanel
                    kind="error"
                    title={
                      cases.error instanceof ApiError
                        ? cases.error.displayMessage
                        : "The cases could not be loaded."
                    }
                  />
                </div>
              ) : cases.data.items.length === 0 ? (
                <div className="p-6">
                  <StatePanel
                    kind="empty"
                    title="No case has been created yet."
                    description="A case holds the evidence of one investigation. Create one, then upload an artifact into it."
                  >
                    <Button asChild size="sm" variant="secondary">
                      <Link href="/cases/new">Create a case</Link>
                    </Button>
                  </StatePanel>
                </div>
              ) : (
                <ul className="divide-y divide-border">
                  {cases.data.items.map((record) => (
                    <li key={record.id}>
                      <Link
                        href={`/cases/${encodeURIComponent(record.id)}`}
                        className="flex items-center gap-3 px-6 py-4 transition-colors hover:bg-muted/40 dt-focus-ring"
                      >
                        <FolderOpen
                          className="size-4 shrink-0 text-primary"
                          aria-hidden="true"
                        />
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-medium">
                            {record.name}
                          </p>
                          <p className="truncate font-mono text-xs text-muted-foreground">
                            {record.id} · updated{" "}
                            {formatDate(record.updated_at)}
                          </p>
                        </div>
                        {record.deleted_at ? (
                          <Badge variant="statusSkipped">Archived</Badge>
                        ) : (
                          <Badge variant="statusSucceeded">Active</Badge>
                        )}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>How to read this page</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 text-sm">
              <p className="leading-relaxed text-muted-foreground">
                Every figure is the API&rsquo;s. A count is only rendered when
                its endpoint answered; a request that failed is never shown as a
                zero.
              </p>
              <div className="flex items-center gap-2 text-success">
                <CheckCircle2 className="size-4" aria-hidden="true" />
                Counts come from the persisted state.
              </div>
              <div className="flex items-center gap-2 text-warning">
                <CircleDashed className="size-4" aria-hidden="true" />
                Unavailable is not the same as none.
              </div>
              <Button asChild variant="outline" size="sm" className="w-full">
                <Link href="/health">Open service health</Link>
              </Button>
            </CardContent>
          </Card>
        </div>
      </PageBody>
    </>
  );
}

function StatCard({
  icon: Icon,
  label,
  value,
  source,
  tone = "neutral",
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: React.ReactNode;
  source: string;
  tone?: "neutral" | "warning";
}) {
  return (
    <Card>
      <CardContent className="p-5">
        <Icon
          className={
            tone === "warning" ? "size-5 text-warning" : "size-5 text-primary"
          }
        />
        <p className="mt-4 text-2xl font-semibold tabular-nums">{value}</p>
        <p className="text-sm text-muted-foreground">{label}</p>
        <p className="mt-2 text-2xs leading-snug text-muted-foreground">
          {source}
        </p>
      </CardContent>
    </Card>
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
    <Card>
      <CardHeader className="border-b pb-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>Service health</CardTitle>
          <Button asChild size="sm" variant="ghost">
            <Link href="/health">Details</Link>
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 pt-0">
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
            <ul className="space-y-2 text-sm">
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
      </CardContent>
    </Card>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 16) + "Z";
}
