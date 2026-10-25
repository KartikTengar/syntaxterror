"use client";

import * as React from "react";
import { Cpu, Database, RefreshCw, Users } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  PageBody,
  PageHeader,
  SectionHeading,
} from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { DetailList } from "@/components/forensic/identifiers";
import { useHealth, useQueue, useSession, useWorkers } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";

/**
 * The health page.
 *
 * Two things are kept apart: the health of the **API** and the
 * availability of the **analysis engines**. An engine that is not
 * running is not an engine that found nothing, and the interface does
 * not let the two blur into one green badge.
 *
 * Nothing here is invented. The page shows the fields the endpoints
 * return and says so where a field does not exist.
 */
export default function HealthPage() {
  const session = useSession();
  const health = useHealth();
  const queue = useQueue();
  const mayListWorkers =
    session.session?.permitted_actions.includes("read") ?? false;
  const workers = useWorkers(mayListWorkers);

  return (
    <>
      <PageHeader
        title="Service health"
        description="The state the API reports for its own dependencies, the analysis queue and the workers that are actually reporting in."
        actions={
          <Button
            size="sm"
            variant="outline"
            className="gap-2"
            onClick={() => {
              void health.refetch();
              void queue.refetch();
              if (mayListWorkers) void workers.refetch();
            }}
            disabled={health.isFetching || queue.isFetching}
          >
            <RefreshCw
              className={cnSpin(health.isFetching || queue.isFetching)}
              aria-hidden="true"
            />
            Refresh
          </Button>
        }
      />
      <PageBody>
        <div className="grid gap-5 xl:grid-cols-2">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SectionHeading
                  id="api-health"
                  className="flex items-center gap-2"
                >
                  <Database
                    className="size-3.5 text-primary"
                    aria-hidden="true"
                  />
                  The API
                </SectionHeading>
                {health.data ? (
                  <Badge
                    variant={
                      health.data.status === "ok"
                        ? "statusSucceeded"
                        : "statusPartial"
                    }
                  >
                    {humanise(health.data.status)}
                  </Badge>
                ) : null}
              </div>
              {health.data ? (
                <p className="text-xs text-muted-foreground">
                  version {health.data.version}
                </p>
              ) : null}
            </CardHeader>
            <CardContent>
              {health.isPending ? (
                <StatePanel kind="loading" title="Checking the API…" />
              ) : health.error ? (
                <StatePanel
                  kind="error"
                  title="The health endpoint did not answer."
                  description={
                    health.error instanceof ApiError
                      ? health.error.displayMessage
                      : "The deployment may be unreachable."
                  }
                  action={
                    health.error instanceof ApiError &&
                    health.error.isWorthRetrying
                      ? {
                          label: "Try again",
                          onClick: () => void health.refetch(),
                        }
                      : undefined
                  }
                />
              ) : (
                <DetailList
                  items={Object.entries(health.data.services).map(
                    ([name, status]) => ({
                      term: name,
                      value: (
                        <Badge
                          variant={
                            status === "healthy"
                              ? "statusSucceeded"
                              : "statusFailed"
                          }
                        >
                          {status}
                        </Badge>
                      ),
                    }),
                  )}
                />
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SectionHeading
                  id="engine-health"
                  className="flex items-center gap-2"
                >
                  <Cpu className="size-3.5 text-primary" aria-hidden="true" />
                  The analysis engines
                </SectionHeading>
                {queue.data ? (
                  <Badge
                    variant={
                      queue.data.queue_reachable
                        ? "statusSucceeded"
                        : "statusFailed"
                    }
                  >
                    {queue.data.queue_reachable
                      ? "Queue reachable"
                      : "Queue unreachable"}
                  </Badge>
                ) : null}
              </div>
            </CardHeader>
            <CardContent>
              {queue.isPending ? (
                <StatePanel kind="loading" title="Reading the queue…" />
              ) : queue.error ? (
                <StatePanel
                  kind="error"
                  title="The queue endpoint did not answer."
                  description={
                    queue.error instanceof ApiError
                      ? queue.error.displayMessage
                      : "The queue is unreachable."
                  }
                  action={
                    queue.error instanceof ApiError &&
                    queue.error.isWorthRetrying
                      ? {
                          label: "Try again",
                          onClick: () => void queue.refetch(),
                        }
                      : undefined
                  }
                />
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="neutral">
                      depth {queue.data.queue_depth}
                    </Badge>
                    <Badge variant="neutral">
                      active {queue.data.active_jobs}
                    </Badge>
                    {queue.data.failed_jobs > 0 ? (
                      <Badge variant="statusFailed">
                        failed {queue.data.failed_jobs}
                      </Badge>
                    ) : null}
                    {queue.data.timed_out_jobs > 0 ? (
                      <Badge variant="statusTimeout">
                        timed out {queue.data.timed_out_jobs}
                      </Badge>
                    ) : null}
                    {queue.data.stale_tasks > 0 ? (
                      <Badge variant="statusPartial">
                        stale tasks {queue.data.stale_tasks}
                      </Badge>
                    ) : null}
                  </div>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    These counts are the ones the API reports for this caller.
                    The queue depth is a fact about the deployment at this
                    moment, not a historical measurement.
                  </p>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <SectionHeading id="workers" className="flex items-center gap-2">
                <Users className="size-3.5 text-primary" aria-hidden="true" />
                Workers
              </SectionHeading>
              {workers.data ? (
                <span className="text-xs text-muted-foreground">
                  {workers.data.length} worker
                  {workers.data.length === 1 ? "" : "s"} reporting
                </span>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="p-0">
            {workers.isPending ? (
              <div className="px-6">
                <StatePanel kind="loading" title="Reading the workers…" />
              </div>
            ) : workers.error ? (
              <div className="px-6">
                <StatePanel
                  kind={
                    workers.error instanceof ApiError &&
                    (workers.error.isForbidden ||
                      workers.error.isUnauthenticated)
                      ? "unauthorized"
                      : "error"
                  }
                  title={
                    workers.error instanceof ApiError
                      ? workers.error.displayMessage
                      : "The workers could not be listed."
                  }
                  description={
                    workers.error instanceof ApiError &&
                    workers.error.isForbidden
                      ? "The API restricts the worker listing to an administrator. The interface does not offer it to anybody else — and the API would refuse it either way."
                      : undefined
                  }
                />
              </div>
            ) : workers.data.length === 0 ? (
              <div className="px-6">
                <StatePanel
                  kind="empty"
                  title="No worker has reported in."
                  description="A worker that has never sent a heartbeat is not a worker that finished cleanly."
                />
              </div>
            ) : (
              <ul className="divide-y divide-border">
                {workers.data.map((worker) => (
                  <li key={worker.worker_id} className="px-6 py-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-foreground">
                        {worker.worker_id}
                      </span>
                      <Badge
                        variant={
                          worker.stale ? "statusPartial" : "statusSucceeded"
                        }
                      >
                        {worker.stale ? "Stale" : "Reporting"}
                      </Badge>
                      {worker.draining ? (
                        <span
                          className="text-2xs text-muted-foreground"
                          title="The worker received SIGTERM and is finishing in-flight work; it accepts no new task."
                        >
                          draining
                        </span>
                      ) : null}
                      <span className="text-2xs text-muted-foreground">
                        last seen {worker.last_seen_seconds_ago.toFixed(0)}s ago
                      </span>
                    </div>
                    <DetailList
                      className="mt-2"
                      items={[
                        {
                          term: "Version",
                          value: worker.version ?? "not recorded",
                        },
                        {
                          term: "Host",
                          value: worker.hostname ?? "not recorded",
                          mono: true,
                        },
                        { term: "Concurrency", value: worker.concurrency },
                        { term: "Completed", value: worker.jobs_completed },
                        { term: "Failed", value: worker.jobs_failed },
                      ]}
                    />
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Callout title="What this page does not show">
          The health endpoint reports the state of the database, the queue and
          the object store. It does not report CPU, memory, disk or request
          rate, so this page does not show them: a number that nobody measured
          is not an operating fact.
        </Callout>
      </PageBody>
    </>
  );
}

function cnSpin(spinning: boolean): string {
  return spinning ? "size-4 animate-spin" : "size-4";
}
