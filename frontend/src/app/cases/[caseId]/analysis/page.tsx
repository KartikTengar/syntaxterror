"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation } from "@tanstack/react-query";
import { Ban, CirclePlay, RefreshCw, ShieldAlert } from "lucide-react";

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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field } from "@/components/ui/label";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { Identifier } from "@/components/forensic/identifiers";
import { OutcomeBadge, StatusBadge } from "@/components/forensic/status-badge";
import { cancelJob, createJob, retryJob } from "@/lib/api/endpoints";
import {
  useArtifacts,
  useInvalidate,
  useJob,
  useJobs,
  useSession,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { isTerminalJobStatus } from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";

/**
 * The analysis page.
 *
 * The lifecycle is the API's: the interface submits, reads the
 * persisted state, and asks for a cancellation or a retry. It never
 * decides that a job finished, and it never renders a job as failed
 * because the poll did not answer.
 */
export default function AnalysisPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const invalidate = useInvalidate();
  const jobs = useJobs(
    { case_id: caseId, limit: 25 },
    { refetchInterval: 10_000 },
  );

  return (
    <PageBody>
      <StartAnalysisPanel caseId={caseId} />

      <section aria-labelledby="analysis-jobs" className="space-y-2">
        <SectionHeading id="analysis-jobs">Analysis runs</SectionHeading>
        {jobs.isPending ? (
          <StatePanel kind="loading" title="Loading the analysis runs…" />
        ) : jobs.error ? (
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
                ? { label: "Try again", onClick: () => void jobs.refetch() }
                : undefined
            }
          />
        ) : jobs.data.total === 0 ? (
          <StatePanel
            kind="empty"
            title="No analysis has been submitted for this case."
            description="An analysis is started explicitly, by a person, against an artifact they have chosen."
          />
        ) : (
          <div className="space-y-3">
            {jobs.data.items.map((job) => (
              <JobPanel key={job.id} jobId={job.id} />
            ))}
          </div>
        )}
      </section>
    </PageBody>
  );
}

/**
 * One job, with its engine runs.
 *
 * A job that is not in a terminal state is polled. The polling stops
 * when the job reaches a terminal state, and it is torn down when the
 * component unmounts — a page that is left open must not keep a timer
 * alive.
 */
function JobPanel({ jobId }: { jobId: string }) {
  const invalidate = useInvalidate();
  const terminal = React.useRef(false);
  const job = useJob(jobId, 5_000);

  React.useEffect(() => {
    const status = job.data?.status;
    if (!status) return;
    if (isTerminalJobStatus(status)) {
      terminal.current = true;
      // The job reached a terminal state: re-read the lists that depend
      // on it, once, and stop polling.
      void invalidate("jobs");
      void invalidate("analysis-surface");
      void invalidate("findings");
    }
  }, [job.data?.status, invalidate]);

  const cancel = useMutation({
    mutationFn: () => cancelJob(jobId, "cancelled from the analyst workbench"),
    onSuccess: () => {
      void invalidate("jobs");
      void job.refetch();
    },
  });

  const retry = useMutation({
    mutationFn: () => retryJob(jobId),
    onSuccess: () => {
      void invalidate("jobs");
      void job.refetch();
    },
  });

  if (job.isPending) {
    return <StatePanel kind="loading" title="Loading the run…" />;
  }
  if (job.error) {
    return (
      <StatePanel
        kind={
          job.error instanceof ApiError && job.error.isUnauthenticated
            ? "unauthorized"
            : "error"
        }
        title={
          job.error instanceof ApiError
            ? job.error.displayMessage
            : "The run could not be loaded."
        }
        description={
          job.error instanceof ApiError && job.error.isTransportFailure
            ? "The request did not reach the API. The run's state is unknown; it was not reported as failed."
            : undefined
        }
        action={
          job.error instanceof ApiError && job.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void job.refetch() }
            : undefined
        }
      />
    );
  }

  const record = job.data;
  const finished = isTerminalJobStatus(record.status);
  const canCancel = !finished && record.status !== "cancel_requested";
  const canRetry = ["failed", "timed_out", "partial"].includes(record.status);
  const cancellationRequested =
    record.status === "cancel_requested" || record.cancel_requested_at !== null;

  return (
    <section
      aria-labelledby={`job-${jobId}`}
      className="rounded border border-border bg-surface-raised"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3
            id={`job-${jobId}`}
            className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
          >
            Run
          </h3>
          <Identifier value={record.id} kind="job" />
          <StatusBadge status={record.status} />
          {cancellationRequested ? (
            <Badge variant="statusPartial">Cancellation requested</Badge>
          ) : null}
        </div>
        <div className="flex items-center gap-1">
          {canCancel ? (
            <CancelButton
              onConfirm={() => cancel.mutate()}
              pending={cancel.isPending}
              error={
                cancel.error instanceof ApiError
                  ? cancel.error.displayMessage
                  : cancel.error
                    ? "The cancellation was refused."
                    : null
              }
            />
          ) : null}
          {canRetry ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => retry.mutate()}
              disabled={retry.isPending}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              {retry.isPending ? "Retrying…" : "Retry"}
            </Button>
          ) : finished ? (
            <span className="text-2xs text-muted-foreground">
              Retry is offered for a run that failed or timed out.
            </span>
          ) : null}
        </div>
      </div>

      {cancel.error ? (
        <div className="px-3 pt-2">
          <StatePanel
            kind="error"
            title={
              cancel.error instanceof ApiError
                ? cancel.error.displayMessage
                : "The cancellation was refused."
            }
            description={
              cancel.error instanceof ApiError && cancel.error.isConflict
                ? "The API refused the cancellation because the run has already finished. Nothing was changed."
                : undefined
            }
          />
        </div>
      ) : null}
      {retry.error ? (
        <div className="px-3 pt-2">
          <StatePanel
            kind="error"
            title={
              retry.error instanceof ApiError
                ? retry.error.displayMessage
                : "The retry was refused."
            }
          />
        </div>
      ) : null}

      <Table>
        <caption className="sr-only">
          The engine runs of this analysis, one row per engine.
        </caption>
        <TableHeader>
          <TableRow>
            <TableHead>Engine</TableHead>
            <TableHead>State</TableHead>
            <TableHead>Outcome</TableHead>
            <TableHead className="text-right">Findings</TableHead>
            <TableHead>Attempts</TableHead>
            <TableHead>Detail</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {record.tasks.length === 0 ? (
            <TableRow>
              <TableCell
                colSpan={6}
                className="px-3 py-4 text-center text-xs text-muted-foreground"
              >
                No engine task has been created for this run yet.
              </TableCell>
            </TableRow>
          ) : (
            record.tasks.map((task) => (
              <TableRow key={task.id}>
                <TableCell>
                  <span className="dt-mono text-xs">{task.engine}</span>
                  <span className="ml-1 text-2xs text-muted-foreground">
                    {task.engine_version}
                  </span>
                </TableCell>
                <TableCell>
                  <StatusBadge status={task.status} />
                </TableCell>
                <TableCell>
                  <OutcomeBadge outcome={task.outcome} />
                </TableCell>
                <TableCell className="text-right tabular-nums text-xs">
                  {task.findings_count}
                </TableCell>
                <TableCell className="text-xs tabular-nums text-muted-foreground">
                  {task.attempts} of {task.max_attempts}
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {task.error_detail ?? task.error_category}
                  {task.skipped_reasons.length > 0 ? (
                    <ul className="mt-0.5 list-disc pl-4 text-2xs">
                      {task.skipped_reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  ) : null}
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
    </section>
  );
}

/**
 * The cancellation, with a confirmation.
 *
 * A cancellation asks the worker to stop. It is not the deletion of
 * the run, and the interface says so before the analyst confirms it.
 */
function CancelButton({
  onConfirm,
  pending,
  error,
}: {
  onConfirm: () => void;
  pending: boolean;
  error: string | null;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <Ban className="h-3.5 w-3.5" aria-hidden="true" />
        Cancel
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Cancel this analysis?</DialogTitle>
            <DialogDescription>
              The API asks the worker to stop. A run that has already finished
              is refused with a conflict, and nothing is changed. The run and
              everything it has produced are kept.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
              Keep it running
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={pending}
              onClick={() => {
                onConfirm();
                setOpen(false);
              }}
            >
              {pending ? "Cancelling…" : "Cancel the analysis"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {error ? (
        <span className="sr-only" role="alert">
          {error}
        </span>
      ) : null}
    </>
  );
}

/**
 * The start-analysis panel.
 *
 * The engines come from the deployment's own catalogue, so the analyst
 * is offered the engines that are really there. An engine that the API
 * accepts but that is not in the catalogue is named, with the reason it
 * cannot be selected.
 */
function StartAnalysisPanel({ caseId }: { caseId: string }) {
  const session = useSession();
  const invalidate = useInvalidate();
  const artifacts = useArtifacts(caseId, { limit: 50 });
  const [artifactId, setArtifactId] = React.useState("");
  const [selection, setSelection] = React.useState<string[] | null>(null);
  const [problem, setProblem] = React.useState<string | null>(null);

  const catalogue = session.session?.analysis_engine_catalogue ?? {};
  const allowed = session.session?.analysis_engines ?? [];
  const available = Object.keys(catalogue);
  const selected = selection ?? available;
  const declaredOnly = allowed.filter((name) => !(name in catalogue));

  const submit = useMutation({
    mutationFn: () =>
      createJob({
        case_id: caseId,
        artifact_id: artifactId,
        engines: selected.map((name) => ({
          engine: name,
          engine_version: catalogue[name] ?? "unknown",
          ruleset_version: null,
        })),
      }),
    onSuccess: () => {
      setProblem(null);
      void invalidate("jobs");
    },
    onError: (error) => {
      setProblem(
        error instanceof ApiError
          ? error.displayMessage
          : "The analysis could not be submitted.",
      );
    },
  });

  const items = artifacts.data?.items ?? [];

  return (
    <section aria-labelledby="start-analysis" className="space-y-2">
      <SectionHeading id="start-analysis">Start an analysis</SectionHeading>
      <div className="rounded border border-border bg-surface-raised p-3">
        {items.length === 0 ? (
          <StatePanel
            kind="empty"
            title="There is no artifact to analyse."
            description="An analysis runs against a stored artifact. Upload one first."
            action={{ label: "Go to the artifacts", onClick: () => undefined }}
          >
            <Button asChild size="sm" variant="secondary">
              <Link href={`/cases/${encodeURIComponent(caseId)}/artifacts`}>
                Upload an artifact
              </Link>
            </Button>
          </StatePanel>
        ) : (
          <form
            className="space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              setProblem(null);
              if (!artifactId) {
                setProblem("Choose the artifact to analyse.");
                return;
              }
              if (!selected.length) {
                setProblem("Choose at least one engine.");
                return;
              }
              submit.mutate();
            }}
          >
            <Field
              id="analysis-artifact"
              label="Artifact"
              required
              error={problem}
              description="The artifact is read; it is never executed in the API."
            >
              {(props) => (
                <select
                  {...props}
                  id="analysis-artifact"
                  value={artifactId}
                  onChange={(event) => setArtifactId(event.target.value)}
                  className="h-8 w-full rounded border border-border bg-background px-2 text-sm dt-focus-ring"
                >
                  <option value="">Choose an artifact…</option>
                  {items.map((artifact) => (
                    <option key={artifact.id} value={artifact.id}>
                      {artifact.original_filename} —{" "}
                      {artifact.sha256.slice(0, 12)}…
                    </option>
                  ))}
                </select>
              )}
            </Field>

            <fieldset className="space-y-1">
              <legend className="text-xs font-medium text-foreground">
                Engines
              </legend>
              <p className="text-2xs text-muted-foreground">
                The engines below are the ones this deployment can run, with the
                version it runs. The submission is idempotent: repeating it with
                the same artifact and the same engines returns the run that
                already exists.
              </p>
              <div className="flex flex-wrap gap-3 pt-1">
                {available.map((name) => (
                  <label
                    key={name}
                    className="flex items-center gap-1.5 text-xs text-foreground"
                  >
                    <input
                      type="checkbox"
                      checked={selected.includes(name)}
                      onChange={(event) =>
                        setSelection((previous) => {
                          const current = previous ?? available;
                          return event.target.checked
                            ? [...current, name]
                            : current.filter((entry) => entry !== name);
                        })
                      }
                      className="h-3.5 w-3.5 rounded border-border dt-focus-ring"
                    />
                    <span className="dt-mono">{name}</span>
                    <span className="text-muted-foreground">
                      {catalogue[name]}
                    </span>
                  </label>
                ))}
              </div>
              {declaredOnly.length > 0 ? (
                <p className="flex items-start gap-1.5 pt-1 text-2xs text-muted-foreground">
                  <ShieldAlert
                    className="mt-0.5 h-3 w-3 shrink-0"
                    aria-hidden="true"
                  />
                  Declared but not integrated in this release:{" "}
                  {declaredOnly.join(", ")}. A run against one of them would
                  report <code>unsupported_capability</code> — it would not
                  pretend to have analysed anything.
                </p>
              ) : null}
            </fieldset>

            <Button type="submit" size="sm" disabled={submit.isPending}>
              <CirclePlay className="h-3.5 w-3.5" aria-hidden="true" />
              {submit.isPending ? "Submitting…" : "Start the analysis"}
            </Button>
          </form>
        )}
      </div>
    </section>
  );
}
