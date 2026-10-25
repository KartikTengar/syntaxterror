"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUpRight, Filter, ListChecks } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import { SeverityBadge } from "@/components/forensic/status-badge";
import { CaseScope } from "@/components/shell/case-scope";
import { useActiveCase } from "@/components/shell/active-case";
import { useFindingGroups, useFindings, useJobs } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import {
  EVIDENCE_CLASSIFICATION_LABELS,
  SEVERITIES,
  humanise,
} from "@/lib/api/vocabulary";

/**
 * The findings browser.
 *
 * Findings belong to one analysis run, so this screen asks the analyst
 * to choose the run first and shows the API's own total for the chosen
 * severity. The rows link into the case's findings explorer, where the
 * evidence, the source location and the disposition are recorded — a
 * disposition is written beside the finding, never into it.
 */
export default function FindingsPage() {
  const { activeId } = useActiveCase();

  return (
    <>
      <PageHeader
        title="Findings"
        description="What the engines observed in the active case, grouped by the run that recorded them. The count is the API's count for the selected filter."
        actions={
          activeId ? (
            <Button asChild size="sm" className="gap-2">
              <Link href={`/cases/${encodeURIComponent(activeId)}/findings`}>
                <ListChecks className="size-4" aria-hidden="true" />
                Open findings explorer
              </Link>
            </Button>
          ) : null
        }
      />
      <PageBody>
        <CaseScope note="Findings are read from the active case.">
          {(caseId) => <FindingBrowser key={caseId} caseId={caseId} />}
        </CaseScope>
      </PageBody>
    </>
  );
}

function FindingBrowser({ caseId }: { caseId: string }) {
  const jobs = useJobs({ case_id: caseId, limit: 50 });
  const [selectedJobId, setSelectedJobId] = React.useState<string | null>(null);
  const [severity, setSeverity] = React.useState("all");
  const [offset, setOffset] = React.useState(0);
  const limit = 50;

  const jobId = selectedJobId ?? jobs.data?.items[0]?.id ?? null;

  const findings = useFindings(jobId, {
    severity: severity === "all" ? undefined : severity,
    limit,
    offset,
  });
  const groups = useFindingGroups(jobId);

  const selectJob = (value: string) => {
    setSelectedJobId(value);
    setSeverity("all");
    setOffset(0);
  };

  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="flex flex-wrap items-end gap-4 p-4">
          <div className="min-w-[260px] flex-1 space-y-1">
            <label
              htmlFor="findings-run"
              className="text-xs font-medium text-foreground"
            >
              Analysis run
            </label>
            <select
              id="findings-run"
              value={jobId ?? ""}
              onChange={(event) => selectJob(event.target.value)}
              disabled={jobs.isPending || !jobs.data?.items.length}
              className="h-9 w-full rounded-lg border border-border bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
            >
              {!jobId ? <option value="">No run available</option> : null}
              {(jobs.data?.items ?? []).map((job) => (
                <option key={job.id} value={job.id}>
                  {humanise(job.status)} · {job.id.slice(0, 14)}… ·{" "}
                  {job.started_at ? formatDate(job.started_at) : "not started"}
                </option>
              ))}
            </select>
            <p className="text-xs text-muted-foreground">
              The run selector lists the runs of this case, newest first.
            </p>
          </div>
          <div className="w-48 space-y-1">
            <label
              htmlFor="findings-severity"
              className="flex items-center gap-1.5 text-xs font-medium text-foreground"
            >
              <Filter className="size-3.5" aria-hidden="true" />
              Severity
            </label>
            <select
              id="findings-severity"
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setOffset(0);
              }}
              disabled={!jobId}
              className="h-9 w-full rounded-lg border border-border bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
            >
              <option value="all">All severities</option>
              {SEVERITIES.map((value) => (
                <option key={value} value={value}>
                  {humanise(value)}
                </option>
              ))}
            </select>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-5 2xl:grid-cols-[minmax(0,1fr)_300px]">
        <Card className="min-w-0">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle>Security findings</CardTitle>
              {findings.data ? (
                <span className="text-xs text-muted-foreground">
                  {findings.data.total} matching finding
                  {findings.data.total === 1 ? "" : "s"}
                </span>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="p-0">
            {jobs.isPending || findings.isPending ? (
              <div className="p-6">
                <StatePanel kind="loading" title="Loading the findings…" />
              </div>
            ) : jobs.error ? (
              <div className="p-6">
                <StatePanel
                  kind="error"
                  title={
                    jobs.error instanceof ApiError
                      ? jobs.error.displayMessage
                      : "The analysis runs could not be loaded."
                  }
                />
              </div>
            ) : jobs.data.items.length === 0 ? (
              <div className="p-6">
                <StatePanel
                  kind="empty"
                  title="No analysis has been submitted for this case."
                  description="Findings only exist after a run. Start an analysis, then return here."
                >
                  <Button asChild size="sm" variant="secondary">
                    <Link
                      href={`/cases/${encodeURIComponent(caseId)}/analysis`}
                    >
                      Open the analysis screen
                    </Link>
                  </Button>
                </StatePanel>
              </div>
            ) : findings.error ? (
              <div className="p-6">
                <StatePanel
                  kind={
                    findings.error instanceof ApiError &&
                    findings.error.isUnauthenticated
                      ? "unauthorized"
                      : "error"
                  }
                  title={
                    findings.error instanceof ApiError
                      ? findings.error.displayMessage
                      : "The findings could not be loaded."
                  }
                  action={
                    findings.error instanceof ApiError &&
                    findings.error.isWorthRetrying
                      ? {
                          label: "Try again",
                          onClick: () => void findings.refetch(),
                        }
                      : undefined
                  }
                />
              </div>
            ) : findings.data.items.length === 0 ? (
              <div className="p-6">
                <StatePanel
                  kind="empty"
                  title={
                    severity === "all"
                      ? "The run recorded no findings."
                      : `No finding is ${humanise(severity).toLowerCase()}.`
                  }
                  description="No findings is not the same as no risk. Read the coverage and opacity of this run before drawing a conclusion."
                />
              </div>
            ) : (
              <>
                <ul className="divide-y divide-border">
                  {findings.data.items.map((finding) => (
                    <li key={finding.finding_id}>
                      <Link
                        href={`/cases/${encodeURIComponent(caseId)}/findings?job=${encodeURIComponent(jobId ?? "")}&finding=${encodeURIComponent(finding.finding_id)}`}
                        className="flex flex-wrap items-start gap-3 px-6 py-4 transition-colors hover:bg-muted/40 dt-focus-ring"
                      >
                        <SeverityBadge severity={finding.severity} />
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-medium">{finding.title}</p>
                          <p className="mt-0.5 text-xs text-muted-foreground">
                            {finding.engine} {finding.engine_version} ·{" "}
                            {finding.rule_id}
                            {finding.rule_title
                              ? ` · ${finding.rule_title}`
                              : ""}
                          </p>
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            <Badge variant="neutral">
                              {EVIDENCE_CLASSIFICATION_LABELS[
                                finding.evidence_classification
                              ] ?? finding.evidence_classification}
                            </Badge>
                            <Badge variant="neutral">
                              {humanise(finding.evidence_strength)}
                            </Badge>
                            <Badge variant="outline">
                              {humanise(finding.triage_status)}
                            </Badge>
                            {finding.mitre_attack.map((technique) => (
                              <Badge key={technique} variant="outline">
                                {technique}
                              </Badge>
                            ))}
                          </div>
                        </div>
                        <ArrowUpRight
                          className="mt-0.5 size-4 shrink-0 text-muted-foreground"
                          aria-hidden="true"
                        />
                      </Link>
                    </li>
                  ))}
                </ul>
                <div className="border-t border-border px-6 py-3">
                  <Pagination
                    total={findings.data.total}
                    offset={offset}
                    limit={limit}
                    itemCount={findings.data.items.length}
                    onOffsetChange={setOffset}
                    itemLabel="findings"
                  />
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <div className="space-y-5">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Corroboration</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-sm">
              {groups.isPending ? (
                <StatePanel kind="loading" title="Loading the groups…" />
              ) : groups.error ? (
                <StatePanel
                  kind="error"
                  title="The finding groups did not answer."
                />
              ) : (
                <>
                  <CorroborationRow
                    label="Grouped issues"
                    value={groups.data.items.length}
                  />
                  <CorroborationRow
                    label="Confirmed by two engines"
                    value={
                      groups.data.items.filter(
                        (group) => group.constitutes_confirmation,
                      ).length
                    }
                  />
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    A group is an issue, not a finding. Two engines that
                    independently observed the same issue are stronger evidence
                    than one; the group says which is which.
                  </p>
                </>
              )}
            </CardContent>
          </Card>

          <Callout title="Severity is the engine's, not a probability">
            The badge is the severity the engine recorded. Triage priority,
            coverage and opacity are separate results and are read on the case
            overview.
          </Callout>
        </div>
      </div>
    </div>
  );
}

function CorroborationRow({ label, value }: { label: string; value: number }) {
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
