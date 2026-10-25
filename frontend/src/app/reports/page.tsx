"use client";

import * as React from "react";
import Link from "next/link";
import { Download, FileText, Plus, ShieldCheck } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { HashValue } from "@/components/forensic/identifiers";
import { CaseScope } from "@/components/shell/case-scope";
import { useActiveCase } from "@/components/shell/active-case";
import { useReports } from "@/lib/api/hooks";
import { reportPackageDownloadUrl, reportPdfUrl } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/errors";

/**
 * The saved reports.
 *
 * A report is a saved snapshot of one analysis run, with its own digest.
 * This screen lists the snapshots the API holds for the active case and
 * offers the files that exist. It does not generate a report: that is an
 * explicit action on the case's report screen, where the run is chosen.
 */
export default function ReportsPage() {
  const { activeId } = useActiveCase();

  return (
    <>
      <PageHeader
        title="Reports"
        description="Saved forensic reports of the active case. Each report is a snapshot with its own digest; later evidence does not change it."
        actions={
          activeId ? (
            <Button asChild size="sm" className="gap-2">
              <Link href={`/cases/${encodeURIComponent(activeId)}/reports`}>
                <Plus className="size-4" aria-hidden="true" />
                Create a report
              </Link>
            </Button>
          ) : null
        }
      />
      <PageBody>
        <CaseScope note="Reports are read from the active case.">
          {(caseId) => <ReportList key={caseId} caseId={caseId} />}
        </CaseScope>
      </PageBody>
    </>
  );
}

function ReportList({ caseId }: { caseId: string }) {
  const reports = useReports(caseId, { limit: 50 });

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle>Forensic reports</CardTitle>
            {reports.data ? (
              <span className="text-xs text-muted-foreground">
                {reports.data.total} saved report
                {reports.data.total === 1 ? "" : "s"}
              </span>
            ) : null}
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {reports.isPending ? (
            <div className="p-6">
              <StatePanel kind="loading" title="Loading the saved reports…" />
            </div>
          ) : reports.error ? (
            <div className="p-6">
              <StatePanel
                kind={
                  reports.error instanceof ApiError &&
                  reports.error.isUnauthenticated
                    ? "unauthorized"
                    : "error"
                }
                title={
                  reports.error instanceof ApiError
                    ? reports.error.displayMessage
                    : "The saved reports could not be loaded."
                }
                action={
                  reports.error instanceof ApiError &&
                  reports.error.isWorthRetrying
                    ? {
                        label: "Try again",
                        onClick: () => void reports.refetch(),
                      }
                    : undefined
                }
              />
            </div>
          ) : reports.data.items.length === 0 ? (
            <div className="p-6">
              <StatePanel
                kind="empty"
                title="No report has been saved for this case."
                description="A report is built from a completed analysis run. Generate one on the case's report screen, where the run is chosen explicitly."
              >
                <Button asChild size="sm" variant="secondary">
                  <Link href={`/cases/${encodeURIComponent(caseId)}/reports`}>
                    Open the report screen
                  </Link>
                </Button>
              </StatePanel>
            </div>
          ) : (
            <ul className="divide-y divide-border">
              {reports.data.items.map((report) => (
                <li
                  key={report.report_id}
                  className="flex flex-wrap items-start gap-4 px-6 py-4"
                >
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10">
                    <FileText
                      className="size-5 text-primary"
                      aria-hidden="true"
                    />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <p className="font-mono text-sm">
                        {report.report_id.slice(0, 24)}…
                      </p>
                      <Badge variant="outline">
                        schema {report.schema_version}
                      </Badge>
                      {report.has_pdf ? (
                        <Badge variant="neutral">PDF</Badge>
                      ) : null}
                      {report.has_package ? (
                        <Badge variant="statusSucceeded">Package</Badge>
                      ) : null}
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Created {formatDate(report.created_at)} by{" "}
                      {report.created_by} · run{" "}
                      <span className="font-mono">
                        {report.analysis_run_id.slice(0, 14)}…
                      </span>
                    </p>
                    <div className="mt-1.5">
                      <HashValue
                        value={report.digest}
                        label="report digest"
                        className="text-xs"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {report.has_pdf ? (
                      <Button asChild size="sm" variant="outline">
                        <a
                          href={reportPdfUrl(caseId, report.report_id)}
                          download
                        >
                          <Download className="size-3.5" aria-hidden="true" />
                          PDF
                        </a>
                      </Button>
                    ) : null}
                    {report.has_package ? (
                      <Button asChild size="sm" variant="outline">
                        <a
                          href={reportPackageDownloadUrl(
                            caseId,
                            report.report_id,
                          )}
                          download
                        >
                          <Download className="size-3.5" aria-hidden="true" />
                          Package
                        </a>
                      </Button>
                    ) : null}
                    <Button asChild size="sm" variant="ghost">
                      <Link
                        href={`/cases/${encodeURIComponent(caseId)}/reports`}
                      >
                        Open
                      </Link>
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Callout title="A report, a package and a brief are different things">
        The report is the saved evidence snapshot. The evidence package is a ZIP
        of that report, its PDF, the committed artifacts and a per-file
        manifest. The AI brief is advisory model output stored beside the
        evidence. Verification is a separate, explicit action on the
        Verification screen.
      </Callout>

      <div className="flex justify-end">
        <Button asChild size="sm" variant="outline" className="gap-2">
          <Link href="/verification">
            <ShieldCheck className="size-4" aria-hidden="true" />
            Verify a stored package
          </Link>
        </Button>
      </div>
    </div>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 16) + "Z";
}
