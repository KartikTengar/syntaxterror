"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation } from "@tanstack/react-query";
import {
  Download,
  FileText,
  Package,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Field } from "@/components/ui/label";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { Callout, StatePanel } from "@/components/forensic/state-panel";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import {
  OutcomeBadge,
  SeverityBadge,
  StatusBadge,
} from "@/components/forensic/status-badge";
import {
  createReportPackage,
  generateBrief,
  generateReport,
  reportPackageDownloadUrl,
  reportPdfUrl,
  verifyReportPackage,
} from "@/lib/api/endpoints";
import {
  useAIStatus,
  useBriefs,
  useInvalidate,
  useJobs,
  useReport,
  useReports,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { isTerminalJobStatus } from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";
import type {
  EvidencePackage,
  Job,
  PackageVerification,
  Report,
  ReportSummary,
} from "@/lib/api/types";

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.displayMessage : fallback;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

function shortDigest(value: string | null | undefined): string {
  return value ? `${value.slice(0, 16)}…` : "No digest";
}

export default function ReportsPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const invalidate = useInvalidate();
  const reports = useReports(caseId, { limit: 50 });
  const [selectedReportId, setSelectedReportId] = React.useState<string | null>(
    null,
  );

  const activeReportId =
    selectedReportId ?? reports.data?.items[0]?.report_id ?? null;
  const selected =
    reports.data?.items.find((item) => item.report_id === activeReportId) ??
    null;

  return (
    <PageBody>
      <section aria-labelledby="report-create" className="space-y-2">
        <SectionHeading id="report-create">Create a report</SectionHeading>
        <GenerateReportPanel
          caseId={caseId}
          onGenerated={(report) => {
            setSelectedReportId(report.report_id);
            void invalidate("reports");
          }}
        />
      </section>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <section aria-labelledby="report-detail" className="min-w-0 space-y-2">
          <SectionHeading id="report-detail">Report</SectionHeading>
          {activeReportId ? (
            <ReportDetail
              key={activeReportId}
              caseId={caseId}
              reportId={activeReportId}
              summary={selected}
              onPackageBuilt={() => void invalidate("reports")}
            />
          ) : (
            <StatePanel
              kind="empty"
              title="No report has been saved for this case."
              description="Generate a report from a completed analysis run. A report is a saved snapshot: later evidence does not change it."
            />
          )}
        </section>

        <aside aria-labelledby="report-list" className="min-w-0 space-y-2">
          <SectionHeading id="report-list">Saved reports</SectionHeading>
          <ReportList
            reports={reports}
            selectedReportId={activeReportId}
            onSelect={setSelectedReportId}
          />
        </aside>
      </div>

      <Callout title="A report, a package and a brief are different things">
        The report is the saved evidence snapshot with its own digest. The
        evidence package is a ZIP of that report, its PDF, the committed
        artifacts and a per-file manifest; it is verified before it is trusted.
        The AI brief is advisory model output stored beside the evidence, and it
        cannot change the report.
      </Callout>
    </PageBody>
  );
}

function GenerateReportPanel({
  caseId,
  onGenerated,
}: {
  caseId: string;
  onGenerated: (report: Report) => void;
}) {
  const jobs = useJobs({ case_id: caseId, limit: 50 });
  const [selectedRunId, setSelectedRunId] = React.useState<string | null>(null);
  const reportable = React.useMemo(
    () =>
      jobs.data?.items.filter((job) => isTerminalJobStatus(job.status)) ?? [],
    [jobs.data],
  );
  const runId =
    selectedRunId && reportable.some((job) => job.id === selectedRunId)
      ? selectedRunId
      : reportable[0]?.id ?? "";

  const mutation = useMutation({
    mutationFn: (analysisRunId: string) =>
      generateReport(caseId, analysisRunId),
    onSuccess: onGenerated,
  });

  if (jobs.isPending) {
    return <StatePanel kind="loading" title="Loading the analysis runs…" />;
  }
  if (jobs.error) {
    return (
      <StatePanel
        kind={
          jobs.error instanceof ApiError && jobs.error.isUnauthenticated
            ? "unauthorized"
            : "error"
        }
        title={errorMessage(
          jobs.error,
          "The analysis runs could not be loaded.",
        )}
        action={
          jobs.error instanceof ApiError && jobs.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void jobs.refetch() }
            : undefined
        }
      />
    );
  }
  if (reportable.length === 0) {
    return (
      <StatePanel
        kind="empty"
        title="There is no completed analysis run to report."
        description={
          jobs.data.total === 0
            ? "Start an analysis, then return here to build a report from its persisted evidence."
            : "The runs of this case have not reached a terminal state. A report is not built from a run that is still producing evidence."
        }
      >
        <Button asChild size="sm" variant="outline">
          <Link href={`/cases/${encodeURIComponent(caseId)}/analysis`}>
            Open the analysis
          </Link>
        </Button>
      </StatePanel>
    );
  }

  return (
    <div className="space-y-3 rounded border border-border bg-surface-raised p-3">
      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
        <Field
          id="report-run"
          label="Analysis run"
          description="The report describes the persisted evidence of this run. Regenerating over unchanged evidence returns the same report."
        >
          {(props) => (
            <select
              {...props}
              value={runId}
              onChange={(event) => setSelectedRunId(event.target.value)}
              className="h-8 w-full rounded border border-line-strong bg-background px-2 text-sm text-foreground dt-focus-ring"
            >
              {reportable.map((job) => (
                <option key={job.id} value={job.id}>
                  {runLabel(job)}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Button
          onClick={() => mutation.mutate(runId)}
          disabled={!runId || mutation.isPending}
        >
          <FileText className="h-4 w-4" aria-hidden="true" />
          {mutation.isPending ? "Generating…" : "Generate report"}
        </Button>
      </div>
      {mutation.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(mutation.error, "The report was not generated.")}
          description="Nothing was saved. The persisted evidence and its findings are unchanged."
        />
      ) : null}
    </div>
  );
}

function runLabel(job: Job): string {
  const status = job.status.replaceAll("_", " ");
  const when = job.completed_at
    ? formatDate(job.completed_at)
    : "not completed";
  return `${status} · ${job.id.slice(0, 12)}… · ${when}`;
}

function ReportList({
  reports,
  selectedReportId,
  onSelect,
}: {
  reports: ReturnType<typeof useReports>;
  selectedReportId: string | null;
  onSelect: (reportId: string) => void;
}) {
  if (reports.isPending) {
    return <StatePanel kind="loading" title="Loading the saved reports…" />;
  }
  if (reports.error) {
    return (
      <StatePanel
        kind={
          reports.error instanceof ApiError && reports.error.isUnauthenticated
            ? "unauthorized"
            : "error"
        }
        title={errorMessage(
          reports.error,
          "The saved reports could not be loaded.",
        )}
        action={
          reports.error instanceof ApiError && reports.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void reports.refetch() }
            : undefined
        }
      />
    );
  }
  if (reports.data.items.length === 0) {
    return (
      <StatePanel
        kind="empty"
        title="No saved reports."
        description="The list is the API's. It is empty because no report has been generated for this case."
      />
    );
  }

  return (
    <div className="space-y-2">
      <ul className="divide-y divide-border rounded border border-border bg-surface-raised">
        {reports.data.items.map((summary) => {
          const active = summary.report_id === selectedReportId;
          return (
            <li key={summary.report_id}>
              <button
                type="button"
                aria-pressed={active}
                onClick={() => onSelect(summary.report_id)}
                className={`w-full space-y-1 px-3 py-2 text-left dt-focus-ring ${
                  active ? "bg-primary-subtle" : "hover:bg-surface-muted"
                }`}
              >
                <span className="flex flex-wrap items-center gap-1.5">
                  <code className="dt-mono text-code">
                    {summary.report_id.slice(0, 18)}…
                  </code>
                  <Badge variant="outline">v{summary.schema_version}</Badge>
                  {summary.has_pdf ? (
                    <Badge variant="neutral">PDF</Badge>
                  ) : null}
                  {summary.has_package ? (
                    <Badge variant="neutral">Package</Badge>
                  ) : null}
                </span>
                <span className="block text-xs text-muted-foreground">
                  {formatDate(summary.created_at)} · {summary.created_by}
                </span>
                <span className="block text-2xs text-subtle-foreground">
                  digest {shortDigest(summary.digest)}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      <p className="text-2xs text-muted-foreground">
        Showing {reports.data.items.length} of {reports.data.total} saved
        reports. The list is newest first.
      </p>
    </div>
  );
}

function ReportDetail({
  caseId,
  reportId,
  summary,
  onPackageBuilt,
}: {
  caseId: string;
  reportId: string;
  summary: ReportSummary | null;
  onPackageBuilt: () => void;
}) {
  const report = useReport(caseId, reportId);

  if (report.isPending) {
    return <StatePanel kind="loading" title="Loading the saved report…" />;
  }
  if (report.error) {
    return (
      <StatePanel
        kind={
          report.error instanceof ApiError && report.error.isUnauthenticated
            ? "unauthorized"
            : "error"
        }
        title={errorMessage(
          report.error,
          "The saved report could not be loaded.",
        )}
        description={
          report.error instanceof ApiError && report.error.isTransportFailure
            ? "The request did not reach the API. The report's state is unknown."
            : undefined
        }
        action={
          report.error instanceof ApiError && report.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void report.refetch() }
            : undefined
        }
      />
    );
  }

  const data = report.data;
  return (
    <div className="space-y-4">
      <section className="space-y-2 rounded border border-border bg-surface-raised p-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <h3 className="text-sm font-semibold">Saved report</h3>
              <Badge variant="outline">schema {data.schema_version}</Badge>
            </div>
            <HashValue value={data.digest} label="report digest" />
          </div>
          <div className="flex flex-wrap gap-1">
            <Button asChild size="sm" variant="outline">
              <a href={reportPdfUrl(caseId, reportId)} download>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                PDF
              </a>
            </Button>
          </div>
        </div>

        <DetailList
          items={[
            { term: "Report id", value: data.report_id, mono: true },
            {
              term: "Analysis run",
              value: data.analysis_run_id,
              mono: true,
            },
            { term: "Created at", value: formatDate(data.created_at) },
            { term: "Created by", value: data.created_by },
            { term: "Case", value: data.case.name },
            {
              term: "Artifact",
              value: data.artifact.original_filename,
            },
            {
              term: "Artifact SHA-256",
              value: <HashValue value={data.artifact.sha256} />,
            },
            {
              term: "Digest semantics",
              value: data.digest_semantics,
            },
          ]}
        />
      </section>

      <ReportSnapshot report={data} />

      <ExportAndPackagePanel
        caseId={caseId}
        reportId={reportId}
        summary={summary}
        onPackageBuilt={onPackageBuilt}
      />

      <BriefPanel caseId={caseId} reportId={reportId} />
    </div>
  );
}

function ReportSnapshot({ report }: { report: Report }) {
  return (
    <div className="space-y-4">
      <section
        aria-labelledby="report-scoring"
        className="space-y-2 rounded border border-border bg-surface-raised p-3"
      >
        <h3
          id="report-scoring"
          className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
        >
          What the report holds
        </h3>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <SnapshotTile
            label="Findings"
            value={String(report.findings.length)}
            source="Saved findings in this report"
          />
          <SnapshotTile
            label="Engine runs"
            value={String(report.engine_runs.length)}
            source="Saved engine outcomes in this report"
          />
          <SnapshotTile
            label="Triage score"
            value={
              report.triage_score
                ? `${report.triage_score.score} (${report.triage_score.band})`
                : "Not computed"
            }
            source={
              report.triage_score
                ? `Policy ${report.triage_score.policy_name} ${report.triage_score.policy_version}`
                : "No saved triage score is attached"
            }
          />
          <SnapshotTile
            label="Coverage"
            value={report.coverage ? report.coverage.state : "Not computed"}
            source={
              report.coverage
                ? `${report.coverage.succeeded_count} of ${report.coverage.intended_module_count} modules succeeded`
                : "No saved coverage is attached"
            }
          />
        </div>
        {report.triage_score ? (
          <Callout title="How to read the triage score">
            {report.triage_score.interpretation} It is a triage aid, not a
            calibrated probability of malware. {report.triage_score.limitations}
          </Callout>
        ) : null}
        {report.coverage ? (
          <Callout title="Coverage is part of the result">
            {report.coverage.interpretation} {report.coverage.limitations}
          </Callout>
        ) : null}
        {report.opacity ? (
          <Callout title="Opacity is not a finding">
            {report.opacity.interpretation} {report.opacity.limitations}
          </Callout>
        ) : null}
      </section>

      <section
        aria-labelledby="report-findings"
        className="space-y-2 rounded border border-border bg-surface-raised p-3"
      >
        <h3
          id="report-findings"
          className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
        >
          Findings in the snapshot
        </h3>
        {report.findings.length === 0 ? (
          <StatePanel
            kind="empty"
            title="The run recorded no findings."
            description="No findings is not the same as no risk: read the coverage and opacity sections before drawing a conclusion."
          />
        ) : (
          <ul className="divide-y divide-border">
            {report.findings.map((finding) => (
              <li key={finding.finding_id} className="space-y-1 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={finding.severity} />
                  <span className="text-sm font-medium">{finding.title}</span>
                  <Badge variant="neutral">
                    {finding.evidence_classification}
                  </Badge>
                  <Badge variant="neutral">{finding.evidence_strength}</Badge>
                </div>
                <p className="text-xs text-muted-foreground">
                  {finding.finding_id} · {finding.engine}{" "}
                  {finding.engine_version} · {finding.rule_id}
                </p>
                {finding.description ? (
                  <p className="max-w-prose text-xs leading-relaxed">
                    {finding.description}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section
        aria-labelledby="report-runs"
        className="space-y-2 rounded border border-border bg-surface-raised p-3"
      >
        <h3
          id="report-runs"
          className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
        >
          Engine outcomes
        </h3>
        {report.engine_runs.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            The report records no engine runs.
          </p>
        ) : (
          <ul className="divide-y divide-border">
            {report.engine_runs.map((run) => (
              <li
                key={`${run.engine}-${run.engine_version}-${run.config_digest}`}
                className="flex flex-wrap items-center justify-between gap-2 py-2"
              >
                <div className="min-w-0">
                  <p className="text-sm">
                    {run.engine}{" "}
                    <span className="text-xs text-muted-foreground">
                      {run.engine_version}
                    </span>
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {run.findings_count} findings
                    {run.reason ? ` · ${run.reason}` : ""}
                  </p>
                </div>
                <div className="flex items-center gap-1.5">
                  <OutcomeBadge outcome={run.outcome} />
                  <StatusBadge status={run.status} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function SnapshotTile({
  label,
  value,
  source,
}: {
  label: string;
  value: string;
  source: string;
}) {
  return (
    <div className="rounded border border-border bg-surface-muted px-3 py-2">
      <p className="text-2xs uppercase tracking-wide text-muted-foreground">
        {label}
      </p>
      <p className="mt-1 text-lg font-semibold tabular-nums">{value}</p>
      <p className="mt-1 text-2xs leading-snug text-muted-foreground">
        {source}
      </p>
    </div>
  );
}

function ExportAndPackagePanel({
  caseId,
  reportId,
  summary,
  onPackageBuilt,
}: {
  caseId: string;
  reportId: string;
  summary: ReportSummary | null;
  onPackageBuilt: () => void;
}) {
  const [created, setCreated] = React.useState<EvidencePackage | null>(null);
  const [verification, setVerification] =
    React.useState<PackageVerification | null>(null);

  const create = useMutation({
    mutationFn: () => createReportPackage(caseId, reportId),
    onSuccess: (result) => {
      setCreated(result);
      setVerification(null);
      onPackageBuilt();
    },
  });

  const verify = useMutation({
    mutationFn: () => verifyReportPackage(caseId, reportId),
    onSuccess: setVerification,
  });

  const hasPackage = Boolean(created) || Boolean(summary?.has_package);
  const packageDigest =
    created?.package_digest ?? summary?.package_digest ?? null;
  const downloadUrl =
    created?.download_url ?? reportPackageDownloadUrl(caseId, reportId);

  return (
    <section
      aria-labelledby="report-export"
      className="space-y-3 rounded border border-border bg-surface-raised p-3"
    >
      <h3
        id="report-export"
        className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
      >
        Evidence package
      </h3>
      <p className="max-w-prose text-xs leading-relaxed text-muted-foreground">
        The package contains the saved report JSON, its PDF, the committed
        artifacts of this case and a manifest of every file. The API verifies
        the ZIP it stored; the offline verifier can check a copy without the
        API.
      </p>

      <Callout title="This package is unsigned" tone="warning">
        SHA-256 checks detect changes relative to the manifest, but they do not
        prove who produced the package or prove acquisition authenticity. Keep
        the package digest out of band if you need a chain-of-custody check.
      </Callout>

      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant={hasPackage ? "outline" : "default"}
          onClick={() => create.mutate()}
          disabled={create.isPending}
        >
          <Package className="h-4 w-4" aria-hidden="true" />
          {create.isPending
            ? "Building…"
            : hasPackage
              ? "Rebuild package"
              : "Build evidence package"}
        </Button>
        {hasPackage ? (
          <>
            <Button asChild size="sm" variant="outline">
              <a href={downloadUrl} download>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download ZIP
              </a>
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => verify.mutate()}
              disabled={verify.isPending}
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              {verify.isPending ? "Verifying…" : "Verify package"}
            </Button>
          </>
        ) : (
          <span className="text-2xs text-muted-foreground">
            No package has been built for this report.
          </span>
        )}
      </div>

      {packageDigest ? (
        <DetailList
          columns={1}
          items={[
            {
              term: "Package digest",
              value: <HashValue value={packageDigest} />,
            },
            ...(created
              ? [
                  {
                    term: "Files",
                    value: `${created.file_count} files, ${created.artifact_count} artifacts, ${formatBytes(created.size_bytes)}`,
                  },
                  { term: "Export id", value: created.export_id, mono: true },
                ]
              : []),
          ]}
        />
      ) : null}

      {create.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            create.error,
            "The evidence package was not built.",
          )}
          description="Nothing was exported. The report and the stored artifacts are unchanged."
        />
      ) : null}

      {verify.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            verify.error,
            "The package could not be verified.",
          )}
          description="This is not a verification result. Do not treat the package as verified."
        />
      ) : null}

      {verification ? (
        verification.verified ? (
          <Callout title="The stored package verified">
            Every file in the ZIP matched the manifest, and the manifest matched
            the saved report digest. This result describes the stored package,
            not the truth of the evidence.
          </Callout>
        ) : (
          <Callout title="The stored package did not verify" tone="critical">
            <p>
              Do not use this package as evidence until the failures below are
              understood and the package is rebuilt.
            </p>
            <ul className="mt-1 list-disc space-y-0.5 pl-4">
              {verification.failures.map((failure) => (
                <li key={failure}>{failure}</li>
              ))}
            </ul>
          </Callout>
        )
      ) : null}
    </section>
  );
}

const EXTERNAL_PROVIDERS = new Set(["openai", "openai-compatible", "external"]);

function BriefPanel({
  caseId,
  reportId,
}: {
  caseId: string;
  reportId: string;
}) {
  const ai = useAIStatus();
  const briefs = useBriefs(caseId, reportId, { limit: 50 });
  const [consent, setConsent] = React.useState(false);
  const [reference, setReference] = React.useState("");

  const externalProvider =
    ai.data && EXTERNAL_PROVIDERS.has(ai.data.provider.toLowerCase());
  const needsConsent = Boolean(
    ai.data?.external_provider_enabled && externalProvider,
  );

  const generate = useMutation({
    mutationFn: () =>
      generateBrief(caseId, reportId, {
        provider: ai.data?.provider ?? undefined,
        consent: needsConsent ? consent : false,
        consent_reference: needsConsent ? reference.trim() : null,
      }),
    onSuccess: () => {
      setConsent(false);
      setReference("");
      void briefs.refetch();
    },
  });

  return (
    <section
      aria-labelledby="report-brief"
      className="space-y-3 rounded border border-border bg-surface-raised p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3
          id="report-brief"
          className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
        >
          AI brief
        </h3>
        <Badge variant="provenanceInferred">Advisory</Badge>
      </div>

      {ai.isPending ? (
        <StatePanel kind="loading" title="Checking the AI capability…" />
      ) : ai.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            ai.error,
            "The AI capability could not be checked.",
          )}
          action={
            ai.error instanceof ApiError && ai.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void ai.refetch() }
              : undefined
          }
        />
      ) : ai.data.enabled ? (
        <div className="space-y-2">
          <p className="text-xs text-muted-foreground">
            Provider <span className="dt-mono">{ai.data.provider}</span>, model{" "}
            <span className="dt-mono">{ai.data.model}</span>. The model sees
            persisted finding metadata, not the artifact bytes or raw engine
            output.
          </p>
          {needsConsent ? (
            <Callout title="This provider is external" tone="warning">
              Generating a brief sends minimized finding metadata outside this
              deployment. Consent is recorded for this brief only.
              <label className="mt-2 flex items-start gap-2 text-foreground">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={consent}
                  onChange={(event) => setConsent(event.target.checked)}
                />
                <span>I consent to this transfer for this brief.</span>
              </label>
              <div className="mt-2 max-w-md">
                <Field
                  id="brief-consent-reference"
                  label="Consent reference"
                  description="Recorded in the audit trail with the brief."
                  required
                >
                  {(props) => (
                    <Input
                      {...props}
                      value={reference}
                      onChange={(event) => setReference(event.target.value)}
                      placeholder="Ticket or approval reference"
                    />
                  )}
                </Field>
              </div>
            </Callout>
          ) : (
            <p className="text-2xs text-muted-foreground">
              The configured provider is local. No external transfer is needed.
            </p>
          )}
          <Button
            size="sm"
            onClick={() => generate.mutate()}
            disabled={
              generate.isPending ||
              (needsConsent && (!consent || reference.trim().length === 0))
            }
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            {generate.isPending ? "Generating…" : "Generate brief"}
          </Button>
          {needsConsent && !consent ? (
            <p className="text-2xs text-muted-foreground">
              The button is disabled until consent is recorded.
            </p>
          ) : null}
        </div>
      ) : (
        <StatePanel
          kind="unavailable"
          title={ai.data.reason ?? "AI brief generation is unavailable."}
          description="The rest of the report remains fully usable. No brief is generated and no evidence leaves this deployment."
        />
      )}

      {ai.data?.limitations.length ? (
        <Callout title="What a brief is not">
          <ul className="list-disc space-y-0.5 pl-4">
            {ai.data.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </Callout>
      ) : null}

      {generate.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(generate.error, "The brief was not generated.")}
          description="No brief was saved. The report, its findings and its scores are unchanged."
        />
      ) : null}

      {briefs.isPending ? (
        <StatePanel kind="loading" title="Loading the saved briefs…" />
      ) : briefs.error ? (
        <StatePanel
          kind={
            briefs.error instanceof ApiError && briefs.error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={errorMessage(
            briefs.error,
            "The saved briefs could not be loaded.",
          )}
          action={
            briefs.error instanceof ApiError && briefs.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void briefs.refetch() }
              : undefined
          }
        />
      ) : briefs.data.items.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          No brief has been generated for this report.
        </p>
      ) : (
        <div className="space-y-3">
          {briefs.data.items.map((brief) => (
            <article
              key={brief.brief_id}
              aria-labelledby={`brief-${brief.brief_id}`}
              className="space-y-2 rounded border border-border bg-surface-muted p-3"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <h4
                  id={`brief-${brief.brief_id}`}
                  className="text-sm font-semibold"
                >
                  Brief
                </h4>
                <Badge variant="outline">{brief.status}</Badge>
                {brief.external_transfer ? (
                  <Badge variant="provenanceImported">External transfer</Badge>
                ) : (
                  <Badge variant="neutral">Local</Badge>
                )}
                {brief.consent_recorded ? (
                  <Badge variant="neutral">Consent recorded</Badge>
                ) : null}
              </div>
              <p className="text-xs text-muted-foreground">
                {brief.provider} · {brief.model} ·{" "}
                {formatDate(brief.created_at)} · by {brief.created_by}
              </p>
              <DetailList
                columns={1}
                items={[
                  {
                    term: "Brief id",
                    value: brief.brief_id,
                    mono: true,
                  },
                  {
                    term: "Prompt SHA-256",
                    value: <HashValue value={brief.prompt_sha256} />,
                  },
                  {
                    term: "Response SHA-256",
                    value: <HashValue value={brief.response_sha256} />,
                  },
                ]}
              />

              {brief.rejected_claims.length > 0 ? (
                <Callout
                  title={`${brief.rejected_claims.length} item(s) failed the citation check`}
                  tone="warning"
                >
                  <p className="text-2xs text-muted-foreground">
                    These are refusals, not weaker claims. The model text is
                    withheld from this view; it remains in the audit record and
                    is available only through an explicit disclosure request.
                  </p>
                  <ul className="mt-1 space-y-1">
                    {brief.rejected_claims.map((item, index) => (
                      <li key={`${item.kind}-${index}`}>
                        <span className="font-medium">{item.kind}</span>
                        {item.claimed_type
                          ? ` (${item.claimed_type})`
                          : null}: {item.reason}
                        {item.evidence_refs.length > 0 ? (
                          <span className="text-muted-foreground">
                            {" "}
                            — cited {item.evidence_refs.join(", ")}
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </Callout>
              ) : null}

              <div className="space-y-1">
                <h5 className="text-2xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Claims (structurally checked)
                </h5>
                <p className="text-2xs text-muted-foreground">
                  A resolved citation is not a fact-check: it means the cited
                  finding exists in this report and its classification is
                  compatible with the claim type.
                </p>
                {brief.claims.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    The brief contains no claims that passed the citation check.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {brief.claims.map((claim) => (
                      <li
                        key={claim.claim_id}
                        className="rounded border border-border bg-surface-raised px-2 py-1.5"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="neutral">{claim.claim_type}</Badge>
                          <Badge variant="outline">
                            {claim.support_state === "citation_resolved"
                              ? "citations resolved"
                              : claim.support_state}
                          </Badge>
                          {claim.confidence === null ? (
                            <span className="text-2xs text-muted-foreground">
                              confidence not reported
                            </span>
                          ) : (
                            <span className="text-2xs text-muted-foreground">
                              confidence {claim.confidence}
                            </span>
                          )}
                        </div>
                        <p className="mt-1 text-xs leading-relaxed">
                          {claim.text}
                        </p>
                        <p className="mt-1 text-2xs text-muted-foreground">
                          Cites:{" "}
                          {claim.evidence_refs.length > 0
                            ? claim.evidence_refs.join(", ")
                            : "no evidence reference"}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {brief.sections.length > 0 ? (
                <div className="space-y-1">
                  <h5 className="text-2xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Narrative
                  </h5>
                  {brief.sections.map((section) => (
                    <div key={section.section_id}>
                      <p className="text-xs font-medium">{section.title}</p>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {section.content}
                      </p>
                      <p className="text-2xs text-muted-foreground">
                        Cites:{" "}
                        {section.evidence_refs.length > 0
                          ? section.evidence_refs.join(", ")
                          : "no evidence reference"}
                      </p>
                    </div>
                  ))}
                </div>
              ) : null}

              {brief.limitations.length > 0 ? (
                <Callout title="Brief limitations">
                  <ul className="list-disc space-y-0.5 pl-4">
                    {brief.limitations.map((limitation) => (
                      <li key={limitation}>{limitation}</li>
                    ))}
                  </ul>
                </Callout>
              ) : null}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
