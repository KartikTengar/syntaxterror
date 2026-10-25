"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation } from "@tanstack/react-query";
import {
  BadgeCheck,
  FileCheck2,
  PackageCheck,
  ShieldCheck,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { HashValue } from "@/components/forensic/identifiers";
import { CaseScope } from "@/components/shell/case-scope";
import { useActiveCase } from "@/components/shell/active-case";
import { useArtifacts, useReports } from "@/lib/api/hooks";
import { verifyArtifact, verifyReportPackage } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/errors";
import type {
  Artifact,
  ArtifactVerification,
  PackageVerification,
  ReportSummary,
} from "@/lib/api/types";

/**
 * Verification.
 *
 * Every result on this screen comes from a server-side check the
 * analyst asked for. The browser never decides that bytes match a
 * digest, and a failed request is not rendered as a failed verification
 * — it is rendered as a request that did not answer.
 */
export default function VerificationPage() {
  const { activeId } = useActiveCase();

  return (
    <>
      <PageHeader
        title="Verification"
        description="Ask the API to re-read stored bytes and compare them with the digests it recorded. Nothing is verified until the check returns."
        actions={
          activeId ? (
            <Button asChild size="sm" variant="outline" className="gap-2">
              <Link href={`/cases/${encodeURIComponent(activeId)}/provenance`}>
                <FileCheck2 className="size-4" aria-hidden="true" />
                Open provenance
              </Link>
            </Button>
          ) : null
        }
      />
      <PageBody>
        <CaseScope note="Verification checks the stored records of the active case.">
          {(caseId) => <VerificationView key={caseId} caseId={caseId} />}
        </CaseScope>
      </PageBody>
    </>
  );
}

function VerificationView({ caseId }: { caseId: string }) {
  const artifacts = useArtifacts(caseId, { limit: 50 });
  const reports = useReports(caseId, { limit: 50 });
  const withPackages = (reports.data?.items ?? []).filter(
    (report) => report.has_package,
  );

  return (
    <div className="space-y-5">
      <Callout title="What a verification proves">
        A matching SHA-256 proves that the stored bytes are the bytes the
        manifest describes. It does not prove who produced them, when they were
        acquired, or that the evidence is true. A package that is not signed
        does not establish who exported it.
      </Callout>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
              Artifact integrity
            </CardTitle>
            {artifacts.data ? (
              <span className="text-xs text-muted-foreground">
                {artifacts.data.total} stored artifact
                {artifacts.data.total === 1 ? "" : "s"}
              </span>
            ) : null}
          </div>
          <p className="text-xs text-muted-foreground">
            The API re-reads the stored object and compares it with the digest
            recorded at acquisition.
          </p>
        </CardHeader>
        <CardContent className="p-0">
          {artifacts.isPending ? (
            <div className="p-6">
              <StatePanel kind="loading" title="Loading the artifacts…" />
            </div>
          ) : artifacts.error ? (
            <div className="p-6">
              <StatePanel
                kind={
                  artifacts.error instanceof ApiError &&
                  artifacts.error.isUnauthenticated
                    ? "unauthorized"
                    : "error"
                }
                title={
                  artifacts.error instanceof ApiError
                    ? artifacts.error.displayMessage
                    : "The artifacts could not be loaded."
                }
              />
            </div>
          ) : artifacts.data.items.length === 0 ? (
            <div className="p-6">
              <StatePanel
                kind="empty"
                title="No artifact has been acquired for this case."
                description="There is nothing to verify until an artifact has been stored."
              />
            </div>
          ) : (
            <ul className="divide-y divide-border">
              {artifacts.data.items.map((artifact) => (
                <ArtifactVerificationRow
                  key={artifact.id}
                  artifact={artifact}
                />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2">
              <PackageCheck
                className="size-4 text-primary"
                aria-hidden="true"
              />
              Evidence packages
            </CardTitle>
            {reports.data ? (
              <span className="text-xs text-muted-foreground">
                {withPackages.length} report
                {withPackages.length === 1 ? "" : "s"} with a stored package
              </span>
            ) : null}
          </div>
          <p className="text-xs text-muted-foreground">
            The API verifies the stored ZIP: every file is checked against the
            manifest, and the manifest against the saved report digest.
          </p>
        </CardHeader>
        <CardContent className="p-0">
          {reports.isPending ? (
            <div className="p-6">
              <StatePanel kind="loading" title="Loading the reports…" />
            </div>
          ) : reports.error ? (
            <div className="p-6">
              <StatePanel
                kind="error"
                title={
                  reports.error instanceof ApiError
                    ? reports.error.displayMessage
                    : "The saved reports could not be loaded."
                }
              />
            </div>
          ) : withPackages.length === 0 ? (
            <div className="p-6">
              <StatePanel
                kind="empty"
                title="No report has a stored evidence package."
                description="Build a package on the case's report screen, then return here to ask the API to verify it."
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
              {withPackages.map((report) => (
                <PackageVerificationRow
                  key={report.report_id}
                  caseId={caseId}
                  report={report}
                />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ArtifactVerificationRow({ artifact }: { artifact: Artifact }) {
  const verify = useMutation<ArtifactVerification>({
    mutationFn: () => verifyArtifact(artifact.id),
  });

  return (
    <li className="flex flex-wrap items-start gap-4 px-6 py-4">
      <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10">
        <ShieldCheck className="size-5 text-primary" aria-hidden="true" />
      </div>
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{artifact.original_filename}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">
          {formatBytes(artifact.size_bytes)} · acquired{" "}
          {formatDate(artifact.acquired_at)} by {artifact.acquired_by}
        </p>
        <div className="mt-1">
          <HashValue
            value={artifact.sha256}
            label="recorded SHA-256"
            className="text-xs"
          />
        </div>
        <VerificationResult
          pending={verify.isPending}
          error={verify.error}
          result={verify.data}
          kind="artifact"
        />
      </div>
      <Button
        size="sm"
        variant="outline"
        onClick={() => verify.mutate()}
        disabled={verify.isPending}
        className="gap-2"
      >
        <ShieldCheck className="size-3.5" aria-hidden="true" />
        {verify.isPending ? "Verifying…" : "Verify bytes"}
      </Button>
    </li>
  );
}

function PackageVerificationRow({
  caseId,
  report,
}: {
  caseId: string;
  report: ReportSummary;
}) {
  const verify = useMutation<PackageVerification>({
    mutationFn: () => verifyReportPackage(caseId, report.report_id),
  });

  return (
    <li className="flex flex-wrap items-start gap-4 px-6 py-4">
      <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10">
        <BadgeCheck className="size-5 text-primary" aria-hidden="true" />
      </div>
      <div className="min-w-0 flex-1">
        <p className="font-mono text-sm">{report.report_id}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">
          Package built{" "}
          {report.export_at
            ? formatDate(report.export_at)
            : "at an unrecorded time"}{" "}
          · report created {formatDate(report.created_at)}
        </p>
        {report.package_digest ? (
          <div className="mt-1">
            <HashValue
              value={report.package_digest}
              label="package digest"
              className="text-xs"
            />
          </div>
        ) : null}
        {verify.data ? (
          <div className="mt-2 space-y-1.5">
            <p
              className={
                verify.data.verified
                  ? "text-xs font-medium text-success"
                  : "text-xs font-medium text-destructive"
              }
            >
              {verify.data.verified
                ? "The stored package verified against its manifest."
                : "The stored package did not verify. Do not use it as evidence."}
            </p>
            <p className="text-2xs text-muted-foreground">
              {verify.data.file_count} files · {verify.data.artifact_count}{" "}
              artifacts · scope: {verify.data.integrity_scope}
            </p>
            <p className="text-2xs text-muted-foreground">
              {verify.data.signed
                ? verify.data.signature_verified
                  ? "The package is signed and the signature verified."
                  : "The package is signed, but the signature did not verify."
                : "The package is unsigned; its digest identifies the bytes but not the exporter."}
            </p>
            {verify.data.failures.length > 0 ? (
              <ul className="list-disc pl-4 text-2xs text-destructive">
                {verify.data.failures.map((failure) => (
                  <li key={failure}>{failure}</li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
        {verify.error ? (
          <p className="mt-2 text-xs text-destructive">
            {verify.error instanceof ApiError
              ? verify.error.displayMessage
              : "The verification request did not complete."}{" "}
            This is not a verification result.
          </p>
        ) : null}
      </div>
      <Button
        size="sm"
        variant="outline"
        onClick={() => verify.mutate()}
        disabled={verify.isPending}
        className="gap-2"
      >
        <ShieldCheck className="size-3.5" aria-hidden="true" />
        {verify.isPending ? "Verifying…" : "Verify package"}
      </Button>
    </li>
  );
}

function VerificationResult({
  pending,
  error,
  result,
  kind,
}: {
  pending: boolean;
  error: unknown;
  result: ArtifactVerification | undefined;
  kind: string;
}) {
  if (pending) {
    return (
      <p className="mt-2 text-xs text-muted-foreground">
        Asking the API to re-read the {kind}…
      </p>
    );
  }
  if (error) {
    return (
      <p className="mt-2 text-xs text-destructive">
        {error instanceof ApiError
          ? error.displayMessage
          : "The verification request did not complete."}{" "}
        This is not a verification result.
      </p>
    );
  }
  if (!result) {
    return (
      <p className="mt-2 text-xs text-muted-foreground">
        Not verified in this session.
      </p>
    );
  }
  return (
    <div className="mt-2 space-y-1">
      <p
        className={
          result.matches
            ? "text-xs font-medium text-success"
            : "text-xs font-medium text-destructive"
        }
      >
        {result.matches
          ? "The stored bytes match the recorded digest."
          : "The stored bytes do not match the recorded digest."}
      </p>
      <p className="text-2xs text-muted-foreground">{result.detail}</p>
      <HashValue
        value={result.sha256}
        label="recomputed SHA-256"
        className="text-2xs"
      />
    </div>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 16) + "Z";
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return "unrecorded";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
