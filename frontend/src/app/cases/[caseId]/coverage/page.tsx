"use client";

import * as React from "react";
import Link from "next/link";

import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Button } from "@/components/ui/button";
import {
  AnalysisSurfaceView,
  CoverageMatrix,
} from "@/components/forensic/analysis-surface";
import { ScoreContributions } from "@/components/forensic/score-contributions";
import {
  useAnalysisSurface,
  useJobs,
  useScoreContributions,
  useComputeAnalysisSurface,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";

/**
 * The coverage page.
 *
 * Coverage is the honest answer to "what did the analysis actually
 * look at?". A module that did not complete is a gap, and it is shown
 * as a gap: the interface never turns an absent engine into a clean
 * result, and it never turns an uncomputed coverage into a percentage.
 */
export default function CoveragePage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const surface = useAnalysisSurface(caseId);
  const jobs = useJobs({ case_id: caseId, limit: 10 });
  const computeSurface = useComputeAnalysisSurface(caseId);

  const latestJob = jobs.data?.items[0] ?? null;
  const scoreId = surface.data?.triage_score?.id ?? null;

  const handleCompute = async () => {
    if (!latestJob?.id) return;
    await computeSurface.mutateAsync(latestJob.id);
    surface.refetch();
  };

  return (
    <PageBody>
      <section aria-labelledby="coverage-heading" className="space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <SectionHeading id="coverage-heading">
            Analysis surface
          </SectionHeading>
          {latestJob &&
            !surface.data?.triage_score &&
            !computeSurface.isPending && (
              <Button
                onClick={handleCompute}
                disabled={computeSurface.isPending}
                size="sm"
              >
                {computeSurface.isPending
                  ? "Computing…"
                  : "Compute analysis surface"}
              </Button>
            )}
        </div>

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
      </section>

      {surface.data?.coverage ? (
        <section aria-labelledby="coverage-matrix" className="space-y-2">
          <SectionHeading id="coverage-matrix">
            The coverage matrix
          </SectionHeading>
          <CoverageMatrix coverage={surface.data.coverage} />
          {surface.data.coverage.limitations ? (
            <Callout title="Limitations">
              {surface.data.coverage.limitations}
            </Callout>
          ) : null}
          {surface.data.coverage.gaps.length > 0 ? (
            <Callout tone="warning" title="Gaps">
              <ul className="list-disc space-y-0.5 pl-4">
                {surface.data.coverage.gaps.map((gap, index) => (
                  <li key={index}>
                    {String(gap["module"] ?? "module")}:{" "}
                    {String(gap["state"] ?? "")}
                    {gap["reason"] ? ` — ${String(gap["reason"])}` : ""}
                  </li>
                ))}
              </ul>
            </Callout>
          ) : null}
        </section>
      ) : null}

      {scoreId ? (
        <section aria-labelledby="contributions" className="space-y-2">
          <SectionHeading id="contributions">
            What the triage priority is made of
          </SectionHeading>
          <ScoreContributions
            caseId={caseId}
            scoreId={scoreId}
            analysisRunId={latestJob?.id ?? null}
          />
        </section>
      ) : null}

      <p className="text-xs text-muted-foreground">
        <Link
          href={`/cases/${encodeURIComponent(caseId)}/analysis`}
          className="text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
        >
          Back to the analysis runs
        </Link>
      </p>
    </PageBody>
  );
}
