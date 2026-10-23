"use client";

import * as React from "react";
import Link from "next/link";

import { Badge } from "@/components/ui/badge";
import { Callout, StatePanel } from "@/components/forensic/state-panel";
import { MetricTile } from "@/components/forensic/identifiers";
import type {
  AnalysisSurface,
  Coverage,
  CoverageModule,
  Opacity,
  TriageScore,
} from "@/lib/api/types";
import { OutcomeBadge } from "@/components/forensic/status-badge";

/**
 * The three outputs of the analysis surface.
 *
 * They are three *different* questions and the interface keeps them
 * apart:
 *
 * * the **triage priority** ranks the evidence that was observed;
 * * the **opacity** says how much could not be seen;
 * * the **coverage** says which parts of the artifact were inspected.
 *
 * They are never summed, they are never substituted for one another,
 * and none of them is a probability. Each one travels with the
 * sentence the backend wrote about it, and the interface shows that
 * sentence next to the number.
 */
export function AnalysisSurfaceView({
  surface,
  caseId,
}: {
  surface: AnalysisSurface;
  caseId: string;
}) {
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <TriagePriorityPanel score={surface.triage_score} caseId={caseId} />
      <OpacityPanel opacity={surface.opacity} />
      <CoverageSummary coverage={surface.coverage} />
    </div>
  );
}

/**
 * The triage priority.
 *
 * The number is a bounded operational ranking, and it is rendered with
 * the band and the interpretation that explain it. A priority of zero
 * would mean "nothing was scored"; the interface never shows a zero
 * for a priority that was not computed.
 */
export function TriagePriorityPanel({
  score,
  caseId,
}: {
  score: TriageScore | null;
  caseId: string;
}) {
  if (!score) {
    return (
      <div className="rounded border border-border bg-surface-raised p-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Triage priority
        </h3>
        <div className="mt-2">
          <StatePanel
            kind="unavailable"
            title="Not computed"
            description="No triage priority has been computed for this case. That is not a priority of zero: it is the absence of one."
          />
        </div>
      </div>
    );
  }

  return (
    <div className="rounded border border-border bg-surface-raised p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Triage priority
        </h3>
        <Badge variant="accent">{score.band}</Badge>
      </div>
      <p className="mt-2 text-3xl font-semibold tabular-nums text-foreground">
        {score.score.toFixed(1)}
        <span className="ml-1 text-xs font-normal text-muted-foreground">
          / 100
        </span>
      </p>
      <p className="mt-1 text-xs font-medium text-foreground">
        {score.band_meaning}
      </p>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
        {score.interpretation}
      </p>
      <dl className="mt-3 space-y-1 border-t border-line-subtle pt-2 text-xs">
        <Row term="Policy">
          {score.policy_name} {score.policy_version}
        </Row>
        <Row term="Contributions">
          {score.included_count} of {score.contribution_count} included
          {score.capped_count ? `, ${score.capped_count} capped` : ""}
          {score.suppressed_count
            ? `, ${score.suppressed_count} suppressed`
            : ""}
          {score.not_scored_count
            ? `, ${score.not_scored_count} not scored`
            : ""}
        </Row>
        {score.truncated_group_count ? (
          <Row term="Truncated groups">
            {score.truncated_group_count} — the contribution list is not the
            whole score
          </Row>
        ) : null}
      </dl>
      {score.limitations ? (
        <Callout className="mt-2" title="Limitations">
          {score.limitations}
        </Callout>
      ) : null}
      {score.warnings.length > 0 ? (
        <Callout className="mt-2" tone="warning" title="Warnings">
          <ul className="list-disc space-y-0.5 pl-4">
            {score.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </Callout>
      ) : null}
      <p className="mt-2">
        <Link
          href={`/cases/${encodeURIComponent(caseId)}/coverage`}
          className="text-xs text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
        >
          What the priority is made of
        </Link>
      </p>
    </div>
  );
}

/**
 * The opacity.
 *
 * It answers "how much could not be seen". The two components are
 * separate, because "the artifact concealed it" and "the analysis
 * could not look" are different facts and only one of them is a
 * property of the artifact.
 */
export function OpacityPanel({ opacity }: { opacity: Opacity | null }) {
  if (!opacity) {
    return (
      <div className="rounded border border-border bg-surface-raised p-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Analysis opacity
        </h3>
        <div className="mt-2">
          <StatePanel
            kind="unavailable"
            title="Not computed"
            description="No opacity has been measured for this case. It is not a score of zero: the measurement has not been made."
          />
        </div>
      </div>
    );
  }

  return (
    <div className="rounded border border-border bg-surface-raised p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Analysis opacity
        </h3>
        <Badge variant="neutral">{opacity.state}</Badge>
      </div>
      <p className="mt-2 text-3xl font-semibold tabular-nums text-foreground">
        {opacity.score.toFixed(1)}
        <span className="ml-1 text-xs font-normal text-muted-foreground">
          / 100
        </span>
      </p>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
        {opacity.interpretation}
      </p>
      <dl className="mt-3 space-y-1 border-t border-line-subtle pt-2 text-xs">
        <Row term="Concealment">
          {opacity.concealment_score.toFixed(1)} — the artifact actively hid
          things
        </Row>
        <Row term="Limits">
          {opacity.limit_score.toFixed(1)} — the analysis could not look
        </Row>
      </dl>
      {Object.keys(opacity.dimension_scores).length > 0 ? (
        <ul className="mt-2 flex flex-wrap gap-1">
          {Object.entries(opacity.dimension_scores).map(
            ([dimension, value]) => (
              <li key={dimension}>
                <Badge variant="neutral" title={`${dimension}: ${value}`}>
                  {dimension}: {value.toFixed(1)}
                </Badge>
              </li>
            ),
          )}
        </ul>
      ) : null}
      {opacity.limitations ? (
        <Callout className="mt-2" title="Limitations">
          {opacity.limitations}
        </Callout>
      ) : null}
    </div>
  );
}

/** The coverage, in short. */
export function CoverageSummary({ coverage }: { coverage: Coverage | null }) {
  if (!coverage) {
    return (
      <div className="rounded border border-border bg-surface-raised p-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Analysis coverage
        </h3>
        <div className="mt-2">
          <StatePanel
            kind="unavailable"
            title="Not calculated"
            description="No coverage has been calculated for this case. Coverage describes the analysis, not the application."
          />
        </div>
      </div>
    );
  }

  return (
    <div className="rounded border border-border bg-surface-raised p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Analysis coverage
        </h3>
        <Badge variant="neutral">{coverage.state}</Badge>
      </div>
      <p className="mt-2 text-3xl font-semibold tabular-nums text-foreground">
        {coverage.completed_module_percent.toFixed(0)}
        <span className="ml-1 text-xs font-normal text-muted-foreground">
          % of the intended modules completed
        </span>
      </p>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
        {coverage.interpretation}
      </p>
      <div className="mt-3 grid grid-cols-2 gap-2">
        <MetricTile
          label="Succeeded"
          value={coverage.succeeded_count}
          source={`of ${coverage.intended_module_count} intended modules`}
        />
        <MetricTile
          label="Failed or partial"
          value={coverage.failed_count + coverage.partial_count}
          tone={
            coverage.failed_count + coverage.partial_count
              ? "warning"
              : "neutral"
          }
          source="modules that did not complete"
        />
      </div>
      {coverage.not_integrated_engines.length > 0 ? (
        <Callout className="mt-2" title="Never integrated">
          {coverage.not_integrated_engines.join(", ")} — planned but not part of
          this release. Their absence is not a result about the artifact.
        </Callout>
      ) : null}
    </div>
  );
}

/** The coverage matrix, one row per module. */
export function CoverageMatrix({ coverage }: { coverage: Coverage }) {
  return (
    <div className="overflow-x-auto rounded border border-border bg-surface-raised scrollbar-thin">
      <table className="dt-table">
        <caption className="sr-only">
          The coverage matrix: which module was intended, and what each one did.
        </caption>
        <thead>
          <tr>
            <th scope="col">Module</th>
            <th scope="col">State</th>
            <th scope="col">Outcome</th>
            <th scope="col" className="text-right">
              Findings
            </th>
            <th scope="col">Explanation</th>
          </tr>
        </thead>
        <tbody>
          {coverage.modules.map((module) => (
            <CoverageRow key={module.module} module={module} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CoverageRow({ module }: { module: CoverageModule }) {
  return (
    <tr>
      <th scope="row" className="px-3 py-1.5 text-left align-middle">
        <span className="dt-mono text-xs">{module.module}</span>
        {module.engine_version ? (
          <span className="ml-1 text-2xs text-muted-foreground">
            {module.engine_version}
          </span>
        ) : null}
      </th>
      <td className="px-3 py-1.5">
        <Badge variant="neutral">{module.state}</Badge>
      </td>
      <td className="px-3 py-1.5">
        <OutcomeBadge outcome={module.outcome} />
      </td>
      <td className="px-3 py-1.5 text-right tabular-nums text-xs">
        {module.findings_count}
      </td>
      <td className="px-3 py-1.5 text-xs text-muted-foreground">
        {module.explanation}
        {module.skipped_reasons.length > 0 ? (
          <ul className="mt-0.5 list-disc pl-4 text-2xs">
            {module.skipped_reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        ) : null}
        {module.errors.length > 0 ? (
          <ul className="mt-0.5 list-disc pl-4 text-2xs text-destructive">
            {module.errors.map((error) => (
              <li key={error}>{error}</li>
            ))}
          </ul>
        ) : null}
      </td>
    </tr>
  );
}

function Row({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-2">
      <dt className="w-28 shrink-0 text-muted-foreground">{term}</dt>
      <dd className="min-w-0 flex-1 text-foreground">{children}</dd>
    </div>
  );
}
