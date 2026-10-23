"use client";

import * as React from "react";
import Link from "next/link";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import { useScoreContributions } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";

/**
 * The score contributions.
 *
 * The list is the API's, and it is paginated. The API says whether the
 * page holds the whole contribution list; when it does not, the
 * interface says so instead of presenting a partial list as the whole
 * score.
 */
export function ScoreContributions({
  caseId,
  scoreId,
  analysisRunId,
}: {
  caseId: string;
  scoreId: string;
  analysisRunId: string | null;
}) {
  const [offset, setOffset] = React.useState(0);
  const limit = 25;
  const contributions = useScoreContributions(caseId, scoreId, {
    limit,
    offset,
  });

  if (contributions.isPending) {
    return <StatePanel kind="loading" title="Loading the contributions…" />;
  }
  if (contributions.error) {
    return (
      <StatePanel
        kind="error"
        title={
          contributions.error instanceof ApiError
            ? contributions.error.displayMessage
            : "The contributions could not be loaded."
        }
        action={
          contributions.error instanceof ApiError &&
          contributions.error.isWorthRetrying
            ? {
                label: "Try again",
                onClick: () => void contributions.refetch(),
              }
            : undefined
        }
      />
    );
  }

  const page = contributions.data;

  return (
    <div className="space-y-2">
      {page.truncated ? (
        <Callout tone="warning" title="This is not the whole list">
          The API reports more contributions than this page holds. The numbers
          below are a page of the score, not the score.
        </Callout>
      ) : null}

      <div className="rounded border border-border bg-surface-raised">
        <Table>
          <caption className="sr-only">
            The grouped findings that make up the triage priority, and what each
            one contributed.
          </caption>
          <TableHeader>
            <TableRow>
              <TableHead>Issue</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Engines</TableHead>
              <TableHead>Corroboration</TableHead>
              <TableHead>State</TableHead>
              <TableHead className="text-right">Amount</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {page.items.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className="px-3 py-6 text-center text-xs text-muted-foreground"
                >
                  The priority was computed from no contributing finding.
                </TableCell>
              </TableRow>
            ) : (
              page.items.map((contribution) => (
                <TableRow key={contribution.contribution_id}>
                  <TableCell>
                    <span className="dt-mono text-xs">
                      {contribution.issue_key}
                    </span>
                    <span className="mt-0.5 block text-2xs text-muted-foreground">
                      {contribution.rule_id}
                    </span>
                    <span className="mt-0.5 block text-2xs text-muted-foreground">
                      {contribution.explanation}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="text-xs">
                      {humanise(contribution.severity)}
                    </span>
                    <span className="mt-0.5 block text-2xs text-muted-foreground">
                      {contribution.severity_source}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="flex flex-wrap gap-1">
                      {contribution.engines.map((engine) => (
                        <span
                          key={engine}
                          className="rounded-sm border border-border bg-surface-muted px-1 text-2xs"
                        >
                          {engine}
                        </span>
                      ))}
                    </span>
                    <span className="mt-0.5 block text-2xs text-muted-foreground">
                      {humanise(contribution.evidence_strength)} evidence
                      {contribution.confidence !== null
                        ? `, confidence ${contribution.confidence.toFixed(2)}`
                        : ", confidence not reported"}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="text-2xs text-muted-foreground">
                      {contribution.corroboration_source}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="text-xs">
                      {humanise(contribution.state)}
                    </span>
                    {contribution.exclusion_reason ? (
                      <span className="mt-0.5 block text-2xs text-muted-foreground">
                        {contribution.exclusion_reason}
                      </span>
                    ) : null}
                  </TableCell>
                  <TableCell className="text-right text-xs tabular-nums">
                    {contribution.amount.toFixed(2)}
                    {contribution.applied_cap !== null ? (
                      <span className="mt-0.5 block text-2xs text-muted-foreground">
                        capped from {contribution.raw_amount.toFixed(2)}
                      </span>
                    ) : null}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <Pagination
        total={page.total}
        offset={offset}
        limit={limit}
        itemCount={page.items.length}
        onOffsetChange={setOffset}
        itemLabel="contributions"
      />

      {analysisRunId ? (
        <p className="text-xs">
          <Link
            href={`/cases/${encodeURIComponent(caseId)}/findings?job=${encodeURIComponent(
              analysisRunId,
            )}`}
            className="text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
          >
            See the findings this priority is made of
          </Link>
        </p>
      ) : null}
    </div>
  );
}

/**
 * The evidence digest of a graph node.
 *
 * It is the evidence location itself — the finding, the rule and the
 * artifact — so that a relationship can be followed back to the record
 * it came from.
 */
export function EvidenceDigest({
  observations,
}: {
  observations: {
    finding_id: string;
    engine: string;
    rule_id: string;
    artifact_sha256: string;
    original_value: string;
    evidence_identifier: string;
  }[];
}) {
  if (observations.length === 0) {
    return (
      <Callout title="No supporting observation">
        The API recorded this relationship without an observation behind it. The
        relationship exists; nothing is recorded that produced it.
      </Callout>
    );
  }
  return (
    <div className="space-y-2">
      {observations.map((observation, index) => (
        <div
          key={`${observation.evidence_identifier}-${index}`}
          className="rounded border border-code-border bg-code-bg p-2"
        >
          <DetailList
            columns={2}
            items={[
              { term: "Finding", value: observation.finding_id, mono: true },
              { term: "Engine", value: observation.engine, mono: true },
              { term: "Rule", value: observation.rule_id, mono: true },
              {
                term: "Artifact",
                value: (
                  <HashValue
                    value={observation.artifact_sha256}
                    label="SHA-256"
                  />
                ),
              },
              {
                term: "Evidence",
                value: observation.evidence_identifier,
                mono: true,
              },
            ]}
          />
          <p className="mt-2 text-2xs text-muted-foreground">
            The value that was observed:
          </p>
          <pre className="dt-evidence-panel mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-all">
            {observation.original_value}
          </pre>
        </div>
      ))}
    </div>
  );
}
