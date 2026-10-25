"use client";

import * as React from "react";
import Link from "next/link";

import { Badge } from "@/components/ui/badge";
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
import { HashValue } from "@/components/forensic/identifiers";
import { ProvenanceBadge } from "@/components/forensic/status-badge";
import { useTimeline } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";
import { humanise } from "@/lib/api/vocabulary";

/**
 * The dynamic timeline.
 *
 * The origin of every event is shown, and it is shown as the API
 * recorded it: an imported trace, a synthetic trace, a replayed trace
 * and a live capture are four different things. Phase 08's live
 * capture is not verified in this release, so the interface does not
 * offer a "live" badge for anything — there is no live session to
 * offer one for.
 */
export default function TracesPage({ params }: { params: { caseId: string } }) {
  const caseId = useCaseId(params);
  const timeline = useTimeline(caseId);

  if (timeline.isPending) {
    return (
      <PageBody>
        <StatePanel kind="loading" title="Loading the timeline…" />
      </PageBody>
    );
  }

  if (timeline.error) {
    return (
      <PageBody>
        <StatePanel
          kind={
            timeline.error instanceof ApiError &&
            timeline.error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={
            timeline.error instanceof ApiError
              ? timeline.error.displayMessage
              : "The timeline could not be loaded."
          }
          action={
            timeline.error instanceof ApiError && timeline.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void timeline.refetch() }
              : undefined
          }
        />
      </PageBody>
    );
  }

  const data = timeline.data;
  const origins = [...new Set(data.entries.map((entry) => entry.origin))];

  return (
    <PageBody>
      <section aria-labelledby="timeline-header" className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <SectionHeading id="timeline-header">The timeline</SectionHeading>
        </div>
        <div className="rounded border border-border bg-surface-raised p-3">
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span>Ordered by {data.ordering_rule}</span>
            <span>·</span>
            <span>{data.entries.length} events</span>
            {origins.length > 0 ? (
              <>
                <span>·</span>
                <span className="flex items-center gap-1">
                  {origins.map((origin) => (
                    <ProvenanceBadge
                      key={origin}
                      provenance={origin}
                      label={humanise(origin)}
                    />
                  ))}
                </span>
              </>
            ) : null}
          </div>
          {data.limitations.length > 0 ? (
            <Callout className="mt-2" title="Limitations of this timeline">
              <ul className="list-disc space-y-0.5 pl-4">
                {data.limitations.map((limitation) => (
                  <li key={limitation}>{limitation}</li>
                ))}
              </ul>
            </Callout>
          ) : null}
          {Object.keys(data.coverage).length > 0 ? (
            <Callout className="mt-2" title="What the capture covers">
              <pre className="dt-mono whitespace-pre-wrap break-all text-2xs">
                {JSON.stringify(data.coverage, null, 2)}
              </pre>
            </Callout>
          ) : null}
        </div>

        {data.entries.length === 0 ? (
          <StatePanel
            kind="empty"
            title="The timeline holds no event."
            description="No dynamic trace has been imported or captured for this case. That is not a statement about the application's behaviour at runtime."
          />
        ) : (
          <div className="rounded border border-border bg-surface-raised">
            <Table>
              <caption className="sr-only">
                The dynamic events of the case, in the order the API returned
                them.
              </caption>
              <TableHeader>
                <TableRow>
                  <TableHead>Event</TableHead>
                  <TableHead>Origin</TableHead>
                  <TableHead>Time</TableHead>
                  <TableHead>Order</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Limitations</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.entries.map((entry) => (
                  <TableRow key={entry.entry_id}>
                    <TableCell>
                      <span className="dt-mono text-xs">
                        {entry.event_type}
                      </span>
                      {entry.event_id ? (
                        <span className="mt-0.5 block text-2xs text-muted-foreground">
                          {entry.event_id}
                        </span>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <ProvenanceBadge
                        provenance={entry.origin}
                        label={humanise(entry.origin)}
                      />
                      <span className="mt-0.5 block text-2xs text-muted-foreground">
                        {humanise(entry.classification)}
                      </span>
                    </TableCell>
                    <TableCell>
                      {entry.timestamp ? (
                        <>
                          <span className="dt-mono text-2xs">
                            {entry.timestamp}
                          </span>
                          <span className="mt-0.5 block text-2xs text-muted-foreground">
                            {humanise(entry.timestamp_basis)} ·{" "}
                            {humanise(entry.time_quality)}
                          </span>
                        </>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          No timestamp recorded
                        </span>
                      )}
                    </TableCell>
                    <TableCell>
                      {entry.sequence_number !== null ? (
                        <span className="text-xs tabular-nums">
                          {entry.sequence_number}
                        </span>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          Not sequenced
                        </span>
                      )}
                    </TableCell>
                    <TableCell>
                      {entry.package_name ? (
                        <span className="dt-mono text-2xs">
                          {entry.package_name}
                        </span>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          Not recorded
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-2xs text-muted-foreground">
                      {entry.limitations.length > 0 ? (
                        <ul className="list-disc pl-4">
                          {entry.limitations.map((limitation) => (
                            <li key={limitation}>{limitation}</li>
                          ))}
                        </ul>
                      ) : (
                        <span>None recorded</span>
                      )}
                      {entry.source_artifact_sha256 ? (
                        <div className="mt-1">
                          <HashValue
                            value={entry.source_artifact_sha256}
                            label="source artifact SHA-256"
                          />
                        </div>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      <Callout title="What a runtime event is">
        A URL that was extracted from the APK is a static string, not a runtime
        network event. Only an event the API records in this timeline is shown
        here, and each one keeps the label of the collector it came from.
      </Callout>

      <p className="text-xs text-muted-foreground">
        <Badge variant="neutral">
          Live capture is not verified in this release
        </Badge>{" "}
        <Link
          href={`/cases/${encodeURIComponent(caseId)}/provenance`}
          className="text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
        >
          See the provenance of this case
        </Link>
      </p>
    </PageBody>
  );
}
