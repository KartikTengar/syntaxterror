"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUpRight, GitBranch, Network, RefreshCw } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import { CaseScope } from "@/components/shell/case-scope";
import { useBuildGraph, useGraph } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";

/**
 * The evidence graph.
 *
 * The graph is built from persisted findings by an explicit server-side
 * action. This screen shows whether a snapshot exists, what it counted,
 * and the relationships it recorded. It never draws a relationship that
 * the API did not return, and it says that an edge is a lead rather than
 * a conclusion.
 */
export default function EvidencePage() {
  return (
    <>
      <PageHeader
        title="Evidence graph"
        description="Relationships across the verified records of the active case: shared indicators, certificates and artifacts, with the observations behind each edge."
      />
      <PageBody>
        <CaseScope note="The graph is read from the active case.">
          {(caseId) => <EvidenceGraphView key={caseId} caseId={caseId} />}
        </CaseScope>
      </PageBody>
    </>
  );
}

function EvidenceGraphView({ caseId }: { caseId: string }) {
  const graph = useGraph(caseId);
  const build = useBuildGraph(caseId);

  const nodeTypes = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const node of graph.data?.nodes.items ?? []) {
      counts.set(node.node_type, (counts.get(node.node_type) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [graph.data]);

  return (
    <div className="space-y-5">
      <div className="grid gap-5 2xl:grid-cols-[minmax(0,1fr)_320px]">
        <Card className="min-w-0">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <CardTitle className="flex items-center gap-2">
                <Network className="size-4 text-primary" aria-hidden="true" />
                Graph snapshot
              </CardTitle>
              <Button
                size="sm"
                variant={graph.data?.snapshot ? "outline" : "default"}
                onClick={() => build.mutate()}
                disabled={build.isPending}
                className="gap-2"
              >
                <RefreshCw
                  className={build.isPending ? "size-4 animate-spin" : "size-4"}
                  aria-hidden="true"
                />
                {build.isPending
                  ? "Building…"
                  : graph.data?.snapshot
                    ? "Rebuild graph"
                    : "Build graph"}
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              Building reads the persisted findings of the case and writes a
              graph snapshot. It is a server-side action and it does not re-run
              the engines.
            </p>
          </CardHeader>
          <CardContent className="space-y-4">
            {graph.isPending ? (
              <StatePanel kind="loading" title="Loading the graph…" />
            ) : graph.error ? (
              <StatePanel
                kind={
                  graph.error instanceof ApiError &&
                  graph.error.isUnauthenticated
                    ? "unauthorized"
                    : "error"
                }
                title={
                  graph.error instanceof ApiError
                    ? graph.error.displayMessage
                    : "The graph could not be loaded."
                }
                action={
                  graph.error instanceof ApiError && graph.error.isWorthRetrying
                    ? {
                        label: "Try again",
                        onClick: () => void graph.refetch(),
                      }
                    : undefined
                }
              />
            ) : !graph.data.snapshot ? (
              <StatePanel
                kind="empty"
                title="No graph has been built for this case."
                description="A graph needs persisted findings. Run an analysis, then build the graph from the records it left behind."
              >
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => build.mutate()}
                  disabled={build.isPending}
                >
                  Build the graph
                </Button>
              </StatePanel>
            ) : (
              <>
                <div className="grid gap-4 sm:grid-cols-3">
                  <GraphMetric
                    label="Nodes"
                    value={graph.data.snapshot.node_count}
                    source="graph snapshot"
                  />
                  <GraphMetric
                    label="Relationships"
                    value={graph.data.snapshot.edge_count}
                    source="graph snapshot"
                  />
                  <GraphMetric
                    label="Showings on this page"
                    value={graph.data.nodes.items.length}
                    source="first page of the API's node listing"
                  />
                </div>

                <DetailList
                  items={[
                    {
                      term: "Snapshot id",
                      value: graph.data.snapshot.id,
                      mono: true,
                    },
                    {
                      term: "Schema version",
                      value: graph.data.snapshot.graph_schema_version,
                    },
                    {
                      term: "Normalizer version",
                      value: graph.data.normalizer_version,
                    },
                    {
                      term: "Input digest",
                      value: (
                        <HashValue value={graph.data.snapshot.input_digest} />
                      ),
                    },
                    {
                      term: "Policy digest",
                      value: (
                        <HashValue value={graph.data.snapshot.policy_digest} />
                      ),
                    },
                  ]}
                />

                {graph.data.snapshot.warnings.length > 0 ? (
                  <Callout title="Snapshot warnings" tone="warning">
                    <ul className="list-disc space-y-0.5 pl-4">
                      {graph.data.snapshot.warnings.map((warning) => (
                        <li key={warning}>{warning}</li>
                      ))}
                    </ul>
                  </Callout>
                ) : null}

                <section aria-labelledby="node-types" className="space-y-2">
                  <h3
                    id="node-types"
                    className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
                  >
                    Node types on the first page
                  </h3>
                  {nodeTypes.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      The snapshot reports no nodes.
                    </p>
                  ) : (
                    <ul className="flex flex-wrap gap-1.5">
                      {nodeTypes.map(([type, count]) => (
                        <li key={type}>
                          <Badge variant="neutral">
                            {humanise(type)} · {count}
                          </Badge>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section aria-labelledby="relationships" className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3
                      id="relationships"
                      className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
                    >
                      Relationships
                    </h3>
                    <Button asChild size="sm" variant="ghost">
                      <Link href={`/cases/${encodeURIComponent(caseId)}/graph`}>
                        Open the graph explorer
                        <ArrowUpRight className="size-4" aria-hidden="true" />
                      </Link>
                    </Button>
                  </div>
                  {graph.data.edges.items.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      The snapshot records no edges.
                    </p>
                  ) : (
                    <ul className="divide-y divide-border rounded-xl border border-border">
                      {graph.data.edges.items.slice(0, 8).map((edge) => (
                        <li
                          key={edge.id}
                          className="flex flex-wrap items-center gap-2 px-4 py-3"
                        >
                          <GitBranch
                            className="size-4 shrink-0 text-primary"
                            aria-hidden="true"
                          />
                          <div className="min-w-0 flex-1">
                            <p className="text-sm font-medium">
                              {humanise(edge.edge_type)}
                            </p>
                            <p className="truncate font-mono text-xs text-muted-foreground">
                              {edge.source_node_key} → {edge.target_node_key}
                            </p>
                          </div>
                          <Badge variant="outline">
                            {humanise(edge.match_method)}
                          </Badge>
                          <Button asChild size="sm" variant="ghost">
                            <Link
                              href={`/cases/${encodeURIComponent(caseId)}/graph?edge=${encodeURIComponent(edge.id)}`}
                            >
                              Evidence
                              <ArrowUpRight
                                className="size-4"
                                aria-hidden="true"
                              />
                            </Link>
                          </Button>
                        </li>
                      ))}
                    </ul>
                  )}
                  {graph.data.edges.total > 8 ? (
                    <p className="text-2xs text-muted-foreground">
                      Showing 8 of {graph.data.edges.total} relationships. The
                      case graph explorer pages through the rest.
                    </p>
                  ) : null}
                </section>
              </>
            )}

            {build.error ? (
              <StatePanel
                kind="error"
                title={
                  build.error instanceof ApiError
                    ? build.error.displayMessage
                    : "The graph was not built."
                }
                description="No snapshot was written. The persisted findings are unchanged."
              />
            ) : null}
          </CardContent>
        </Card>

        <Callout title="A relationship is a lead, not a conclusion">
          <p>
            An edge records that two records share an indicator and how the API
            matched them. It does not establish that the same actor or campaign
            produced both, and it does not change any finding.
          </p>
          <p className="mt-2">
            The graph explorer shows the observations, the method and the
            caveats for each edge.
          </p>
        </Callout>
      </div>
    </div>
  );
}

function GraphMetric({
  label,
  value,
  source,
}: {
  label: string;
  value: number;
  source: string;
}) {
  return (
    <div className="rounded-xl border border-border bg-muted/30 px-4 py-3">
      <p className="text-xs uppercase tracking-wide text-muted-foreground">
        {label}
      </p>
      <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
      <p className="mt-1 text-2xs leading-snug text-muted-foreground">
        {source}
      </p>
    </div>
  );
}
