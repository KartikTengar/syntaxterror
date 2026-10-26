"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { GitBranch, Network, Box, Table } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Table as TableComponent,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import { EvidenceDigest } from "@/components/forensic/score-contributions";
import { useEdgeEvidence, useGraph, useBuildGraph } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";
import dynamic from "next/dynamic";

// Keep the WebGL renderer out of the initial graph route bundle. The table is
// the primary interface; a renderer failure must not blank the whole page.
const Graph3D = dynamic(
  () =>
    import("@/components/forensic/Graph3D").then((module) => module.Graph3D),
  {
    ssr: false,
    loading: () => (
      <StatePanel kind="loading" title="Loading the 3D evidence graph…" />
    ),
  },
);

/**
 * The evidence graph.
 *
 * The graph is a table of relationships and a panel that explains the
 * selected one. A drawn network would be prettier and less useful: the
 * analyst needs the *type* of the relationship, the *method* that
 * matched it, the observations behind it, and the caveats that say what
 * it does not establish — and all of that is text.
 *
 * The table is the accessible alternative to the drawing, and it is the
 * primary interface: nothing here needs a mouse.
 */
export default function GraphPage({ params }: { params: { caseId: string } }) {
  const caseId = useCaseId(params);

  return (
    <React.Suspense
      fallback={
        <PageBody>
          <StatePanel kind="loading" title="Loading the evidence graph…" />
        </PageBody>
      }
    >
      <GraphView caseId={caseId} />
    </React.Suspense>
  );
}

class Graph3DErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { failed: boolean }
> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override componentDidCatch(error: Error) {
    // Keep renderer errors local to this optional view; the text graph remains
    // usable and no case evidence is added to the diagnostic message.
    console.error(
      "3D evidence graph renderer failed to initialize",
      error.name,
    );
  }

  override render() {
    if (this.state.failed) {
      return (
        <StatePanel
          kind="unavailable"
          title="The 3D graph could not start."
          description="The evidence graph data is still available in the Table view. This renderer error did not change or remove any case evidence."
        />
      );
    }
    return this.props.children;
  }
}

function GraphView({ caseId }: { caseId: string }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [offset, setOffset] = React.useState(0);
  const [edgeType, setEdgeType] = React.useState("all");
  const [activeTab, setActiveTab] = React.useState<string>("table");
  const limit = 50;

  const graph = useGraph(caseId);
  const buildGraph = useBuildGraph(caseId);
  const selectedEdgeId = searchParams.get("edge");

  const edgeTypes = React.useMemo(() => {
    const types = new Set<string>();
    for (const edge of graph.data?.edges.items ?? []) {
      types.add(edge.edge_type);
    }
    return [...types].sort();
  }, [graph.data]);

  const selectEdge = (edgeId: string | null) => {
    const next = new URLSearchParams(searchParams.toString());
    if (edgeId) next.set("edge", edgeId);
    else next.delete("edge");
    router.replace(
      `/cases/${encodeURIComponent(caseId)}/graph?${next.toString()}`,
    );
  };

  const handleBuild = async () => {
    await buildGraph.mutateAsync();
    graph.refetch();
  };

  if (graph.isPending) {
    return (
      <PageBody>
        <StatePanel kind="loading" title="Loading the evidence graph…" />
      </PageBody>
    );
  }

  if (graph.error) {
    return (
      <PageBody>
        <StatePanel
          kind={
            graph.error instanceof ApiError && graph.error.isUnauthenticated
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
              ? { label: "Try again", onClick: () => void graph.refetch() }
              : undefined
          }
        />
      </PageBody>
    );
  }

  const snapshot = graph.data.snapshot;
  const edges = graph.data.edges.items.filter(
    (edge) => edgeType === "all" || edge.edge_type === edgeType,
  );

  return (
    <PageBody>
      <section aria-labelledby="graph-heading" className="space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <SectionHeading id="graph-heading">Evidence graph</SectionHeading>
          {!snapshot && !buildGraph.isPending && !graph.isPending && (
            <Button
              onClick={handleBuild}
              disabled={buildGraph.isPending}
              size="sm"
            >
              {buildGraph.isPending ? "Building…" : "Build graph"}
            </Button>
          )}
        </div>

        {snapshot ? (
          <div className="rounded border border-border bg-surface-raised p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Network
                className="h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <h2 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                The graph snapshot
              </h2>
              <Badge variant="neutral">
                schema {snapshot.graph_schema_version}
              </Badge>
              <Badge variant="neutral">
                normalizer {snapshot.indicator_normalizer_version}
              </Badge>
            </div>
            <DetailList
              className="mt-2"
              items={[
                { term: "Nodes", value: snapshot.node_count },
                { term: "Edges", value: snapshot.edge_count },
                {
                  term: "Input digest",
                  value: (
                    <HashValue
                      value={snapshot.input_digest}
                      label="input digest"
                    />
                  ),
                },
                {
                  term: "Policy digest",
                  value: (
                    <HashValue
                      value={snapshot.policy_digest}
                      label="policy digest"
                    />
                  ),
                },
              ]}
            />
            {snapshot.warnings.length > 0 ? (
              <Callout
                className="mt-2"
                tone="warning"
                title="Warnings from the builder"
              >
                <ul className="list-disc space-y-0.5 pl-4">
                  {snapshot.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </Callout>
            ) : null}
          </div>
        ) : (
          <StatePanel
            kind="unavailable"
            title="No graph has been built for this case."
            description="The graph is built from the findings of the case's analyses. There is none yet."
          />
        )}

        <Tabs value={activeTab} onValueChange={setActiveTab} className="mt-4">
          <TabsList className="grid w-full grid-cols-2">
            <TabsTrigger value="table">
              <Table className="mr-2 h-4 w-4" />
              Table View
            </TabsTrigger>
            <TabsTrigger value="3d">
              <Box className="mr-2 h-4 w-4" />
              3D View
            </TabsTrigger>
          </TabsList>

          <TabsContent value="table">
            {graph.data.edges.total > 0 ? (
              <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
                <section aria-labelledby="graph-edges" className="space-y-2">
                  <div className="flex flex-wrap items-end justify-between gap-3">
                    <SectionHeading id="graph-edges">
                      Relationships ({graph.data.edges.total})
                    </SectionHeading>
                    <div className="min-w-[200px] space-y-1">
                      <label
                        htmlFor="graph-edge-type"
                        className="text-xs font-medium"
                      >
                        Relationship type
                      </label>
                      <Select value={edgeType} onValueChange={setEdgeType}>
                        <SelectTrigger id="graph-edge-type">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">
                            Every relationship
                          </SelectItem>
                          {edgeTypes.map((type) => (
                            <SelectItem key={type} value={type}>
                              {type}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  <div className="rounded border border-border bg-surface-raised">
                    <TableComponent>
                      <caption className="sr-only">
                        The relationships of the graph, with the method that
                        matched them.
                      </caption>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Relationship</TableHead>
                          <TableHead>Class</TableHead>
                          <TableHead>Method</TableHead>
                          <TableHead className="text-right">Findings</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {edges.length === 0 ? (
                          <TableRow>
                            <TableCell
                              colSpan={4}
                              className="px-3 py-6 text-center text-xs text-muted-foreground"
                            >
                              No relationship of that type is in this page.
                            </TableCell>
                          </TableRow>
                        ) : (
                          edges.map((edge) => (
                            <TableRow
                              key={edge.id}
                              data-selected={edge.id === selectedEdgeId}
                            >
                              <TableCell>
                                <button
                                  type="button"
                                  className="text-left dt-focus-ring rounded"
                                  aria-pressed={edge.id === selectedEdgeId}
                                  onClick={() => selectEdge(edge.id)}
                                >
                                  <span className="block text-sm font-medium text-foreground">
                                    {edge.edge_type}
                                  </span>
                                  <span className="dt-mono block text-2xs text-muted-foreground">
                                    {edge.source_node_key} →{" "}
                                    {edge.target_node_key}
                                  </span>
                                </button>
                              </TableCell>
                              <TableCell>
                                <Badge variant="neutral">
                                  {edge.relationship_class}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                <span className="dt-mono text-2xs">
                                  {edge.match_method}
                                </span>
                              </TableCell>
                              <TableCell className="text-right text-xs tabular-nums">
                                {edge.supporting_finding_ids.length}
                              </TableCell>
                            </TableRow>
                          ))
                        )}
                      </TableBody>
                    </TableComponent>
                  </div>

                  <Pagination
                    total={graph.data.edges.total}
                    offset={offset}
                    limit={limit}
                    onOffsetChange={setOffset}
                    itemLabel="relationships"
                  />
                </section>

                <aside aria-label="Relationship detail" className="min-w-0">
                  {selectedEdgeId ? (
                    <EdgePanel
                      caseId={caseId}
                      edgeId={selectedEdgeId}
                      onClose={() => selectEdge(null)}
                    />
                  ) : (
                    <StatePanel
                      kind="empty"
                      title="No relationship is selected."
                      description="Choose a relationship to see what it connects, how it was matched, and what it does not establish."
                    />
                  )}
                </aside>
              </div>
            ) : null}
          </TabsContent>

          <TabsContent value="3d">
            <Graph3DErrorBoundary>
              <Graph3D caseId={caseId} className="h-[650px] w-full" />
            </Graph3DErrorBoundary>
          </TabsContent>
        </Tabs>
      </section>

      <p className="text-xs text-muted-foreground">
        <Link
          href={`/cases/${encodeURIComponent(caseId)}/findings`}
          className="text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
        >
          See the findings these relationships come from
        </Link>
      </p>
    </PageBody>
  );
}

/**
 * The relationship detail.
 *
 * It answers what the relation is, how it was matched, what supports
 * it, and — the part that is easy to skip — what it does not
 * establish.
 */
function EdgePanel({
  caseId,
  edgeId,
  onClose,
}: {
  caseId: string;
  edgeId: string;
  onClose: () => void;
}) {
  const evidence = useEdgeEvidence(caseId, edgeId);

  if (evidence.isPending) {
    return <StatePanel kind="loading" title="Loading the relationship…" />;
  }
  if (evidence.error) {
    return (
      <StatePanel
        kind="error"
        title={
          evidence.error instanceof ApiError
            ? evidence.error.displayMessage
            : "The relationship could not be loaded."
        }
        action={
          evidence.error instanceof ApiError && evidence.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void evidence.refetch() }
            : undefined
        }
      />
    );
  }

  const { edge, source_node, target_node, observations } = evidence.data;

  return (
    <div className="space-y-3 rounded border border-border bg-surface-raised">
      <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2">
        <div className="min-w-0">
          <h3 className="flex items-center gap-1.5 text-sm font-semibold">
            <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
            {edge.edge_type}
          </h3>
          <p className="dt-mono mt-0.5 break-all text-2xs text-muted-foreground">
            {edge.source_node_key} → {edge.target_node_key}
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>

      <div className="space-y-3 px-3 pb-3">
        <DetailList
          items={[
            { term: "Class", value: edge.relationship_class },
            { term: "Match method", value: edge.match_method, mono: true },
            { term: "Normalizer", value: edge.normalizer_version, mono: true },
            {
              term: "Policy",
              value: edge.policy_id
                ? `${edge.policy_id}${edge.policy_rationale ? ` — ${edge.policy_rationale}` : ""}`
                : "No policy applied to this relationship",
            },
            {
              term: "Source",
              value: source_node
                ? `${source_node.node_type} · ${source_node.label}`
                : "The source node was not returned",
            },
            {
              term: "Target",
              value: target_node
                ? `${target_node.node_type} · ${target_node.label}`
                : "The target node was not returned",
            },
            {
              term: "Supporting findings",
              value: edge.supporting_finding_ids.join(", ") || "None recorded",
              mono: true,
            },
          ]}
        />

        {edge.caveats.length > 0 ? (
          <Callout tone="warning" title="What this does not establish">
            <ul className="list-disc space-y-0.5 pl-4">
              {edge.caveats.map((caveat) => (
                <li key={caveat}>{caveat}</li>
              ))}
            </ul>
          </Callout>
        ) : (
          <Callout title="What this does not establish">
            A shared indicator — a domain, a certificate, a package name, an SDK
            — is evidence of overlap, not of common authorship. The graph
            records the relationship; it does not conclude a cause.
          </Callout>
        )}

        <div className="space-y-2">
          <SectionHeading>Supporting evidence</SectionHeading>
          <EvidenceDigest observations={observations} />
        </div>

        {edge.supporting_artifact_sha256.length > 0 ? (
          <div className="space-y-1">
            <SectionHeading>Artifacts involved</SectionHeading>
            <ul className="space-y-1">
              {edge.supporting_artifact_sha256.map((digest) => (
                <li key={digest}>
                  <HashValue value={digest} label="artifact SHA-256" />
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </div>
  );
}
