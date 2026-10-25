"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowLeftRight } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import {
  Table,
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
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { HashValue } from "@/components/forensic/identifiers";
import { useComparison, useComparisons } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";

/**
 * The comparison matrix.
 *
 * The difference states come from the API's own comparison schema and
 * they are kept apart: `added`, `removed`, `changed`, `unchanged`,
 * `unknown`, and the states that say a side could not be compared at
 * all. An item that is missing because an engine failed is **not**
 * shown as removed — that would turn a gap into a finding.
 */
export default function ComparePage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);

  return (
    <React.Suspense
      fallback={
        <PageBody>
          <StatePanel kind="loading" title="Loading the comparisons…" />
        </PageBody>
      }
    >
      <CompareView caseId={caseId} />
    </React.Suspense>
  );
}

function CompareView({ caseId }: { caseId: string }) {
  const searchParams = useSearchParams();
  const comparisons = useComparisons(caseId, { limit: 50 });
  const selectedId = searchParams.get("comparison");
  const selected = selectedId
    ? comparisons.data?.items.find((record) => record.id === selectedId)
    : comparisons.data?.items[0];

  return (
    <PageBody>
      <section aria-labelledby="comparison-list" className="space-y-2">
        <SectionHeading id="comparison-list">Comparisons</SectionHeading>

        {comparisons.isPending ? (
          <StatePanel kind="loading" title="Loading the comparisons…" />
        ) : comparisons.error ? (
          <StatePanel
            kind={
              comparisons.error instanceof ApiError &&
              comparisons.error.isUnauthenticated
                ? "unauthorized"
                : "error"
            }
            title={
              comparisons.error instanceof ApiError
                ? comparisons.error.displayMessage
                : "The comparisons could not be loaded."
            }
            action={
              comparisons.error instanceof ApiError &&
              comparisons.error.isWorthRetrying
                ? {
                    label: "Try again",
                    onClick: () => void comparisons.refetch(),
                  }
                : undefined
            }
          />
        ) : comparisons.data.total === 0 ? (
          <StatePanel
            kind="empty"
            title="No comparison has been made for this case."
            description="A comparison needs two artifacts of the same case. Nothing has been compared yet."
          />
        ) : (
          <div className="flex flex-wrap gap-2">
            {comparisons.data.items.map((record) => (
              <ComparisonChoice
                key={record.id}
                record={record}
                active={record.id === selected?.id}
              />
            ))}
          </div>
        )}
      </section>

      {selected ? (
        <ComparisonDetail caseId={caseId} comparisonId={selected.id} />
      ) : null}
    </PageBody>
  );
}

function ComparisonChoice({
  record,
  active,
}: {
  record: import("@/lib/api/types").Comparison;
  active: boolean;
}) {
  return (
    <Link
      href={`/cases/${encodeURIComponent(record.case_id)}/compare?comparison=${encodeURIComponent(record.id)}`}
      aria-current={active ? "true" : undefined}
      className={
        active
          ? "flex items-center gap-2 rounded border border-primary bg-primary-subtle px-3 py-2 text-sm dt-focus-ring"
          : "flex items-center gap-2 rounded border border-border bg-surface-raised px-3 py-2 text-sm hover:bg-surface-hover dt-focus-ring"
      }
    >
      <ArrowLeftRight
        className="h-3.5 w-3.5 text-muted-foreground"
        aria-hidden="true"
      />
      <span className="dt-mono text-xs">
        {record.left_artifact_sha256.slice(0, 8)} →{" "}
        {record.right_artifact_sha256.slice(0, 8)}
      </span>
      <Badge
        variant={
          record.outcome === "complete" ? "statusSucceeded" : "statusPartial"
        }
      >
        {humanise(record.outcome)}
      </Badge>
    </Link>
  );
}

/**
 * The comparison detail.
 *
 * Each category is a table of the items and the state the API assigned
 * to each one. The category's own coverage — and the sources that are
 * missing — travel with it, because a partial category says less than a
 * complete one.
 */
function ComparisonDetail({
  caseId,
  comparisonId,
}: {
  caseId: string;
  comparisonId: string;
}) {
  const comparison = useComparison(caseId, comparisonId);

  if (comparison.isPending) {
    return <StatePanel kind="loading" title="Loading the comparison…" />;
  }
  if (comparison.error) {
    return (
      <StatePanel
        kind="error"
        title={
          comparison.error instanceof ApiError
            ? comparison.error.displayMessage
            : "The comparison could not be loaded."
        }
        action={
          comparison.error instanceof ApiError &&
          comparison.error.isWorthRetrying
            ? { label: "Try again", onClick: () => void comparison.refetch() }
            : undefined
        }
      />
    );
  }

  const record = comparison.data;
  const categories = Object.entries(record.comparison_result.categories ?? {});

  return (
    <section aria-labelledby="comparison-detail" className="space-y-3">
      <SectionHeading id="comparison-detail">The comparison</SectionHeading>

      <div className="grid gap-3 rounded border border-border bg-surface-raised p-3 sm:grid-cols-2">
        <div>
          <p className="text-2xs uppercase tracking-wide text-muted-foreground">
            Left artifact
          </p>
          <HashValue value={record.left_artifact_sha256} label="SHA-256" />
        </div>
        <div>
          <p className="text-2xs uppercase tracking-wide text-muted-foreground">
            Right artifact
          </p>
          <HashValue value={record.right_artifact_sha256} label="SHA-256" />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <Badge
          variant={
            record.outcome === "complete" ? "statusSucceeded" : "statusPartial"
          }
        >
          {humanise(record.outcome)}
        </Badge>
        <span>schema {record.comparison_schema_version}</span>
        <span>
          configuration digest{" "}
          <code className="dt-mono">
            {record.configuration_digest.slice(0, 12)}…
          </code>
        </span>
        <span>created {record.created_at}</span>
      </div>

      {record.missing_sources.length > 0 ? (
        <Callout tone="warning" title="Sources that are missing">
          {record.missing_sources.join(", ")}. The categories that depend on
          them are partial, and an item that is absent from them may be absent
          because nothing looked for it.
        </Callout>
      ) : null}

      {categories.length === 0 ? (
        <StatePanel
          kind="empty"
          title="The comparison holds no categories."
          description="The API recorded a comparison with nothing in it."
        />
      ) : (
        categories.map(([name, category]) => (
          <div key={name} className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                {category.name}
              </h3>
              <Badge
                variant={
                  category.coverage === "complete"
                    ? "statusSucceeded"
                    : category.coverage === "partial"
                      ? "statusPartial"
                      : "statusUnknown"
                }
              >
                {humanise(category.coverage)}
              </Badge>
              {category.missing_sources.length > 0 ? (
                <span className="text-2xs text-muted-foreground">
                  missing: {category.missing_sources.join(", ")}
                </span>
              ) : null}
            </div>
            <div className="rounded border border-border bg-surface-raised">
              <Table>
                <caption className="sr-only">
                  The {category.name} category of the comparison.
                </caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Item</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Left</TableHead>
                    <TableHead>Right</TableHead>
                    <TableHead>Meaning</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {category.items.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={5}
                        className="px-3 py-4 text-center text-xs text-muted-foreground"
                      >
                        No item in this category.
                      </TableCell>
                    </TableRow>
                  ) : (
                    category.items.map((item, index) => (
                      <TableRow key={`${item.item}-${index}`}>
                        <TableCell>
                          <span className="dt-mono text-xs">{item.item}</span>
                        </TableCell>
                        <TableCell>
                          <DeltaBadge state={item.state} />
                        </TableCell>
                        <TableCell>
                          <DeltaValue value={item.left} />
                        </TableCell>
                        <TableCell>
                          <DeltaValue value={item.right} />
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {item.meaning ?? "—"}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </div>
        ))
      )}
    </section>
  );
}

/**
 * The delta badge.
 *
 * The word is the meaning; the colour only reinforces it. A state the
 * interface does not know is shown as itself, not mapped onto one of
 * the known ones.
 */
function DeltaBadge({ state }: { state: string }) {
  const variant =
    state === "added"
      ? "statusSucceeded"
      : state === "removed"
        ? "statusFailed"
        : state === "changed"
          ? "statusPartial"
          : state === "unchanged"
            ? "neutral"
            : "statusUnknown";
  return <Badge variant={variant}>{humanise(state)}</Badge>;
}

/** A value of a compared item. */
function DeltaValue({ value }: { value: unknown }) {
  if (value === undefined) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  if (value === null) {
    return <span className="text-xs text-muted-foreground">Not compared</span>;
  }
  if (typeof value === "boolean") {
    return <span className="text-xs">{value ? "present" : "absent"}</span>;
  }
  if (typeof value === "object") {
    return (
      <pre className="dt-mono max-h-24 overflow-auto whitespace-pre-wrap break-all text-2xs">
        {JSON.stringify(value, null, 2)}
      </pre>
    );
  }
  return <span className="dt-mono text-xs">{String(value)}</span>;
}
