"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FolderPlus, Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageBody, PageHeader, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import { Identifier } from "@/components/forensic/identifiers";
import { useCases, useSession } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";

/**
 * The case list.
 *
 * The listing is the API's, not the interface's: the page asks for one
 * bounded page of cases and shows the total the API counted. The
 * interface never downloads every case to filter them in the browser.
 *
 * The text filter is the one exception, and it says so: the API lists
 * cases without a search parameter, so the filter narrows the page that
 * is on the screen and nothing more. A search box that silently
 * searched only the loaded rows would be a trap.
 */
export default function CasesPage() {
  const router = useRouter();
  const session = useSession();

  const [offset, setOffset] = React.useState(0);
  const [includeDeleted, setIncludeDeleted] = React.useState(false);
  const [filter, setFilter] = React.useState("");

  const limit = 25;
  const cases = useCases({ limit, offset, include_deleted: includeDeleted });

  const items = React.useMemo(
    () => cases.data?.items ?? [],
    [cases.data?.items],
  );
  const visible = React.useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((record) =>
      [
        record.name,
        record.description ?? "",
        record.id,
        record.created_by,
        ...record.tags,
      ]
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [items, filter]);

  const anonymous = session.status === "anonymous";

  return (
    <>
      <PageHeader
        title="Cases"
        description="The cases you may reach. The listing is filtered by ownership before it is counted, so the total is the total of cases you may read."
        actions={
          <Button asChild size="sm">
            <Link href="/cases/new">
              <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
              New case
            </Link>
          </Button>
        }
      />
      <PageBody>
        {anonymous ? (
          <StatePanel
            kind="unauthorized"
            title="This deployment requires an API key."
            description="Nothing is listed until the API identifies the caller."
            action={{
              label: "Go to the sign-in page",
              onClick: () => undefined,
            }}
          >
            <Button asChild size="sm" variant="secondary">
              <Link href="/sign-in">Sign in</Link>
            </Button>
          </StatePanel>
        ) : null}

        <section aria-labelledby="case-filters" className="space-y-2">
          <SectionHeading id="case-filters">Filters</SectionHeading>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="w-full max-w-sm space-y-1">
              <label
                htmlFor="case-filter"
                className="text-xs font-medium text-foreground"
              >
                Filter the loaded page
              </label>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  id="case-filter"
                  value={filter}
                  onChange={(event) => setFilter(event.target.value)}
                  placeholder="name, id, owner or tag"
                  className="pl-7"
                  aria-describedby="case-filter-help"
                />
              </div>
              <p id="case-filter-help" className="text-2xs text-muted-foreground">
                The API lists cases without a search parameter, so this narrows
                the {items.length} case{items.length === 1 ? "" : "s"} on this
                page only.
              </p>
            </div>
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <input
                type="checkbox"
                checked={includeDeleted}
                onChange={(event) => {
                  setIncludeDeleted(event.target.checked);
                  setOffset(0);
                }}
                className="h-3.5 w-3.5 rounded border-border dt-focus-ring"
              />
              Include archived cases
            </label>
          </div>
        </section>

        {cases.isPending ? (
          <StatePanel kind="loading" title="Loading the cases…" />
        ) : cases.error ? (
          <StatePanel
            kind={
              cases.error instanceof ApiError && cases.error.isUnauthenticated
                ? "unauthorized"
                : "error"
            }
            title={
              cases.error instanceof ApiError
                ? cases.error.displayMessage
                : "The cases could not be loaded."
            }
            action={
              cases.error instanceof ApiError && cases.error.isWorthRetrying
                ? { label: "Try again", onClick: () => void cases.refetch() }
                : undefined
            }
          />
        ) : cases.data.total === 0 ? (
          <StatePanel
            kind="empty"
            title="There are no cases yet."
            description="A case holds the evidence of one investigation. Create one, then upload an artifact into it."
            action={{
              label: "Create a case",
              onClick: () => router.push("/cases/new"),
            }}
          />
        ) : (
          <>
            <section aria-labelledby="case-list" className="space-y-2">
              <SectionHeading id="case-list">
                Cases ({cases.data.total})
              </SectionHeading>
              <div className="rounded border border-border bg-surface-raised">
                <Table>
                  <caption className="sr-only">
                    The cases you may reach, one page of the API&rsquo;s listing.
                  </caption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Case</TableHead>
                      <TableHead>Identifier</TableHead>
                      <TableHead>Owner</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead>Updated</TableHead>
                      <TableHead>State</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((record) => (
                      <TableRow key={record.id}>
                        <TableCell>
                          <Link
                            href={`/cases/${encodeURIComponent(record.id)}`}
                            className="font-medium text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
                          >
                            {record.name}
                          </Link>
                          {record.description ? (
                            <p className="mt-0.5 max-w-md truncate text-xs text-muted-foreground">
                              {record.description}
                            </p>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          <Identifier value={record.id} kind="case" />
                        </TableCell>
                        <TableCell>
                          <span className="dt-mono text-xs">
                            {record.created_by}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span className="text-xs text-muted-foreground">
                            {formatDate(record.created_at)}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span className="text-xs text-muted-foreground">
                            {formatDate(record.updated_at)}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span className="flex flex-wrap gap-1">
                            {record.deleted_at ? (
                              <Badge variant="statusSkipped">Archived</Badge>
                            ) : (
                              <Badge variant="statusSucceeded">Active</Badge>
                            )}
                            {record.legal_hold ? (
                              <Badge variant="statusPartial">Legal hold</Badge>
                            ) : null}
                            {record.tags.map((tag) => (
                              <Badge key={tag} variant="neutral">
                                {tag}
                              </Badge>
                            ))}
                          </span>
                        </TableCell>
                      </TableRow>
                    ))}
                    {visible.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="px-3 py-6 text-center">
                          <p className="text-sm text-muted-foreground">
                            No case on this page matches &ldquo;{filter}&rdquo;.
                          </p>
                          <p className="mt-1 text-xs text-muted-foreground">
                            The API lists cases without a search parameter, so a
                            case on another page is not excluded — it is not
                            loaded.
                          </p>
                        </TableCell>
                      </TableRow>
                    ) : null}
                  </TableBody>
                </Table>
              </div>
              <Pagination
                total={cases.data.total}
                offset={offset}
                limit={limit}
                itemCount={visible.length}
                onOffsetChange={setOffset}
                itemLabel="cases"
              />
            </section>
          </>
        )}
      </PageBody>
    </>
  );
}

/**
 * The timestamp.
 *
 * The absolute date and time are shown, not a relative phrase: "3 days
 * ago" is wrong the moment the analyst reads it twice, and a stale
 * record that looks fresh is a forensic mistake.
 */
function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 16) + "Z";
}