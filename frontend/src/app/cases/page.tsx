"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FolderPlus, Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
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
          <Button asChild size="sm" className="gap-2">
            <Link href="/cases/new">
              <FolderPlus className="size-4" aria-hidden="true" />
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

        <Card>
          <CardHeader className="gap-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <CardTitle>Case workspace</CardTitle>
              <span className="text-xs text-muted-foreground">
                {cases.data
                  ? `${cases.data.total} case${cases.data.total === 1 ? "" : "s"} you can read`
                  : "Reading the listing…"}
              </span>
            </div>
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
                    className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
                    aria-hidden="true"
                  />
                  <Input
                    id="case-filter"
                    value={filter}
                    onChange={(event) => setFilter(event.target.value)}
                    placeholder="name, id, owner or tag"
                    className="pl-9"
                    aria-describedby="case-filter-help"
                  />
                </div>
                <p
                  id="case-filter-help"
                  className="text-xs leading-snug text-muted-foreground"
                >
                  The API lists cases without a search parameter, so this
                  narrows the {items.length} case{items.length === 1 ? "" : "s"}{" "}
                  on this page only.
                </p>
              </div>
              <label className="flex items-center gap-2 pb-1 text-sm text-muted-foreground">
                <input
                  type="checkbox"
                  checked={includeDeleted}
                  onChange={(event) => {
                    setIncludeDeleted(event.target.checked);
                    setOffset(0);
                  }}
                  className="size-4 rounded border-border accent-[var(--primary)] dt-focus-ring"
                />
                Include archived cases
              </label>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            {cases.isPending ? (
              <div className="p-6">
                <StatePanel kind="loading" title="Loading the cases…" />
              </div>
            ) : cases.error ? (
              <div className="p-6">
                <StatePanel
                  kind={
                    cases.error instanceof ApiError &&
                    cases.error.isUnauthenticated
                      ? "unauthorized"
                      : "error"
                  }
                  title={
                    cases.error instanceof ApiError
                      ? cases.error.displayMessage
                      : "The cases could not be loaded."
                  }
                  action={
                    cases.error instanceof ApiError &&
                    cases.error.isWorthRetrying
                      ? {
                          label: "Try again",
                          onClick: () => void cases.refetch(),
                        }
                      : undefined
                  }
                />
              </div>
            ) : cases.data.total === 0 ? (
              <div className="p-6">
                <StatePanel
                  kind="empty"
                  title="There are no cases yet."
                  description="A case holds the evidence of one investigation. Create one, then upload an artifact into it."
                  action={{
                    label: "Create a case",
                    onClick: () => router.push("/cases/new"),
                  }}
                />
              </div>
            ) : (
              <>
                <Table className="table-fixed">
                  <caption className="sr-only">
                    The cases you may reach, one page of the API&rsquo;s
                    listing.
                  </caption>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="pl-6">Case</TableHead>
                      <TableHead className="w-[160px] pr-6 max-md:w-[120px]">
                        State
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((record) => (
                      <TableRow key={record.id}>
                        <TableCell className="py-3 pl-6 align-top whitespace-normal">
                          <Link
                            href={`/cases/${encodeURIComponent(record.id)}`}
                            className="rounded font-medium text-foreground underline-offset-2 hover:underline dt-focus-ring"
                          >
                            {record.name}
                          </Link>
                          {record.description ? (
                            <p className="mt-0.5 max-w-md text-xs text-muted-foreground md:truncate">
                              {record.description}
                            </p>
                          ) : null}
                          <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-2xs text-muted-foreground">
                            <span>
                              Owner{" "}
                              <span className="font-mono text-foreground">
                                {record.created_by}
                              </span>
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>Updated {formatDate(record.updated_at)}</span>
                          </p>
                          <div className="mt-1.5 min-w-0">
                            <Identifier
                              value={record.id}
                              kind="case"
                              className="max-w-full truncate align-bottom"
                            />
                          </div>
                        </TableCell>
                        <TableCell className="py-3 pr-6 align-top">
                          <span className="flex flex-col items-start gap-1.5">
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
                      <TableRow className="hover:bg-transparent">
                        <TableCell
                          colSpan={2}
                          className="whitespace-normal px-6 py-10 text-center"
                        >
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
                <div className="border-t border-border px-6 py-3">
                  <Pagination
                    total={cases.data.total}
                    offset={offset}
                    limit={limit}
                    itemCount={visible.length}
                    onOffsetChange={setOffset}
                    itemLabel="cases"
                  />
                </div>
              </>
            )}
          </CardContent>
        </Card>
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
