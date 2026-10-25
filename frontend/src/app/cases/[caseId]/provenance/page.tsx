"use client";

import * as React from "react";
import { Download, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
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
import {
  DetailList,
  HashValue,
  Identifier,
} from "@/components/forensic/identifiers";
import { artifactDownloadUrl, verifyArtifact } from "@/lib/api/endpoints";
import { useArtifacts, useCaseActivity } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";

/**
 * The provenance page.
 *
 * Three things live here: the lineage of the evidence, the integrity of
 * the stored bytes, and the recorded history of the case.
 *
 * The integrity check is a real server-side operation. The interface
 * asks the API to re-read the object and compare it with the recorded
 * digest; it never concludes "verified" from displaying a hash it was
 * handed.
 */
export default function ProvenancePage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const artifacts = useArtifacts(caseId, { limit: 100 });
  const activity = useCaseActivity(caseId);

  const [verification, setVerification] = React.useState<
    Record<
      string,
      | {
          state: "checking" | "verified" | "mismatch" | "failed";
          message: string;
        }
      | undefined
    >
  >({});

  const verify = React.useCallback(async (artifactId: string) => {
    setVerification((previous) => ({
      ...previous,
      [artifactId]: {
        state: "checking",
        message: "The API is re-reading the object…",
      },
    }));
    try {
      const result = await verifyArtifact(artifactId);
      setVerification((previous) => ({
        ...previous,
        [artifactId]: {
          state: result.matches ? "verified" : "mismatch",
          message: result.matches
            ? "The stored bytes match the recorded digest."
            : "The stored bytes do not match the recorded digest.",
        },
      }));
    } catch (error) {
      setVerification((previous) => ({
        ...previous,
        [artifactId]: {
          state: "failed",
          message:
            error instanceof ApiError
              ? error.displayMessage
              : "The verification could not be completed.",
        },
      }));
    }
  }, []);

  return (
    <PageBody>
      <section aria-labelledby="lineage" className="space-y-2">
        <SectionHeading id="lineage">Evidence lineage</SectionHeading>
        {artifacts.isPending ? (
          <StatePanel kind="loading" title="Loading the artifacts…" />
        ) : artifacts.error ? (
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
        ) : artifacts.data.total === 0 ? (
          <StatePanel
            kind="empty"
            title="This case holds no artifact."
            description="There is nothing to trace the lineage of."
          />
        ) : (
          <div className="rounded border border-border bg-surface-raised">
            <Table>
              <caption className="sr-only">
                The artifacts of the case, their origin and their stored form.
              </caption>
              <TableHeader>
                <TableRow>
                  <TableHead>Artifact</TableHead>
                  <TableHead>Origin</TableHead>
                  <TableHead>Transform</TableHead>
                  <TableHead>Digest</TableHead>
                  <TableHead>Integrity</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {artifacts.data.items.map((artifact) => {
                  const result = verification[artifact.id];
                  return (
                    <TableRow key={artifact.id}>
                      <TableCell>
                        <span className="dt-mono text-xs">
                          {artifact.original_filename}
                        </span>
                        <Identifier
                          value={artifact.id}
                          kind="artifact"
                          className="mt-0.5"
                        />
                      </TableCell>
                      <TableCell>
                        <span className="text-xs">{artifact.source}</span>
                        <span className="mt-0.5 block text-2xs text-muted-foreground">
                          acquired {artifact.acquired_at} by{" "}
                          {artifact.acquired_by}
                        </span>
                      </TableCell>
                      <TableCell>
                        {artifact.transform ? (
                          <span className="dt-mono text-2xs">
                            {artifact.transform}
                          </span>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            Original — not derived
                          </span>
                        )}
                        {artifact.parent_object_id ? (
                          <span className="mt-0.5 block text-2xs text-muted-foreground">
                            parent {artifact.parent_object_id}
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <HashValue value={artifact.sha256} label="SHA-256" />
                      </TableCell>
                      <TableCell>
                        {result ? (
                          <span
                            className={
                              result.state === "verified"
                                ? "text-2xs text-status-succeeded-fg"
                                : result.state === "mismatch"
                                  ? "text-2xs text-destructive"
                                  : "text-2xs text-muted-foreground"
                            }
                          >
                            {result.message}
                          </span>
                        ) : (
                          <span className="text-2xs text-muted-foreground">
                            Not checked in this session
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => void verify(artifact.id)}
                            disabled={result?.state === "checking"}
                          >
                            <ShieldCheck
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            Verify
                          </Button>
                          <Button asChild size="sm" variant="ghost">
                            <a href={artifactDownloadUrl(artifact.id)} download>
                              <Download
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              <span className="sr-only">
                                Download {artifact.original_filename}
                              </span>
                            </a>
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      <section aria-labelledby="case-history" className="space-y-2">
        <SectionHeading id="case-history">The recorded history</SectionHeading>
        {activity.isPending ? (
          <StatePanel kind="loading" title="Loading the history…" />
        ) : activity.error ? (
          <StatePanel
            kind={
              activity.error instanceof ApiError &&
              activity.error.isUnauthenticated
                ? "unauthorized"
                : "error"
            }
            title={
              activity.error instanceof ApiError
                ? activity.error.displayMessage
                : "The history could not be loaded."
            }
          />
        ) : activity.data.length === 0 ? (
          <StatePanel
            kind="empty"
            title="Nothing has been recorded for this case."
            description="The trail is written by the API as the work happens."
          />
        ) : (
          <div className="rounded border border-border bg-surface-raised">
            <Table>
              <caption className="sr-only">
                The recorded events of this case, oldest first.
              </caption>
              <TableHeader>
                <TableRow>
                  <TableHead>When</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead>Detail</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {activity.data.map((event) => (
                  <TableRow key={event.id}>
                    <TableCell>
                      <span className="dt-mono text-2xs">{event.at}</span>
                    </TableCell>
                    <TableCell>
                      <Badge variant="neutral">{humanise(event.action)}</Badge>
                    </TableCell>
                    <TableCell>
                      <span className="dt-mono text-2xs">{event.actor}</span>
                    </TableCell>
                    <TableCell>
                      <DetailList
                        columns={1}
                        items={Object.entries(event.details).map(
                          ([term, value]) => ({
                            term,
                            value: (
                              <span className="dt-mono text-2xs break-all">
                                {typeof value === "object"
                                  ? JSON.stringify(value)
                                  : String(value)}
                              </span>
                            ),
                          }),
                        )}
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      <Callout title="What this trail is, and is not">
        The trail is append-only at the database level: the API refuses to
        update or delete a record of it. It is not a signed, hash-chained log —
        it is a database policy, and it says so.
      </Callout>
    </PageBody>
  );
}
