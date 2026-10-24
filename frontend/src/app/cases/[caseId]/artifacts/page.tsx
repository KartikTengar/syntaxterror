"use client";

import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { Download, Package, ShieldCheck, Upload } from "lucide-react";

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
import { StatePanel } from "@/components/forensic/state-panel";
import { HashValue, Identifier } from "@/components/forensic/identifiers";
import { Pagination } from "@/components/forensic/pagination";
import {
  artifactDownloadUrl,
  uploadArtifact,
  verifyArtifact,
} from "@/lib/api/endpoints";
import { useArtifacts, useSession } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";
import { effectiveUploadLimit } from "@/lib/upload-limit";

/**
 * The artifacts page.
 *
 * The upload is the API's: the browser sends the bytes, the API
 * validates the archive, computes the SHA-256 and stores the object.
 * The interface shows the digest **after** the API has returned it, and
 * never before — a digest the browser computed for itself would be a
 * claim, not a fact.
 *
 * The progress bar reports bytes that were actually sent. It is not a
 * percentage of the analysis: the analysis has not started yet.
 */
export default function ArtifactsPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const session = useSession();
  const [offset, setOffset] = React.useState(0);
  const limit = 25;
  const artifacts = useArtifacts(caseId, { limit, offset });

  const maxUpload = effectiveUploadLimit(
    session.session?.max_upload_bytes ?? null,
  );

  const [verification, setVerification] = React.useState<
    Record<
      string,
      { state: "verified" | "mismatch" | "failed"; message: string }
    >
  >({});

  const verify = React.useCallback(async (artifactId: string) => {
    setVerification((previous) => ({
      ...previous,
      [artifactId]: { state: "verified", message: "Verifying…" },
    }));
    try {
      const result = await verifyArtifact(artifactId);
      setVerification((previous) => ({
        ...previous,
        [artifactId]: {
          state: result.matches ? "verified" : "mismatch",
          message: result.matches
            ? `Verified against the stored digest ${result.sha256}.`
            : `The stored bytes do not match the recorded digest.`,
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
      <UploadPanel
        caseId={caseId}
        maxUploadBytes={maxUpload}
        onUploaded={() => void artifacts.refetch()}
      />

      <section aria-labelledby="artifact-list" className="space-y-2">
        <SectionHeading id="artifact-list">Stored artifacts</SectionHeading>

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
            action={
              artifacts.error instanceof ApiError &&
              artifacts.error.isWorthRetrying
                ? {
                    label: "Try again",
                    onClick: () => void artifacts.refetch(),
                  }
                : undefined
            }
          />
        ) : artifacts.data.total === 0 ? (
          <StatePanel
            kind="empty"
            title="No artifact has been uploaded into this case."
            description="An analysis runs against an artifact. Without one there is nothing to analyse, and that is different from an analysis that found nothing."
          />
        ) : (
          <>
            <div className="rounded border border-border bg-surface-raised">
              <Table>
                <caption className="sr-only">
                  The artifacts stored in this case.
                </caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>File</TableHead>
                    <TableHead>SHA-256</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead className="text-right">Size</TableHead>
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
                          <span className="flex items-center gap-1.5">
                            <Package
                              className="h-3.5 w-3.5 text-muted-foreground"
                              aria-hidden="true"
                            />
                            <span className="dt-mono text-xs">
                              {artifact.original_filename}
                            </span>
                          </span>
                          <Identifier
                            value={artifact.id}
                            kind="artifact"
                            className="mt-0.5"
                          />
                          {artifact.validation_warnings.length > 0 ? (
                            <ul className="mt-1 list-disc pl-4 text-2xs text-status-partial-fg">
                              {artifact.validation_warnings.map((warning) => (
                                <li key={warning}>{warning}</li>
                              ))}
                            </ul>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          <HashValue value={artifact.sha256} label="SHA-256" />
                        </TableCell>
                        <TableCell>
                          <Badge variant="neutral">{artifact.status}</Badge>
                          <span className="mt-0.5 block text-2xs text-muted-foreground">
                            {artifact.source} · {artifact.acquired_by}
                          </span>
                        </TableCell>
                        <TableCell className="text-right text-xs tabular-nums text-muted-foreground">
                          {formatBytes(artifact.size_bytes)}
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
                              Not verified in this session
                            </span>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center justify-end gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => void verify(artifact.id)}
                            >
                              <ShieldCheck
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              Verify
                            </Button>
                            <Button asChild size="sm" variant="ghost">
                              <a
                                href={artifactDownloadUrl(artifact.id)}
                                download
                              >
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
            <Pagination
              total={artifacts.data.total}
              offset={offset}
              limit={limit}
              itemCount={artifacts.data.items.length}
              onOffsetChange={setOffset}
              itemLabel="artifacts"
            />
          </>
        )}
      </section>
    </PageBody>
  );
}

/**
 * The upload panel.
 *
 * The picker and the drop target are the same validated path: whatever
 * arrives is checked for the accepted extension and for the size the
 * deployment published, and then it goes to the API.
 */
function UploadPanel({
  caseId,
  maxUploadBytes,
  onUploaded,
}: {
  caseId: string;
  maxUploadBytes: number | null;
  onUploaded: () => void;
}) {
  const inputRef = React.useRef<HTMLInputElement>(null);
  const [file, setFile] = React.useState<File | null>(null);
  const [problem, setProblem] = React.useState<string | null>(null);
  const [dragging, setDragging] = React.useState(false);
  const [progress, setProgress] = React.useState<{
    loaded: number;
    total: number | null;
  } | null>(null);

  const upload = useMutation({
    mutationFn: (file: File) =>
      uploadArtifact(caseId, file, {
        onProgress: setProgress,
      }),
  });

  const accept = (candidate: File | null) => {
    setProblem(null);
    setProgress(null);
    if (!candidate) {
      setFile(null);
      return;
    }
    const name = candidate.name.toLowerCase();
    if (!name.endsWith(".apk") && !name.endsWith(".zip")) {
      setFile(null);
      setProblem(
        "The API accepts APK and ZIP archives. The browser's file type is not a proof that the file is one; the API validates the archive structure and refuses anything else.",
      );
      return;
    }
    if (maxUploadBytes && candidate.size > maxUploadBytes) {
      setFile(null);
      setProblem(
        `The file is ${formatBytes(candidate.size)} and the hosted frontend accepts at most ${formatBytes(maxUploadBytes)} per upload. Larger artifacts must be uploaded directly to the API.`,
      );
      return;
    }
    setFile(candidate);
  };

  const submit = () => {
    if (!file || upload.isPending) return;
    setProblem(null);
    upload.mutate(file, {
      onSuccess: () => {
        setFile(null);
        setProgress(null);
        if (inputRef.current) inputRef.current.value = "";
        onUploaded();
      },
      onError: (error) => {
        setProgress(null);
        setProblem(
          error instanceof ApiError
            ? error.displayMessage
            : "The upload did not complete.",
        );
      },
    });
  };

  return (
    <section aria-labelledby="artifact-upload" className="space-y-2">
      <SectionHeading id="artifact-upload">Add an artifact</SectionHeading>
      <div className="rounded border border-border bg-surface-raised p-3">
        <div
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragging(false);
            accept(event.dataTransfer.files?.[0] ?? null);
          }}
          className={
            dragging
              ? "rounded border-2 border-dashed border-primary bg-primary-subtle/40 p-4"
              : "rounded border-2 border-dashed border-border p-4"
          }
        >
          <div className="flex flex-wrap items-center gap-3">
            <label
              htmlFor="artifact-file"
              className="text-xs font-medium text-foreground"
            >
              Choose an APK or ZIP archive
            </label>
            <input
              ref={inputRef}
              id="artifact-file"
              type="file"
              accept=".apk,.zip,application/zip,application/vnd.android.package-archive"
              onChange={(event) => accept(event.target.files?.[0] ?? null)}
              className="text-xs text-muted-foreground file:mr-2 file:rounded file:border file:border-border file:bg-surface-muted file:px-2 file:py-1 file:text-xs file:text-foreground dt-focus-ring"
              aria-describedby="artifact-upload-help"
            />
          </div>
          <p
            id="artifact-upload-help"
            className="mt-2 text-2xs text-muted-foreground"
          >
            {maxUploadBytes
              ? `The hosted frontend accepts at most ${formatBytes(maxUploadBytes)} per upload. Larger artifacts must be uploaded directly to the API.`
              : "The frontend's upload limit is loading; the API states its own limit when it refuses a file."}{" "}
            Uploading the same bytes twice into the same case returns the
            artifact that is already there — the API deduplicates by digest.
          </p>
        </div>

        {file ? (
          <div className="mt-3 flex flex-wrap items-center gap-3 rounded border border-border bg-surface-muted px-3 py-2">
            <Package
              className="h-4 w-4 text-muted-foreground"
              aria-hidden="true"
            />
            <span className="dt-mono text-xs">{file.name}</span>
            <span className="text-xs text-muted-foreground">
              {formatBytes(file.size)}
            </span>
            <Button
              size="sm"
              onClick={submit}
              disabled={upload.isPending}
              className="ml-auto"
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              {upload.isPending ? "Uploading…" : "Upload"}
            </Button>
          </div>
        ) : null}

        {progress ? (
          <div className="mt-2">
            <label
              htmlFor="upload-progress"
              className="text-2xs text-muted-foreground"
            >
              Sent {formatBytes(progress.loaded)}
              {progress.total ? ` of ${formatBytes(progress.total)}` : ""}
            </label>
            <progress
              id="upload-progress"
              className="mt-1 h-1.5 w-full"
              value={progress.loaded}
              max={progress.total ?? undefined}
            />
          </div>
        ) : null}

        {problem ? (
          <div className="mt-2">
            <StatePanel kind="error" title={problem} />
          </div>
        ) : null}

        {upload.isSuccess ? (
          <div className="mt-2">
            <StatePanel
              kind="empty"
              title="The artifact was stored."
              description={
                upload.data
                  ? `The API returned the digest ${upload.data.sha256}. It is the API's digest, computed over the stored bytes.`
                  : undefined
              }
            />
          </div>
        ) : null}
      </div>
    </section>
  );
}

/** A byte count, in the units an analyst reads. */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return "unrecorded";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
