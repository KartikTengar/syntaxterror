"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useMutation } from "@tanstack/react-query";
import { ExternalLink, Filter, ShieldQuestion } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Field } from "@/components/ui/label";
import { Input, Textarea } from "@/components/ui/input";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { StatePanel, Callout } from "@/components/forensic/state-panel";
import { Pagination } from "@/components/forensic/pagination";
import {
  DetailList,
  HashValue,
  Identifier,
} from "@/components/forensic/identifiers";
import {
  ProvenanceBadge,
  SeverityBadge,
} from "@/components/forensic/status-badge";
import { disposeFinding } from "@/lib/api/endpoints";
import {
  useDispositions,
  useFindings,
  useFindingGroups,
  useInvalidate,
  useJobs,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import {
  DISPOSITIONS_REQUIRING_A_REASON,
  DISPOSITION_LABELS,
  EVIDENCE_CLASSIFICATION_LABELS,
  SEVERITIES,
  humanise,
} from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";
import { formatSourceLocation } from "@/lib/location";

/**
 * The findings explorer.
 *
 * The table is the API's table: the engine and severity filters and the
 * pagination are sent to the API, and the total is the count of the
 * *matching* findings, not of the page. The detail panel shows the
 * engine's observation and nothing that rewrites it — the analyst's
 * conclusion is recorded beside the finding, never inside it.
 */
export default function FindingsPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);

  return (
    <React.Suspense
      fallback={
        <PageBody>
          <StatePanel kind="loading" title="Loading the findings…" />
        </PageBody>
      }
    >
      <FindingsView caseId={caseId} />
    </React.Suspense>
  );
}

function FindingsView({ caseId }: { caseId: string }) {
  const router = useRouter();
  const searchParams = useSearchParams();

  const jobs = useJobs({ case_id: caseId, limit: 50 });
  const [engine, setEngine] = React.useState("");
  const [severity, setSeverity] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const limit = 50;

  // The job and the selected finding live in the URL, so a finding is
  // linkable and a reload lands on the same view.
  const jobId = searchParams.get("job") ?? jobs.data?.items[0]?.id ?? "";

  const findings = useFindings(jobId, {
    engine: engine || undefined,
    severity: severity || undefined,
    limit,
    offset,
  });
  const groups = useFindingGroups(jobId);

  const selectedId = searchParams.get("finding");
  const selected = findings.data?.items.find(
    (finding) => finding.finding_id === selectedId,
  );

  const selectFinding = (findingId: string | null) => {
    const next = new URLSearchParams(searchParams.toString());
    if (findingId) next.set("finding", findingId);
    else next.delete("finding");
    router.replace(
      `/cases/${encodeURIComponent(caseId)}/findings?${next.toString()}`,
    );
  };

  const selectJob = (value: string) => {
    setOffset(0);
    const next = new URLSearchParams(searchParams.toString());
    next.set("job", value);
    next.delete("finding");
    router.replace(
      `/cases/${encodeURIComponent(caseId)}/findings?${next.toString()}`,
    );
  };

  const engines = React.useMemo(() => {
    const names = new Set<string>();
    for (const group of groups.data?.items ?? []) {
      for (const member of group.members ?? []) names.add(member.engine);
    }
    return [...names].sort();
  }, [groups.data]);

  return (
    <PageBody>
      <section aria-labelledby="finding-filters" className="space-y-2">
        <SectionHeading id="finding-filters">Findings</SectionHeading>
        <div className="flex flex-wrap items-end gap-3 rounded border border-border bg-surface-raised p-3">
          <div className="min-w-[220px] space-y-1">
            <label htmlFor="finding-job" className="text-xs font-medium">
              Analysis run
            </label>
            <Select value={jobId} onValueChange={selectJob}>
              <SelectTrigger id="finding-job">
                <SelectValue placeholder="Choose a run…" />
              </SelectTrigger>
              <SelectContent>
                {(jobs.data?.items ?? []).map((job) => (
                  <SelectItem key={job.id} value={job.id}>
                    {job.id.slice(0, 8)} — {job.status} —{" "}
                    {job.tasks.map((task) => task.engine).join(", ") ||
                      "no engine"}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="min-w-[160px] space-y-1">
            <label htmlFor="finding-engine" className="text-xs font-medium">
              Engine
            </label>
            <Select
              value={engine || "all"}
              onValueChange={(value) => {
                setEngine(value === "all" ? "" : value);
                setOffset(0);
              }}
            >
              <SelectTrigger id="finding-engine">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Every engine</SelectItem>
                {engines.map((name) => (
                  <SelectItem key={name} value={name}>
                    {name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="min-w-[160px] space-y-1">
            <label htmlFor="finding-severity" className="text-xs font-medium">
              Severity
            </label>
            <Select
              value={severity || "all"}
              onValueChange={(value) => {
                setSeverity(value === "all" ? "" : value);
                setOffset(0);
              }}
            >
              <SelectTrigger id="finding-severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Every severity</SelectItem>
                {SEVERITIES.map((value) => (
                  <SelectItem key={value} value={value}>
                    {humanise(value)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <p className="flex items-center gap-1.5 text-2xs text-muted-foreground">
            <Filter className="h-3 w-3" aria-hidden="true" />
            The filters and the pagination are applied by the API, and the total
            below is the count of the matching findings.
          </p>
        </div>
      </section>

      {!jobId ? (
        <StatePanel
          kind={jobs.isPending ? "loading" : "empty"}
          title={
            jobs.isPending
              ? "Loading the analysis runs…"
              : "There is no analysis run to show findings for."
          }
          description={
            jobs.isPending
              ? undefined
              : "Findings belong to an analysis run. Start one, and its findings will appear here."
          }
        />
      ) : findings.isPending ? (
        <StatePanel kind="loading" title="Loading the findings…" />
      ) : findings.error ? (
        <StatePanel
          kind={
            findings.error instanceof ApiError &&
            findings.error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={
            findings.error instanceof ApiError
              ? findings.error.displayMessage
              : "The findings could not be loaded."
          }
          action={
            findings.error instanceof ApiError && findings.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void findings.refetch() }
              : undefined
          }
        />
      ) : findings.data.total === 0 ? (
        <StatePanel
          kind="empty"
          title="No finding matches this query."
          description="The run produced no finding for this filter. If the engine did not run, the coverage view says so; this view only says that there is nothing here."
        />
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
          <div className="space-y-2">
            <div className="rounded border border-border bg-surface-raised">
              <Table>
                <caption className="sr-only">
                  The findings of the selected run, filtered and paginated by
                  the API.
                </caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Finding</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Engine</TableHead>
                    <TableHead>Classification</TableHead>
                    <TableHead>Disposition</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {findings.data.items.map((finding) => (
                    <TableRow
                      key={finding.id}
                      data-selected={finding.finding_id === selectedId}
                    >
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => selectFinding(finding.finding_id)}
                          aria-pressed={finding.finding_id === selectedId}
                          className="text-left dt-focus-ring rounded"
                        >
                          <span className="block text-sm font-medium text-foreground">
                            {finding.title}
                          </span>
                          <span className="dt-mono block text-2xs text-muted-foreground">
                            {finding.rule_id}
                          </span>
                        </button>
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={finding.severity} />
                        {finding.confidence !== null ? (
                          <span className="ml-1 text-2xs tabular-nums text-muted-foreground">
                            conf {finding.confidence.toFixed(2)}
                          </span>
                        ) : (
                          <span className="ml-1 text-2xs text-muted-foreground">
                            conf not reported
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <span className="dt-mono text-xs">
                          {finding.engine}
                        </span>
                        <span className="block text-2xs text-muted-foreground">
                          {finding.engine_version}
                        </span>
                      </TableCell>
                      <TableCell>
                        <ProvenanceBadge
                          provenance={finding.evidence_classification}
                          label={
                            EVIDENCE_CLASSIFICATION_LABELS[
                              finding.evidence_classification
                            ] ?? humanise(finding.evidence_classification)
                          }
                        />
                        <span className="mt-0.5 block text-2xs text-muted-foreground">
                          {humanise(finding.evidence_strength)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge variant="neutral">
                          {DISPOSITION_LABELS[finding.triage_status] ??
                            humanise(finding.triage_status)}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <Pagination
              total={findings.data.total}
              offset={offset}
              limit={limit}
              itemCount={findings.data.items.length}
              onOffsetChange={setOffset}
              itemLabel="findings"
            />
          </div>

          <aside aria-label="Finding detail" className="min-w-0">
            {selected ? (
              <FindingDetail
                finding={selected}
                jobId={jobId}
                caseId={caseId}
                onClose={() => selectFinding(null)}
              />
            ) : (
              <StatePanel
                kind="empty"
                title="No finding is selected."
                description="Choose a finding to see what the engine observed, where it observed it, and what the analyst concluded about it."
              />
            )}
          </aside>
        </div>
      )}
    </PageBody>
  );
}

/**
 * The finding detail.
 *
 * Everything in it is either the engine's own record or the analyst's
 * own recorded conclusion. There is no summary written by the interface,
 * and no score that the interface computed.
 */
function FindingDetail({
  finding,
  jobId,
  caseId,
  onClose,
}: {
  finding: import("@/lib/api/types").Finding;
  jobId: string;
  caseId: string;
  onClose: () => void;
}) {
  const invalidate = useInvalidate();
  const dispositions = useDispositions(jobId);
  const history = (dispositions.data ?? []).filter(
    (entry) => entry.finding_id === finding.finding_id,
  );

  const [status, setStatus] = React.useState("confirmed");
  const [note, setNote] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [problem, setProblem] = React.useState<string | null>(null);

  const reasonRequired = DISPOSITIONS_REQUIRING_A_REASON.includes(
    status as never,
  );

  const submit = useMutation({
    mutationFn: () =>
      disposeFinding(jobId, finding.finding_id, {
        status,
        note: note.trim() ? note.trim() : null,
        reason: reason.trim() ? reason.trim() : null,
      }),
    onSuccess: () => {
      setProblem(null);
      setNote("");
      setReason("");
      void invalidate("dispositions");
      void invalidate("findings");
    },
    onError: (error) => {
      setProblem(
        error instanceof ApiError
          ? error.displayMessage
          : "The disposition was not recorded.",
      );
    },
  });

  return (
    <div className="space-y-3 rounded border border-border bg-surface-raised">
      <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">{finding.title}</h3>
          <p className="dt-mono mt-0.5 break-all text-2xs text-muted-foreground">
            {finding.rule_id}
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>

      <div className="space-y-3 px-3 pb-3">
        <div className="flex flex-wrap gap-1">
          <SeverityBadge severity={finding.severity} />
          <ProvenanceBadge
            provenance={finding.evidence_classification}
            label={
              EVIDENCE_CLASSIFICATION_LABELS[finding.evidence_classification] ??
              humanise(finding.evidence_classification)
            }
          />
          <Badge variant="neutral">
            {humanise(finding.evidence_strength)} evidence
          </Badge>
        </div>

        {finding.description ? (
          <p className="text-xs leading-relaxed text-foreground">
            {finding.description}
          </p>
        ) : null}

        <DetailList
          items={[
            {
              term: "Engine",
              value: `${finding.engine} ${finding.engine_version}`,
              mono: true,
            },
            {
              term: "Rule",
              value: `${finding.rule_id}${finding.rule_version ? ` (${finding.rule_version})` : ""}${
                finding.ruleset_version
                  ? ` · ruleset ${finding.ruleset_version}`
                  : ""
              }`,
              mono: true,
            },
            {
              term: "Issue key",
              value: finding.issue_key,
              mono: true,
            },
            {
              term: "Confidence",
              value:
                finding.confidence === null
                  ? "Not reported by the engine"
                  : finding.confidence.toFixed(2),
            },
            {
              term: "Source artifact",
              value: (
                <HashValue
                  value={finding.source_artifact_sha256}
                  label="SHA-256"
                />
              ),
            },
            {
              term: "Source location",
              value:
                formatSourceLocation(finding.source_location) ??
                "Not recorded by the engine",
              mono: Boolean(finding.source_location),
            },
            {
              term: "Observed at",
              value: finding.observed_at,
              mono: true,
            },
            {
              term: "Contract",
              value: `${finding.contract_version} · normalizer ${finding.normalizer_version}`,
              mono: true,
            },
            {
              term: "Raw output",
              value: finding.raw_output_sha256 ? (
                <HashValue
                  value={finding.raw_output_sha256}
                  label="raw output SHA-256"
                />
              ) : (
                "Not recorded"
              ),
            },
          ]}
        />

        {finding.evidence.length > 0 ? (
          <div className="space-y-2">
            <SectionHeading>Supporting evidence</SectionHeading>
            {finding.evidence.map((evidence) => {
              const location = formatSourceLocation(evidence.location);
              return (
                <div
                  key={evidence.identifier}
                  className="rounded border border-code-border bg-code-bg p-2"
                >
                  <p className="dt-mono text-2xs text-code">
                    {evidence.type} · {evidence.identifier}
                  </p>
                  {location ? (
                    <p className="dt-mono mt-1 text-2xs text-code">
                      {location}
                    </p>
                  ) : null}
                  {evidence.description ? (
                    <p className="mt-1 text-2xs text-muted-foreground">
                      {evidence.description}
                    </p>
                  ) : null}
                  {Object.keys(evidence.data).length > 0 ? (
                    <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all text-2xs text-code">
                      {JSON.stringify(evidence.data, null, 2)}
                    </pre>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : (
          <Callout title="No evidence excerpt">
            The engine recorded this finding without an evidence reference. The
            finding exists; there is nothing to point at.
          </Callout>
        )}

        {finding.remediation ? (
          <div className="space-y-1">
            <SectionHeading>Remediation</SectionHeading>
            <p className="text-xs leading-relaxed text-foreground">
              {finding.remediation}
            </p>
          </div>
        ) : null}

        {finding.mitre_attack.length > 0 ? (
          <DetailList
            columns={1}
            items={[
              {
                term: "ATT&CK",
                value: finding.mitre_attack.join(", "),
                mono: true,
              },
            ]}
          />
        ) : null}

        {history.length > 0 ? (
          <div className="space-y-1">
            <SectionHeading>Disposition history</SectionHeading>
            <ul className="space-y-1">
              {history.map((entry) => (
                <li
                  key={entry.id}
                  className="rounded border border-border bg-surface-muted px-2 py-1.5 text-2xs"
                >
                  <span className="font-medium text-foreground">
                    {DISPOSITION_LABELS[entry.status] ?? humanise(entry.status)}
                  </span>
                  {entry.previous_status ? (
                    <span className="text-muted-foreground">
                      {" "}
                      (was{" "}
                      {DISPOSITION_LABELS[entry.previous_status] ??
                        humanise(entry.previous_status)}
                      )
                    </span>
                  ) : null}
                  <span className="text-muted-foreground">
                    {" "}
                    — {entry.actor}, {entry.created_at}
                  </span>
                  {entry.reason ? (
                    <p className="mt-0.5 text-muted-foreground">
                      Reason: {entry.reason}
                    </p>
                  ) : null}
                  {entry.note ? (
                    <p className="mt-0.5 text-muted-foreground">
                      Note: {entry.note}
                    </p>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <form
          className="space-y-2 rounded border border-border bg-surface-muted p-2"
          onSubmit={(event) => {
            event.preventDefault();
            setProblem(null);
            if (reasonRequired && !reason.trim()) {
              setProblem(
                "A rejection and an acceptance have to be justified: the API requires a reason.",
              );
              return;
            }
            submit.mutate();
          }}
        >
          <SectionHeading>Record a disposition</SectionHeading>
          <p className="text-2xs text-muted-foreground">
            The finding is not modified. The decision is a record beside it, and
            a change of mind is a new record that names the one it replaced.
          </p>

          {problem ? <StatePanel kind="error" title={problem} /> : null}

          <Field id="disposition-status" label="Conclusion" required>
            {(props) => (
              <select
                {...props}
                id="disposition-status"
                value={status}
                onChange={(event) => setStatus(event.target.value)}
                className="h-8 w-full rounded border border-border bg-background px-2 text-sm dt-focus-ring"
              >
                <option value="confirmed">
                  Confirmed — the finding is real
                </option>
                <option value="rejected">
                  Rejected — it is a false positive
                </option>
                <option value="accepted_risk">Accepted risk</option>
                <option value="reopened">
                  Reopened — the conclusion no longer holds
                </option>
              </select>
            )}
          </Field>

          <Field
            id="disposition-reason"
            label="Reason"
            required={reasonRequired}
            error={
              reasonRequired && !reason.trim() ? "A reason is required." : null
            }
          >
            {(props) => (
              <Input
                {...props}
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder="Why this conclusion"
              />
            )}
          </Field>

          <Field id="disposition-note" label="Note">
            {(props) => (
              <Textarea
                {...props}
                value={note}
                onChange={(event) => setNote(event.target.value)}
                rows={2}
                placeholder="Anything the next analyst should know"
              />
            )}
          </Field>

          <Button type="submit" size="sm" disabled={submit.isPending}>
            {submit.isPending ? "Recording…" : "Record the disposition"}
          </Button>
        </form>

        <p className="flex items-start gap-1.5 text-2xs text-muted-foreground">
          <ShieldQuestion
            className="mt-0.5 h-3 w-3 shrink-0"
            aria-hidden="true"
          />
          This panel shows what one engine reported. A grouping across engines
          is shown in the run&rsquo;s finding groups, and a common indicator is
          not proof of a common author.
        </p>
        <p>
          <Link
            href={`/cases/${encodeURIComponent(caseId)}/analysis`}
            className="text-xs text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
          >
            Back to the analysis run
          </Link>
          {" · "}
          <a
            href={`/api/v1/analysis/jobs/${encodeURIComponent(jobId)}/findings/${encodeURIComponent(
              finding.finding_id,
            )}`}
            className="inline-flex items-center gap-1 text-xs text-primary underline-offset-2 hover:underline dt-focus-ring rounded"
          >
            The raw finding record
            <ExternalLink className="h-3 w-3" aria-hidden="true" />
          </a>
        </p>
      </div>
    </div>
  );
}
