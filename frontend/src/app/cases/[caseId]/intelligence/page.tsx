"use client";

import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import {
  CheckCircle2,
  Database,
  Download,
  Globe2,
  KeyRound,
  Play,
  ScanSearch,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Input, Textarea } from "@/components/ui/input";
import { Field } from "@/components/ui/label";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { Callout, StatePanel } from "@/components/forensic/state-panel";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import {
  activateIntelSnapshot,
  activateYaraPack,
  createYaraPack,
  importIntelSnapshot,
  intelExportUrl,
  intelStixExportUrl,
  lookupIntelIndicator,
  purgeIntelCache,
  runRetention,
  snapshotStixExportUrl,
  updateIntelProvider,
} from "@/lib/api/endpoints";
import {
  useIntelActiveSnapshot,
  useIntelMatches,
  useIntelProviders,
  useIntelQueries,
  useIntelSnapshots,
  useInvalidate,
  useRetentionPreview,
  useSession,
  useYaraPacks,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { humanise } from "@/lib/api/vocabulary";
import { useCaseId } from "@/lib/use-case-id";
import type {
  IntelLookup,
  IntelMatch,
  IntelProvider,
  IntelQuery,
  IntelSnapshot,
  RetentionPreview,
  RetentionRun as RetentionRunResult,
  YaraPack,
} from "@/lib/api/types";

const LOOKUP_TYPES = ["sha256", "url", "domain", "ipv4", "ipv6"] as const;

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.displayMessage : fallback;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatBytes(value: number): string {
  if (!Number.isFinite(value)) return "Unavailable";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

function shortDigest(value: string | null | undefined): string {
  return value ? `${value.slice(0, 16)}…` : "Not recorded";
}

function queryErrorKind(error: unknown) {
  return error instanceof ApiError && error.isUnauthenticated
    ? "unauthorized"
    : "error";
}

export default function IntelligencePage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);
  const session = useSession();
  const admin = session.session?.roles.includes("admin") ?? false;

  return (
    <PageBody>
      <Callout title="Intelligence is advisory context, never evidence">
        Offline matches cite the indicator that matched, the snapshot it came
        from and the case indicator that observed it. They do not change the
        evidence, the findings or the triage score. An external provider miss is
        not a benign verdict, and a stale answer is not a current one.
      </Callout>

      <div className="grid gap-4 xl:grid-cols-2">
        <OfflineMatchSection caseId={caseId} />
        <SnapshotSection admin={admin} />
      </div>

      <ProviderSection admin={admin} />
      <LookupSection caseId={caseId} />
      <QueryHistorySection caseId={caseId} />

      <div className="grid gap-4 xl:grid-cols-2">
        <YaraSection admin={admin} />
        <RetentionSection caseId={caseId} admin={admin} />
      </div>
    </PageBody>
  );
}

function OfflineMatchSection({ caseId }: { caseId: string }) {
  const matches = useIntelMatches(caseId);

  return (
    <section aria-labelledby="intel-matches" className="min-w-0 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <SectionHeading id="intel-matches">
          Offline indicator matches
        </SectionHeading>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => void matches.refetch()}
          disabled={matches.isFetching}
        >
          <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
          {matches.isFetching ? "Checking…" : "Re-check"}
        </Button>
      </div>

      {matches.isPending ? (
        <StatePanel kind="loading" title="Matching the case indicators…" />
      ) : matches.error ? (
        <StatePanel
          kind={queryErrorKind(matches.error)}
          title={errorMessage(
            matches.error,
            "The offline matches could not be read.",
          )}
          action={
            matches.error instanceof ApiError && matches.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void matches.refetch() }
              : undefined
          }
        />
      ) : matches.data.status === "not_queried" || !matches.data.snapshot ? (
        <StatePanel
          kind="unavailable"
          title={
            matches.data.snapshot
              ? "No case indicators were available to match."
              : "No offline snapshot is active."
          }
          description={
            matches.data.detail ??
            "No indicator comparison was performed. That is not an empty match set and it is not a negative result."
          }
        />
      ) : matches.data.status === "miss" ? (
        <StatePanel
          kind="empty"
          title="No indicator matched the active snapshot."
          description="A miss here only means the active snapshot did not contain the case indicators. It is not a benign verdict, and the snapshot's coverage and validity still apply."
        />
      ) : (
        <div className="space-y-2">
          {matches.data.status === "stale" ? (
            <StatePanel
              kind="stale"
              title="The active intelligence is stale."
              description={
                matches.data.detail ??
                "The active snapshot or a matched indicator is outside its validity window. These matches are not a current answer."
              }
            />
          ) : null}
          <div className="rounded border border-border bg-surface-raised px-3 py-2">
            <p className="flex flex-wrap items-center gap-2 text-xs">
              <Badge
                variant={
                  matches.data.status === "stale"
                    ? "statusPartial"
                    : "statusSucceeded"
                }
              >
                {matches.data.status === "stale" ? "Stale" : "Hit"}
              </Badge>
              <span className="text-muted-foreground">
                {matches.data.matches.length} indicator match
                {matches.data.matches.length === 1 ? "" : "es"} in{" "}
                <span className="font-medium text-foreground">
                  {matches.data.snapshot.name}
                </span>
              </span>
            </p>
            <p className="mt-1 text-2xs text-muted-foreground">
              Source {matches.data.snapshot.source}{" "}
              {matches.data.snapshot.source_version} · licence{" "}
              {matches.data.snapshot.license} · valid until{" "}
              {formatDate(matches.data.snapshot.valid_until)}
            </p>
          </div>
          <div className="overflow-x-auto rounded border border-border bg-surface-raised">
            <MatchTable matches={matches.data.matches} />
          </div>
        </div>
      )}
    </section>
  );
}

function MatchTable({ matches }: { matches: IntelMatch[] }) {
  return (
    <Table>
      <caption className="sr-only">
        Case indicators that matched the active offline snapshot.
      </caption>
      <TableHeader>
        <TableRow>
          <TableHead>Observed</TableHead>
          <TableHead>Indicator</TableHead>
          <TableHead>Snapshot record</TableHead>
          <TableHead>Confidence</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {matches.map((match) => (
          <TableRow key={`${match.node_id}-${match.stix_id}`}>
            <TableCell>
              <span className="dt-mono block break-all text-xs">
                {match.observed_label}
              </span>
              <span className="text-2xs text-muted-foreground">
                {match.finding_id ?? "No finding id"}
              </span>
            </TableCell>
            <TableCell>
              <Badge variant="outline">{match.indicator_type}</Badge>
              <span className="mt-1 block break-all font-mono text-2xs">
                {match.indicator_value}
              </span>
            </TableCell>
            <TableCell>
              <span className="block text-xs">
                {match.indicator_name ?? "Unnamed indicator"}
              </span>
              <span className="block break-all text-2xs text-muted-foreground">
                {match.stix_id}
              </span>
              {match.labels.length > 0 ? (
                <span className="mt-1 flex flex-wrap gap-1">
                  {match.labels.map((label) => (
                    <Badge key={label} variant="neutral">
                      {label}
                    </Badge>
                  ))}
                </span>
              ) : null}
            </TableCell>
            <TableCell>
              {match.confidence === null ? (
                <span className="text-xs text-muted-foreground">
                  Not reported
                </span>
              ) : (
                <span className="text-xs tabular-nums">{match.confidence}</span>
              )}
              <span className="mt-1 block text-2xs text-muted-foreground">
                valid until {formatDate(match.valid_until)}
              </span>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function SnapshotSection({ admin }: { admin: boolean }) {
  const snapshots = useIntelSnapshots({ limit: 25 });
  const invalidate = useInvalidate();
  const activate = useMutation({
    mutationFn: (snapshotId: string) => activateIntelSnapshot(snapshotId),
    onSuccess: () => {
      void invalidate(
        "intel-snapshots",
        "intel-active-snapshot",
        "intel-matches",
      );
    },
  });

  return (
    <section aria-labelledby="intel-snapshots" className="min-w-0 space-y-2">
      <SectionHeading id="intel-snapshots">
        Offline intelligence snapshots
      </SectionHeading>
      {!admin ? (
        <Callout title="Read-only">
          Importing, activating and replacing a snapshot requires the
          administrator role. This section shows the snapshots the deployment
          holds.
        </Callout>
      ) : null}

      {snapshots.isPending ? (
        <StatePanel kind="loading" title="Loading the snapshots…" />
      ) : snapshots.error ? (
        <StatePanel
          kind={queryErrorKind(snapshots.error)}
          title={errorMessage(
            snapshots.error,
            "The snapshots could not be read.",
          )}
        />
      ) : snapshots.data.items.length === 0 ? (
        <StatePanel
          kind="empty"
          title="No offline snapshot has been imported."
          description="Offline matching is unavailable until a licensed STIX bundle is imported and activated."
        />
      ) : (
        <div className="overflow-x-auto rounded border border-border bg-surface-raised">
          <Table>
            <caption className="sr-only">
              The imported intelligence snapshots, newest first.
            </caption>
            <TableHeader>
              <TableRow>
                <TableHead>Snapshot</TableHead>
                <TableHead>Indicators</TableHead>
                <TableHead>Validity</TableHead>
                <TableHead>State</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {snapshots.data.items.map((snapshot) => (
                <TableRow key={snapshot.snapshot_id}>
                  <TableCell>
                    <span className="block text-xs font-medium">
                      {snapshot.name}
                    </span>
                    <span className="block text-2xs text-muted-foreground">
                      {snapshot.source} {snapshot.source_version} ·{" "}
                      {snapshot.license}
                    </span>
                    <HashValue
                      value={snapshot.bundle_sha256}
                      label="bundle SHA-256"
                      copyable={false}
                    />
                  </TableCell>
                  <TableCell>
                    <span className="text-xs tabular-nums">
                      {snapshot.indicator_count}
                    </span>
                    <span className="block text-2xs text-muted-foreground">
                      {snapshot.skipped_count} skipped of{" "}
                      {snapshot.object_count} objects
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="block text-2xs text-muted-foreground">
                      from {formatDate(snapshot.valid_from)}
                    </span>
                    <span className="block text-2xs text-muted-foreground">
                      until {formatDate(snapshot.valid_until)}
                    </span>
                  </TableCell>
                  <TableCell>
                    {snapshot.active ? (
                      <Badge variant="statusSucceeded">Active</Badge>
                    ) : (
                      <Badge variant="statusSkipped">Inactive</Badge>
                    )}
                    {!snapshot.active ? (
                      <Button
                        size="sm"
                        variant="outline"
                        className="mt-1 flex"
                        disabled={!admin || activate.isPending}
                        title={
                          admin
                            ? "Make this snapshot the one used for offline matching."
                            : "Only an administrator can activate a snapshot."
                        }
                        onClick={() => activate.mutate(snapshot.snapshot_id)}
                      >
                        {activate.isPending ? "Activating…" : "Activate"}
                      </Button>
                    ) : null}
                    {admin ? (
                      <Button
                        asChild
                        size="sm"
                        variant="ghost"
                        className="mt-1 flex"
                      >
                        <a
                          href={snapshotStixExportUrl(snapshot.snapshot_id)}
                          download
                          title="Download this snapshot in DroidTrace's bounded STIX 2.1 export profile."
                        >
                          <Download
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          STIX
                        </a>
                      </Button>
                    ) : null}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {!admin ? (
        <p className="text-2xs text-muted-foreground">
          Activation is disabled because your session does not carry the
          administrator role.
        </p>
      ) : null}
      {activate.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            activate.error,
            "The snapshot was not activated.",
          )}
        />
      ) : null}

      <SnapshotImportPanel admin={admin} />
    </section>
  );
}

function SnapshotImportPanel({ admin }: { admin: boolean }) {
  const invalidate = useInvalidate();
  const formRef = React.useRef<HTMLFormElement>(null);
  const [file, setFile] = React.useState<File | null>(null);
  const [name, setName] = React.useState("");
  const [source, setSource] = React.useState("");
  const [sourceVersion, setSourceVersion] = React.useState("");
  const [license, setLicense] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [expectedSha, setExpectedSha] = React.useState("");
  const [activate, setActivate] = React.useState(false);
  const [fileKey, setFileKey] = React.useState(0);

  const complete =
    Boolean(file) &&
    name.trim().length > 0 &&
    source.trim().length > 0 &&
    sourceVersion.trim().length > 0 &&
    license.trim().length > 0 &&
    notes.trim().length > 0;

  const mutation = useMutation({
    mutationFn: () => {
      if (!file) throw new Error("A STIX bundle is required.");
      return importIntelSnapshot(file, {
        name: name.trim(),
        source: source.trim(),
        source_version: sourceVersion.trim(),
        license: license.trim(),
        redistribution_notes: notes.trim(),
        expected_sha256: expectedSha.trim() || undefined,
        activate,
      });
    },
    onSuccess: () => {
      void invalidate(
        "intel-snapshots",
        "intel-active-snapshot",
        "intel-matches",
      );
      formRef.current?.reset();
      setFile(null);
      setName("");
      setSource("");
      setSourceVersion("");
      setLicense("");
      setNotes("");
      setExpectedSha("");
      setActivate(false);
      setFileKey((key) => key + 1);
    },
  });

  return (
    <div className="space-y-2 rounded border border-border bg-surface-raised p-3">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
        Import a STIX 2.1 bundle
      </h3>
      <p className="text-xs text-muted-foreground">
        The bundle is validated, digested and stored as imported evidence. A
        bundle that was already imported is not duplicated. Importing never
        silently changes the active snapshot.
      </p>
      {!admin ? (
        <p className="text-2xs text-muted-foreground">
          Import is disabled because your session does not carry the
          administrator role.
        </p>
      ) : null}
      <form
        ref={formRef}
        className="space-y-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (!complete || !admin) return;
          mutation.mutate();
        }}
      >
        <fieldset disabled={!admin} className="space-y-3">
          <Field
            id="snapshot-file"
            label="STIX bundle"
            required
            description="A STIX 2.1 JSON bundle. The API enforces its size and object limits."
          >
            {(props) => (
              <Input
                {...props}
                key={fileKey}
                type="file"
                accept=".json,application/json"
                onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              />
            )}
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field id="snapshot-name" label="Snapshot name" required>
              {(props) => (
                <Input
                  {...props}
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="Example feed — October"
                />
              )}
            </Field>
            <Field id="snapshot-source" label="Snapshot source" required>
              {(props) => (
                <Input
                  {...props}
                  value={source}
                  onChange={(event) => setSource(event.target.value)}
                  placeholder="Feed publisher"
                />
              )}
            </Field>
            <Field
              id="snapshot-source-version"
              label="Snapshot source version"
              required
            >
              {(props) => (
                <Input
                  {...props}
                  value={sourceVersion}
                  onChange={(event) => setSourceVersion(event.target.value)}
                  placeholder="2026.10"
                />
              )}
            </Field>
            <Field id="snapshot-license" label="Snapshot licence" required>
              {(props) => (
                <Input
                  {...props}
                  value={license}
                  onChange={(event) => setLicense(event.target.value)}
                  placeholder="The feed's redistribution licence"
                />
              )}
            </Field>
          </div>
          <Field
            id="snapshot-notes"
            label="Redistribution notes"
            required
            description="What the licence permits this deployment to keep and share."
          >
            {(props) => (
              <Textarea
                {...props}
                value={notes}
                onChange={(event) => setNotes(event.target.value)}
                rows={2}
              />
            )}
          </Field>
          <Field
            id="snapshot-sha"
            label="Expected SHA-256 (optional)"
            description="When supplied, the API refuses a bundle whose digest differs."
          >
            {(props) => (
              <Input
                {...props}
                value={expectedSha}
                onChange={(event) => setExpectedSha(event.target.value)}
                placeholder="64 hexadecimal characters"
              />
            )}
          </Field>
          <label className="flex items-start gap-2 text-sm text-foreground">
            <input
              type="checkbox"
              checked={activate}
              onChange={(event) => setActivate(event.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded border-border dt-focus-ring"
            />
            <span>
              Activate after import
              <span className="block text-xs text-muted-foreground">
                Makes this snapshot the one offline matching uses. Existing
                evidence is not rewritten.
              </span>
            </span>
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" disabled={!complete || mutation.isPending}>
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              {mutation.isPending ? "Importing…" : "Import snapshot"}
            </Button>
            {!complete ? (
              <span className="text-2xs text-muted-foreground">
                A file and all required metadata are needed.
              </span>
            ) : null}
          </div>
        </fieldset>
      </form>
      {mutation.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(mutation.error, "The snapshot was not imported.")}
          description="Nothing was activated. The existing snapshot and its matches are unchanged."
        />
      ) : null}
      {mutation.data ? (
        <StatePanel
          kind="empty"
          title={
            mutation.data.created
              ? "The snapshot was imported."
              : "This exact bundle was already imported."
          }
          description={
            mutation.data.created
              ? `Snapshot ${mutation.data.snapshot.snapshot_id} holds ${mutation.data.snapshot.indicator_count} indicators.${mutation.data.snapshot.active ? " It is now active." : " It is not active."}`
              : `Snapshot ${mutation.data.snapshot.snapshot_id} already existed. Nothing was duplicated.`
          }
        />
      ) : null}
    </div>
  );
}

function ProviderSection({ admin }: { admin: boolean }) {
  const providers = useIntelProviders();

  return (
    <section aria-labelledby="intel-providers" className="space-y-2">
      <SectionHeading id="intel-providers">
        External lookup providers
      </SectionHeading>
      <Callout title="Disabled by default">
        A provider is contacted only after an administrator enables it, its
        credential is configured, deployment egress is enabled, and an analyst
        consents per lookup. A hash or indicator lookup never sends the sample
        bytes.
      </Callout>
      {!admin ? (
        <p className="text-2xs text-muted-foreground">
          Enabling or disabling a provider is disabled because your session does
          not carry the administrator role.
        </p>
      ) : null}
      {providers.isPending ? (
        <StatePanel kind="loading" title="Loading the providers…" />
      ) : providers.error ? (
        <StatePanel
          kind={queryErrorKind(providers.error)}
          title={errorMessage(
            providers.error,
            "The providers could not be read.",
          )}
        />
      ) : providers.data.items.length === 0 ? (
        <StatePanel
          kind="unavailable"
          title="No provider is configured."
          description="Offline intelligence still works. External lookups are unavailable."
        />
      ) : (
        <div className="space-y-2">
          {providers.data.items.map((provider) => (
            <ProviderRow
              key={provider.provider}
              provider={provider}
              admin={admin}
            />
          ))}
        </div>
      )}
    </section>
  );
}

function ProviderRow({
  provider,
  admin,
}: {
  provider: IntelProvider;
  admin: boolean;
}) {
  const invalidate = useInvalidate();
  const [termsAccepted, setTermsAccepted] = React.useState(false);
  const mutation = useMutation({
    mutationFn: (enabled: boolean) =>
      updateIntelProvider(provider.provider, {
        enabled,
        terms_accepted: enabled ? termsAccepted : false,
      }),
    onSuccess: () => {
      setTermsAccepted(false);
      void invalidate("intel-providers");
    },
  });

  const cannotEnableBecause = !admin
    ? "Only an administrator can change a provider policy."
    : !provider.credential_configured
      ? "Configure the provider credential before enabling it."
      : !termsAccepted
        ? "Accept the provider terms before enabling it."
        : null;

  return (
    <div className="rounded border border-border bg-surface-raised p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-sm font-semibold">{provider.provider}</span>
            {provider.enabled ? (
              <Badge variant="statusSucceeded">Enabled</Badge>
            ) : (
              <Badge variant="statusSkipped">Disabled</Badge>
            )}
            {provider.available ? (
              <Badge variant="accent">Lookup ready</Badge>
            ) : (
              <Badge variant="neutral">Not available</Badge>
            )}
            <Badge variant="outline">
              {provider.credential_configured
                ? "Credential configured"
                : "No credential"}
            </Badge>
          </div>
          <p className="text-2xs text-muted-foreground">
            Terms {provider.terms_version} · {provider.license} · supports{" "}
            {provider.supported_query_types.join(", ")}
          </p>
          <p className="text-2xs text-muted-foreground">
            <a
              href={provider.terms_url}
              target="_blank"
              rel="noreferrer"
              className="text-primary underline underline-offset-2"
            >
              Provider terms
            </a>{" "}
            · configuration digest {shortDigest(provider.config_digest)} ·
            updated {formatDate(provider.updated_at)} by {provider.updated_by}
          </p>
          {!provider.available && provider.enabled ? (
            <p className="text-2xs text-status-partial-fg">
              This provider is enabled but cannot currently be reached: the
              deployment has external calls or threat intelligence disabled, or
              the credential is missing.
            </p>
          ) : null}
        </div>
        <div className="flex flex-col items-start gap-1">
          {provider.enabled ? (
            <Button
              size="sm"
              variant="outline"
              disabled={!admin || mutation.isPending}
              onClick={() => mutation.mutate(false)}
              title={
                admin
                  ? "Disable this provider. Cached answers stay until purged."
                  : "Only an administrator can change a provider policy."
              }
            >
              {mutation.isPending ? "Updating…" : "Disable"}
            </Button>
          ) : (
            <>
              <label className="flex max-w-52 items-start gap-1.5 text-2xs text-muted-foreground">
                <input
                  type="checkbox"
                  checked={termsAccepted}
                  onChange={(event) => setTermsAccepted(event.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-border dt-focus-ring"
                />
                Accept the {provider.terms_version} terms
              </label>
              <Button
                size="sm"
                variant="outline"
                disabled={Boolean(cannotEnableBecause) || mutation.isPending}
                onClick={() => mutation.mutate(true)}
                title={cannotEnableBecause ?? "Enable this provider."}
              >
                {mutation.isPending ? "Updating…" : "Enable"}
              </Button>
            </>
          )}
          {cannotEnableBecause && !provider.enabled ? (
            <p className="max-w-52 text-2xs text-muted-foreground">
              {cannotEnableBecause}
            </p>
          ) : null}
        </div>
      </div>
      {mutation.error ? (
        <div className="mt-2">
          <StatePanel
            kind="error"
            title={errorMessage(
              mutation.error,
              "The provider policy was not changed.",
            )}
            description="The provider's previous state stands."
          />
        </div>
      ) : null}
    </div>
  );
}

function LookupSection({ caseId }: { caseId: string }) {
  const providers = useIntelProviders();
  const invalidate = useInvalidate();
  const [providerName, setProviderName] = React.useState("");
  const [queryType, setQueryType] = React.useState<string>("sha256");
  const [value, setValue] = React.useState("");
  const [consent, setConsent] = React.useState(false);
  const [reference, setReference] = React.useState("");
  const [result, setResult] = React.useState<IntelLookup | null>(null);

  const enabledProviders = React.useMemo(
    () => (providers.data?.items ?? []).filter((item) => item.enabled),
    [providers.data?.items],
  );
  const selected =
    enabledProviders.find((item) => item.provider === providerName) ??
    enabledProviders[0] ??
    null;
  const effectiveQueryType = selected?.supported_query_types.includes(queryType)
    ? queryType
    : selected?.supported_query_types[0] ?? "sha256";

  const referenceValid = reference.trim().length >= 8;
  const canLookup =
    Boolean(selected) && value.trim().length > 0 && consent && referenceValid;

  const mutation = useMutation({
    mutationFn: () => {
      if (!selected) throw new Error("A provider is required.");
      return lookupIntelIndicator(caseId, {
        provider: selected.provider,
        query_type: effectiveQueryType,
        value: value.trim(),
        consent,
        consent_reference: reference.trim(),
      });
    },
    onSuccess: (lookup) => {
      setResult(lookup);
      void invalidate("intel-queries");
    },
  });

  return (
    <section aria-labelledby="intel-lookup" className="space-y-2">
      <SectionHeading id="intel-lookup">
        Consented provider lookup
      </SectionHeading>
      <Callout title="Only the lookup value leaves this deployment">
        No APK, DEX, trace bundle, report or evidence payload is sent. The
        request carries one canonical hash or indicator and the provider key.
        The answer is cached for this case only.
      </Callout>

      {providers.isPending ? (
        <StatePanel kind="loading" title="Loading the providers…" />
      ) : providers.error ? (
        <StatePanel
          kind={queryErrorKind(providers.error)}
          title={errorMessage(
            providers.error,
            "The providers could not be read.",
          )}
        />
      ) : enabledProviders.length === 0 ? (
        <StatePanel
          kind="unavailable"
          title="No external provider is enabled."
          description="No lookup can be submitted. Offline matching remains available, and this is not a negative result."
        />
      ) : (
        <form
          className="space-y-3 rounded border border-border bg-surface-raised p-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (!canLookup) return;
            mutation.mutate();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Field id="lookup-provider" label="Provider" required>
              {(props) => (
                <select
                  {...props}
                  value={selected?.provider ?? ""}
                  onChange={(event) => setProviderName(event.target.value)}
                  className="h-8 w-full rounded border border-line-strong bg-background px-2 text-sm text-foreground dt-focus-ring"
                >
                  {enabledProviders.map((provider) => (
                    <option key={provider.provider} value={provider.provider}>
                      {provider.provider}
                      {provider.available ? "" : " (not currently available)"}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field id="lookup-type" label="Query type" required>
              {(props) => (
                <select
                  {...props}
                  value={effectiveQueryType}
                  onChange={(event) => setQueryType(event.target.value)}
                  className="h-8 w-full rounded border border-line-strong bg-background px-2 text-sm text-foreground dt-focus-ring"
                >
                  {(selected?.supported_query_types ?? LOOKUP_TYPES).map(
                    (type) => (
                      <option key={type} value={type}>
                        {type}
                      </option>
                    ),
                  )}
                </select>
              )}
            </Field>
            <Field
              id="lookup-value"
              label="Value"
              required
              description="The exact SHA-256 or canonical indicator to send."
            >
              {(props) => (
                <Input
                  {...props}
                  value={value}
                  onChange={(event) => setValue(event.target.value)}
                  placeholder="hash or indicator"
                />
              )}
            </Field>
          </div>

          <label className="flex items-start gap-2 text-sm text-foreground">
            <input
              type="checkbox"
              checked={consent}
              onChange={(event) => setConsent(event.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded border-border dt-focus-ring"
            />
            <span>
              I consent to sending this value to{" "}
              {selected?.provider ?? "the selected provider"}.
              <span className="block text-xs text-muted-foreground">
                The provider&apos;s terms and data-handling policy apply. Only
                this value is sent, and the consent is recorded in the case
                audit trail.
              </span>
            </span>
          </label>

          <Field
            id="lookup-reference"
            label="Consent reference"
            required
            description="At least 8 characters that identify the approval, ticket or request."
          >
            {(props) => (
              <Input
                {...props}
                value={reference}
                onChange={(event) => setReference(event.target.value)}
                placeholder="ticket-1234"
              />
            )}
          </Field>

          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" disabled={!canLookup || mutation.isPending}>
              <Globe2 className="h-3.5 w-3.5" aria-hidden="true" />
              {mutation.isPending ? "Contacting the provider…" : "Look up"}
            </Button>
            {!canLookup ? (
              <span className="text-2xs text-muted-foreground">
                A value, explicit consent and a reference of at least 8
                characters are required.
              </span>
            ) : null}
          </div>
          {selected && !selected.available ? (
            <Callout tone="warning" title="The provider cannot be reached now">
              The lookup is recorded as disabled or failed, never as a miss. A
              cached answer may still be shown as stale.
            </Callout>
          ) : null}
        </form>
      )}

      {mutation.error ? (
        <StatePanel
          kind={
            mutation.error instanceof ApiError && mutation.error.isForbidden
              ? "unauthorized"
              : "error"
          }
          title={errorMessage(mutation.error, "The lookup was not performed.")}
          description="No provider answer was obtained. That is not a negative result."
        />
      ) : null}
      {result ? <LookupResultCard result={result} /> : null}
    </section>
  );
}

const LOOKUP_TONE: Record<
  string,
  {
    label: string;
    variant:
      | "statusSucceeded"
      | "statusSkipped"
      | "statusPartial"
      | "statusFailed"
      | "neutral";
  }
> = {
  hit: { label: "Hit — advisory record", variant: "statusSucceeded" },
  miss: { label: "Miss — not a benign verdict", variant: "statusSkipped" },
  not_queried: { label: "Not queried", variant: "neutral" },
  disabled: { label: "Provider disabled", variant: "statusSkipped" },
  stale: { label: "Stale cached answer", variant: "statusPartial" },
  rate_limited: { label: "Rate limited", variant: "statusPartial" },
  error: { label: "Provider error", variant: "statusFailed" },
};

function LookupResultCard({ result }: { result: IntelLookup }) {
  const tone = LOOKUP_TONE[result.status] ?? {
    label: humanise(result.status),
    variant: "neutral" as const,
  };
  return (
    <div
      role="status"
      className="space-y-2 rounded border border-border bg-surface-raised p-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={tone.variant}>{tone.label}</Badge>
        <span className="text-xs text-muted-foreground">
          {result.provider} · {result.query_type} · provider version{" "}
          {result.provider_version}
        </span>
        {result.cache_hit ? (
          <Badge variant="neutral">Cached</Badge>
        ) : (
          <Badge variant="neutral">Fresh request</Badge>
        )}
        {result.stale ? <Badge variant="statusPartial">Stale</Badge> : null}
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">
        {result.status === "hit"
          ? "The provider returned a record for this value. It is advisory context; inspect the source and validity before drawing a conclusion."
          : result.status === "miss"
            ? "The provider returned no record. A miss does not mean the sample is benign, and it does not replace local analysis."
            : result.status === "stale"
              ? "This is the last cached answer, not a current provider response. Its expiry has passed or the provider is unavailable."
              : result.status === "disabled"
                ? "The provider was disabled or the deployment forbids external calls. No answer was obtained; this is not a miss."
                : result.status === "rate_limited"
                  ? "The provider refused the request because of a rate limit. No answer was obtained."
                  : "The request did not produce a usable provider answer. This is not a negative result."}
      </p>
      {result.detail ? (
        <p className="text-xs text-status-partial-fg">{result.detail}</p>
      ) : null}
      <DetailList
        columns={2}
        items={[
          { term: "Expires at", value: formatDate(result.expires_at) },
          {
            term: "Summary",
            value: (
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-surface-muted p-2 text-2xs">
                {JSON.stringify(result.summary, null, 2)}
              </pre>
            ),
          },
        ]}
      />
    </div>
  );
}

function QueryHistorySection({ caseId }: { caseId: string }) {
  const queries = useIntelQueries(caseId, { limit: 25 });
  const invalidate = useInvalidate();
  const [reason, setReason] = React.useState("");
  const [purged, setPurged] = React.useState<number | null>(null);
  const purge = useMutation({
    mutationFn: () => purgeIntelCache(caseId, reason.trim()),
    onSuccess: (result) => {
      setPurged(result.purged);
      setReason("");
      void invalidate("intel-queries");
    },
  });

  return (
    <section aria-labelledby="intel-history" className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SectionHeading id="intel-history">
          Provider lookup history
        </SectionHeading>
        <div className="flex flex-wrap items-center gap-2">
          <Button asChild size="sm" variant="outline">
            <a href={intelExportUrl(caseId)} download>
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export intelligence context
            </a>
          </Button>
          <Button asChild size="sm" variant="ghost">
            <a
              href={intelStixExportUrl(caseId)}
              download
              title="Download matches and YARA observations in DroidTrace's bounded STIX 2.1 export profile."
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export STIX
            </a>
          </Button>
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        The history records the query type and value digest, not the raw value.
        The JSON export carries the advisory notice, snapshot licence, matches
        and query digests. The STIX export carries the supported indicator
        subset, advisory matches and YARA rule observations; it does not turn a
        rule match into an indicator or a verdict.
      </p>

      {queries.isPending ? (
        <StatePanel kind="loading" title="Loading the lookup history…" />
      ) : queries.error ? (
        <StatePanel
          kind={queryErrorKind(queries.error)}
          title={errorMessage(
            queries.error,
            "The lookup history could not be read.",
          )}
        />
      ) : queries.data.items.length === 0 ? (
        <StatePanel
          kind="empty"
          title="No provider lookup has been recorded for this case."
          description="Offline matching does not create provider queries."
        />
      ) : (
        <div className="overflow-x-auto rounded border border-border bg-surface-raised">
          <QueryTable queries={queries.data.items} total={queries.data.total} />
        </div>
      )}

      <div className="space-y-2 rounded border border-border bg-surface-raised p-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Purge the cached answers
        </h3>
        <p className="text-xs text-muted-foreground">
          This deletes the encrypted provider answers cached for this case. The
          query history and its audit trail stay. A reason of at least 8
          characters is required.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <Field
            id="cache-purge-reason"
            label="Reason"
            required
            className="min-w-64 flex-1"
          >
            {(props) => (
              <Input
                {...props}
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder="case closed / retention request"
              />
            )}
          </Field>
          <Button
            variant="outline"
            disabled={reason.trim().length < 8 || purge.isPending}
            onClick={() => purge.mutate()}
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            {purge.isPending ? "Purging…" : "Purge cache"}
          </Button>
        </div>
        {purge.error ? (
          <StatePanel
            kind="error"
            title={errorMessage(purge.error, "The cache was not purged.")}
          />
        ) : null}
        {purged !== null ? (
          <p className="text-xs text-muted-foreground">
            Purged {purged} cached answer{purged === 1 ? "" : "s"}.
          </p>
        ) : null}
      </div>
    </section>
  );
}

function QueryTable({
  queries,
  total,
}: {
  queries: IntelQuery[];
  total: number;
}) {
  return (
    <Table>
      <caption className="sr-only">
        External provider lookups recorded for this case.
      </caption>
      <TableHeader>
        <TableRow>
          <TableHead>Provider</TableHead>
          <TableHead>Query</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Consent</TableHead>
          <TableHead>Searched</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {queries.map((query) => (
          <TableRow
            key={`${query.provider}-${query.searched_at}-${query.query_value_digest}`}
          >
            <TableCell>
              <span className="block text-xs">{query.provider}</span>
              <span className="block text-2xs text-muted-foreground">
                version {query.provider_version}
              </span>
            </TableCell>
            <TableCell>
              <Badge variant="outline">{query.query_type}</Badge>
              <span className="mt-1 block break-all font-mono text-2xs">
                {shortDigest(query.query_value_digest)}
              </span>
            </TableCell>
            <TableCell>
              <Badge variant={LOOKUP_TONE[query.status]?.variant ?? "neutral"}>
                {LOOKUP_TONE[query.status]?.label ?? humanise(query.status)}
              </Badge>
              {query.cache_hit ? (
                <span className="mt-1 block text-2xs text-muted-foreground">
                  cached
                </span>
              ) : null}
              {query.stale ? (
                <span className="mt-1 block text-2xs text-status-partial-fg">
                  stale
                </span>
              ) : null}
              {query.error_detail ? (
                <span className="mt-1 block max-w-64 break-words text-2xs text-muted-foreground">
                  {query.error_detail}
                </span>
              ) : null}
            </TableCell>
            <TableCell>
              <span className="text-xs">
                {query.consent_recorded ? "Recorded" : "Not recorded"}
              </span>
              <span className="mt-1 block text-2xs text-muted-foreground">
                {query.duration_ms === null
                  ? "duration not reported"
                  : `${query.duration_ms} ms`}
              </span>
            </TableCell>
            <TableCell>
              <span className="block text-2xs text-muted-foreground">
                {formatDate(query.searched_at)}
              </span>
              <span className="block text-2xs text-muted-foreground">
                expires {formatDate(query.expires_at)}
              </span>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
      {total > queries.length ? (
        <tfoot>
          <TableRow>
            <TableCell colSpan={5} className="text-2xs text-muted-foreground">
              Showing {queries.length} of {total} recorded lookups.
            </TableCell>
          </TableRow>
        </tfoot>
      ) : null}
    </Table>
  );
}

function YaraSection({ admin }: { admin: boolean }) {
  const packs = useYaraPacks({ limit: 25 });
  const invalidate = useInvalidate();
  const [name, setName] = React.useState("");
  const [version, setVersion] = React.useState("");
  const [source, setSource] = React.useState("");
  const [license, setLicense] = React.useState("");
  const [rules, setRules] = React.useState("");

  const create = useMutation({
    mutationFn: () =>
      createYaraPack({
        name: name.trim(),
        version: version.trim(),
        source: source.trim(),
        license: license.trim(),
        rules_text: rules,
      }),
    onSuccess: () => {
      setName("");
      setVersion("");
      setSource("");
      setLicense("");
      setRules("");
      void invalidate("yara-packs");
    },
  });
  const activate = useMutation({
    mutationFn: (packId: string) => activateYaraPack(packId),
    onSuccess: () => void invalidate("yara-packs"),
  });

  const complete =
    name.trim().length > 0 &&
    version.trim().length > 0 &&
    source.trim().length > 0 &&
    license.trim().length > 0 &&
    rules.trim().length > 0;

  return (
    <section aria-labelledby="intel-yara" className="min-w-0 space-y-2">
      <SectionHeading id="intel-yara">YARA rule packs</SectionHeading>
      <Callout title="Stored here, compiled in the worker">
        The API validates and stores the exact rule text. It never compiles or
        scans. The worker fetches the active pack, compiles it in its isolated
        runner and reports the pack id and version with its result. A missing
        active pack makes a YARA request unsupported, not clean.
      </Callout>

      {packs.isPending ? (
        <StatePanel kind="loading" title="Loading the YARA packs…" />
      ) : packs.error ? (
        <StatePanel
          kind={queryErrorKind(packs.error)}
          title={errorMessage(packs.error, "The YARA packs could not be read.")}
        />
      ) : packs.data.items.length === 0 ? (
        <StatePanel
          kind="empty"
          title="No YARA pack exists."
          description="A YARA analysis cannot run until an administrator creates and activates a pack."
        />
      ) : (
        <div className="overflow-x-auto rounded border border-border bg-surface-raised">
          <Table>
            <caption className="sr-only">Versioned YARA rule packs.</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Pack</TableHead>
                <TableHead>Rules</TableHead>
                <TableHead>State</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {packs.data.items.map((pack) => (
                <YaraPackRow
                  key={pack.pack_id}
                  pack={pack}
                  admin={admin}
                  onActivate={() => activate.mutate(pack.pack_id)}
                  activating={activate.isPending}
                />
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {activate.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            activate.error,
            "The YARA pack was not activated.",
          )}
        />
      ) : null}

      <div className="space-y-3 rounded border border-border bg-surface-raised p-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Create a pack
        </h3>
        {!admin ? (
          <p className="text-2xs text-muted-foreground">
            Creating a YARA pack is disabled because your session does not carry
            the administrator role.
          </p>
        ) : null}
        <form
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (!complete || !admin) return;
            create.mutate();
          }}
        >
          <fieldset disabled={!admin} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id="yara-name" label="Pack name" required>
                {(props) => (
                  <Input
                    {...props}
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="Analyst pack"
                  />
                )}
              </Field>
              <Field id="yara-version" label="Pack version" required>
                {(props) => (
                  <Input
                    {...props}
                    value={version}
                    onChange={(event) => setVersion(event.target.value)}
                    placeholder="1.0.0"
                  />
                )}
              </Field>
              <Field id="yara-source" label="Pack source" required>
                {(props) => (
                  <Input
                    {...props}
                    value={source}
                    onChange={(event) => setSource(event.target.value)}
                    placeholder="Where the rules came from"
                  />
                )}
              </Field>
              <Field id="yara-license" label="Pack licence" required>
                {(props) => (
                  <Input
                    {...props}
                    value={license}
                    onChange={(event) => setLicense(event.target.value)}
                    placeholder="Rule redistribution licence"
                  />
                )}
              </Field>
            </div>
            <Field
              id="yara-rules"
              label="Rules"
              required
              description="Exact YARA source. The worker compiles it; the API only checks that it is plausible source."
            >
              {(props) => (
                <Textarea
                  {...props}
                  value={rules}
                  onChange={(event) => setRules(event.target.value)}
                  rows={8}
                  className="font-mono text-xs"
                  placeholder={
                    'rule Example { strings: $a = "x" condition: $a }'
                  }
                />
              )}
            </Field>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={!complete || create.isPending}>
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                {create.isPending ? "Creating…" : "Create pack"}
              </Button>
              {!complete ? (
                <span className="text-2xs text-muted-foreground">
                  A name, version, source, licence and rule text are needed.
                </span>
              ) : null}
            </div>
          </fieldset>
        </form>
        {create.error ? (
          <StatePanel
            kind="error"
            title={errorMessage(create.error, "The YARA pack was not created.")}
          />
        ) : null}
        {create.data ? (
          <StatePanel
            kind="empty"
            title={
              create.data.created
                ? "The YARA pack was created."
                : "An identical rule pack already existed."
            }
            description={
              create.data.created
                ? `Pack ${create.data.pack.pack_id} is inactive until it is activated.`
                : `Pack ${create.data.pack.pack_id} was reused; the rule text is byte-identical.`
            }
          />
        ) : null}
      </div>
    </section>
  );
}

function YaraPackRow({
  pack,
  admin,
  onActivate,
  activating,
}: {
  pack: YaraPack;
  admin: boolean;
  onActivate: () => void;
  activating: boolean;
}) {
  return (
    <TableRow>
      <TableCell>
        <span className="block text-xs font-medium">{pack.name}</span>
        <span className="block text-2xs text-muted-foreground">
          {pack.version} · {pack.source} · {pack.license}
        </span>
      </TableCell>
      <TableCell>
        <HashValue
          value={pack.rules_sha256}
          label="rules SHA-256"
          copyable={false}
        />
      </TableCell>
      <TableCell>
        {pack.status === "active" ? (
          <Badge variant="statusSucceeded">Active</Badge>
        ) : (
          <Badge variant="statusSkipped">Inactive</Badge>
        )}
        {pack.status !== "active" ? (
          <Button
            size="sm"
            variant="outline"
            className="mt-1 flex"
            disabled={!admin || activating}
            onClick={onActivate}
            title={
              admin
                ? "Make this the pack the worker uses."
                : "Only an administrator can activate a YARA pack."
            }
          >
            {activating ? "Activating…" : "Activate"}
          </Button>
        ) : null}
      </TableCell>
    </TableRow>
  );
}

function RetentionSection({
  caseId,
  admin,
}: {
  caseId: string;
  admin: boolean;
}) {
  const preview = useRetentionPreview({ limit: 100 }, admin);
  const invalidate = useInvalidate();
  const [acknowledged, setAcknowledged] = React.useState(false);
  const [runResult, setRunResult] = React.useState<RetentionRunResult | null>(
    null,
  );
  const run = useMutation({
    mutationFn: () => runRetention({ limit: 100 }),
    onSuccess: (result) => {
      setRunResult(result);
      setAcknowledged(false);
      void invalidate("retention-preview", "cases", "case");
    },
  });

  return (
    <section aria-labelledby="intel-lifecycle" className="min-w-0 space-y-2">
      <SectionHeading id="intel-lifecycle">
        Data lifecycle and retention
      </SectionHeading>
      <Callout title="Deletion is permanent and audited">
        The retention workflow removes expired, soft-deleted cases after the
        retention window. A legal hold blocks removal. Every deletion writes a
        tombstone and an audit event; a restore of a tombstoned case is refused.
      </Callout>

      {!admin ? (
        <StatePanel
          kind="unauthorized"
          title="Retention is an administrator operation."
          description="The preview and the run are disabled because your session does not carry the administrator role. Nothing was evaluated and nothing was deleted."
        />
      ) : preview.isPending ? (
        <StatePanel kind="loading" title="Previewing retention candidates…" />
      ) : preview.error ? (
        <StatePanel
          kind={queryErrorKind(preview.error)}
          title={errorMessage(
            preview.error,
            "The retention preview could not be read.",
          )}
        />
      ) : (
        <RetentionPreviewCard
          preview={preview.data}
          acknowledged={acknowledged}
          onAcknowledged={setAcknowledged}
          onRun={() => run.mutate()}
          running={run.isPending}
          caseId={caseId}
        />
      )}

      {run.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(run.error, "The retention run did not complete.")}
          description="Cases that were not deleted remain. Read the API's message before retrying."
        />
      ) : null}
      {runResult ? <RetentionRunCard result={runResult} /> : null}
    </section>
  );
}

function RetentionPreviewCard({
  preview,
  acknowledged,
  onAcknowledged,
  onRun,
  running,
  caseId,
}: {
  preview: RetentionPreview;
  acknowledged: boolean;
  onAcknowledged: (value: boolean) => void;
  onRun: () => void;
  running: boolean;
  caseId: string;
}) {
  return (
    <div className="space-y-3 rounded border border-border bg-surface-raised p-3">
      <DetailList
        columns={2}
        items={[
          { term: "Cases evaluated", value: preview.evaluated_cases },
          { term: "Candidates", value: preview.candidates.length },
          { term: "Skipped — legal hold", value: preview.skipped_legal_hold },
          {
            term: "Skipped — no retention window",
            value: preview.skipped_missing_window,
          },
          {
            term: "Reclaimable bytes",
            value: formatBytes(preview.total_bytes),
          },
        ]}
      />

      {preview.candidates.length === 0 ? (
        <StatePanel
          kind="empty"
          title="No case is eligible for retention deletion."
          description="This is a preview of the current policy, not a claim that every case is retained appropriately."
        />
      ) : (
        <div className="overflow-x-auto rounded border border-border">
          <Table>
            <caption className="sr-only">
              Cases eligible for permanent retention deletion.
            </caption>
            <TableHeader>
              <TableRow>
                <TableHead>Case</TableHead>
                <TableHead>Policy</TableHead>
                <TableHead>Expired</TableHead>
                <TableHead>Artifacts</TableHead>
                <TableHead>Size</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {preview.candidates.map((candidate) => (
                <TableRow key={candidate.case_id}>
                  <TableCell>
                    <span className="block text-xs">{candidate.name}</span>
                    <span className="block break-all font-mono text-2xs">
                      {candidate.case_id}
                    </span>
                  </TableCell>
                  <TableCell>{candidate.retention_policy}</TableCell>
                  <TableCell>{formatDate(candidate.expires_at)}</TableCell>
                  <TableCell>{candidate.artifact_count}</TableCell>
                  <TableCell>
                    {formatBytes(candidate.total_size_bytes)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <div className="space-y-2 border-t border-border pt-2">
        <label className="flex items-start gap-2 text-xs text-foreground">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(event) => onAcknowledged(event.target.checked)}
            className="mt-0.5 h-3.5 w-3.5 rounded border-border dt-focus-ring"
          />
          <span>
            I understand this permanently deletes the listed cases, their
            objects and their derived data.
          </span>
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="destructive"
            disabled={
              !acknowledged || running || preview.candidates.length === 0
            }
            onClick={onRun}
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {running ? "Running…" : "Run retention"}
          </Button>
          {preview.candidates.length === 0 ? (
            <span className="text-2xs text-muted-foreground">
              There is nothing to delete.
            </span>
          ) : !acknowledged ? (
            <span className="text-2xs text-muted-foreground">
              The acknowledgement is required.
            </span>
          ) : null}
        </div>
        <Button asChild size="sm" variant="outline">
          <a href={intelExportUrl(caseId)} download>
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export this case&apos;s intelligence context
          </a>
        </Button>
        <p className="text-2xs text-muted-foreground">
          The export contains the case&apos;s matches, licences and query
          digests. It is not a copy of the original evidence.
        </p>
      </div>
    </div>
  );
}

function RetentionRunCard({ result }: { result: RetentionRunResult }) {
  return (
    <div className="space-y-2 rounded border border-border bg-surface-raised p-3">
      <div className="flex items-center gap-2">
        <CheckCircle2
          className="h-4 w-4 text-status-succeeded-fg"
          aria-hidden="true"
        />
        <h3 className="text-sm font-semibold">Retention run finished</h3>
      </div>
      <p className="text-xs text-muted-foreground">
        Deleted {result.deleted_case_ids.length} case
        {result.deleted_case_ids.length === 1 ? "" : "s"} and{" "}
        {formatBytes(result.total_bytes)} of recorded size.{" "}
        {result.failures.length} failure
        {result.failures.length === 1 ? "" : "s"} reported.
      </p>
      {result.deleted_case_ids.length > 0 ? (
        <ul className="space-y-0.5 text-2xs">
          {result.deleted_case_ids.map((caseId) => (
            <li key={caseId} className="font-mono break-all">
              {caseId}
            </li>
          ))}
        </ul>
      ) : null}
      {result.failures.length > 0 ? (
        <StatePanel
          kind="partial"
          title="Some cases were not deleted."
          description="The failures are listed below. They were not reported as deleted."
        >
          <ul className="space-y-1 text-2xs">
            {result.failures.map((failure, index) => (
              <li key={index} className="font-mono break-all">
                {JSON.stringify(failure)}
              </li>
            ))}
          </ul>
        </StatePanel>
      ) : null}
    </div>
  );
}
