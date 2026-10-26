"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation } from "@tanstack/react-query";
import { Activity, Sparkles } from "lucide-react";

import { Badge, type BadgeProps } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Field } from "@/components/ui/label";
import { PageBody, SectionHeading } from "@/components/forensic/page-header";
import { Callout, StatePanel } from "@/components/forensic/state-panel";
import { DetailList, HashValue } from "@/components/forensic/identifiers";
import { generateAssessment, probeAIHealth } from "@/lib/api/endpoints";
import {
  useAIAnalystStatus,
  useAssessment,
  useAssessments,
  useInvalidate,
  useReports,
} from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";
import { useCaseId } from "@/lib/use-case-id";
import type {
  AIHealth,
  Assessment,
  AssessmentProvenance,
} from "@/lib/api/types";

/**
 * The AI Analyst.
 *
 * Three sections, in the order an analyst needs them: what this deployment
 * *can* do (answered without a network call), whether the configured
 * provider actually works (answered only when asked, once, with consent
 * when the endpoint is external), and the assessments that were generated
 * from this case's saved report.
 *
 * Everything the model produced is labelled with how it relates to the
 * evidence — observed, inferred, hypothesis, unknown, limitation — and
 * everything the citation check refused is shown as a refusal, never as a
 * finding. Nothing here writes to findings, scores, coverage or artifacts.
 */

/** How each provenance value is tinted. The label itself is always shown. */
const PROVENANCE_VARIANT: Record<AssessmentProvenance, BadgeProps["variant"]> =
  {
    observed: "provenanceObserved",
    inferred: "provenanceInferred",
    hypothesis: "provenanceHeuristic",
    unknown: "neutral",
    limitation: "outline",
  };

/** Consent is per operation, so every operation holds its own capture. */
interface ConsentState {
  consent: boolean;
  reference: string;
}

const NO_CONSENT: ConsentState = { consent: false, reference: "" };

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.displayMessage : fallback;
}

function retryAction(query: { error: unknown; refetch: () => unknown }) {
  return query.error instanceof ApiError && query.error.isWorthRetrying
    ? { label: "Try again", onClick: () => void query.refetch() }
    : undefined;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function shortDigest(value: string): string {
  return `${value.slice(0, 16)}…`;
}

/**
 * A citation that resolves to the finding it names.
 *
 * The assessment is generated from one analysis run, so the link carries that
 * run and the finding id: the findings page selects both, which means the
 * analyst lands on the exact evidence instead of a filtered list. Refused
 * statements deliberately do not use this component — their citations may
 * name findings that are not in the report, and a link would imply they do.
 */
function CitationLinks({
  caseId,
  analysisRunId,
  findingIds,
}: {
  caseId: string;
  analysisRunId: string;
  findingIds: string[];
}) {
  if (findingIds.length === 0) return <>no finding citation</>;
  return (
    <>
      {findingIds.map((findingId, index) => (
        <React.Fragment key={`${findingId}-${index}`}>
          {index > 0 ? ", " : null}
          <a
            className="dt-focus-ring underline underline-offset-2"
            href={`/cases/${encodeURIComponent(caseId)}/findings?job=${encodeURIComponent(analysisRunId)}&finding=${encodeURIComponent(findingId)}`}
          >
            {findingId}
          </a>
        </React.Fragment>
      ))}
    </>
  );
}

/**
 * One consent capture: a checkbox and the reference that makes the consent
 * auditable. It is rendered only when the configured endpoint is external.
 */
function ConsentField({
  id,
  value,
  onChange,
  purpose,
}: {
  id: string;
  value: ConsentState;
  onChange: (next: ConsentState) => void;
  purpose: string;
}) {
  return (
    <div className="space-y-2">
      <label className="flex items-start gap-2 text-foreground">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={value.consent}
          onChange={(event) =>
            onChange({ ...value, consent: event.target.checked })
          }
        />
        <span>I consent to this transfer for {purpose}.</span>
      </label>
      <div className="max-w-md">
        <Field
          id={id}
          label={`Consent reference for ${purpose}`}
          description="Recorded in the audit trail with the operation."
          required
        >
          {(props) => (
            <Input
              {...props}
              value={value.reference}
              onChange={(event) =>
                onChange({ ...value, reference: event.target.value })
              }
              placeholder="Ticket or approval reference"
            />
          )}
        </Field>
      </div>
    </div>
  );
}

export default function AIAnalystPage({
  params,
}: {
  params: { caseId: string };
}) {
  const caseId = useCaseId(params);

  return (
    <PageBody>
      <section aria-labelledby="ai-capability" className="space-y-2">
        <SectionHeading id="ai-capability">Capability</SectionHeading>
        <CapabilityPanel />
      </section>

      <section aria-labelledby="ai-probe-heading" className="space-y-2">
        <SectionHeading id="ai-probe-heading">Provider check</SectionHeading>
        <ProbePanel />
      </section>

      <section aria-labelledby="ai-assessments" className="space-y-2">
        <SectionHeading id="ai-assessments">Assessments</SectionHeading>
        <AssessmentPanel caseId={caseId} />
      </section>

      <Callout title="What an assessment is">
        An assessment is advisory model output about one saved report. It cannot
        change a finding, a score, coverage, opacity, the graph or an artifact,
        it is not evidence, and its provenance labels describe how a statement
        relates to the evidence — they are not a calibrated confidence and not a
        verdict. Provider configuration is environment configuration: this page
        offers no provider administration.
      </Callout>
    </PageBody>
  );
}

/**
 * What this deployment can do.
 *
 * Reading this never contacts a provider — the whole point of a capability
 * answer is that a page load cannot become a network call or a bill.
 */
function CapabilityPanel() {
  const status = useAIAnalystStatus();

  if (status.isPending) {
    return <StatePanel kind="loading" title="Reading the AI capability…" />;
  }
  if (status.error) {
    return (
      <StatePanel
        kind="error"
        title={errorMessage(
          status.error,
          "The AI capability could not be checked.",
        )}
        action={retryAction(status)}
      />
    );
  }

  const data = status.data;
  return (
    <div className="space-y-3">
      {data.enabled ? (
        <Callout title="Model output, not evidence">
          Provider <span className="dt-mono">{data.provider}</span>, model{" "}
          <span className="dt-mono">{data.model}</span> on{" "}
          {data.local_only ? "a local" : "an external"} endpoint. The model
          reads bounded finding metadata from one saved report — never artifact
          bytes and never raw engine output.
        </Callout>
      ) : (
        <StatePanel
          kind="unavailable"
          title={
            data.reason ?? "AI analysis is unavailable in this deployment."
          }
          description="No assessment is generated and no data leaves this deployment. The rest of the case remains fully usable."
        />
      )}

      <DetailList
        columns={2}
        items={[
          { term: "Mode", value: data.mode },
          {
            term: "Endpoint host",
            value: data.base_url_host ?? "Not configured",
          },
          {
            term: "Connectivity",
            value: `${data.connectivity} — this page never contacts the provider`,
          },
          { term: "Providers understood", value: data.providers.join(", ") },
          {
            term: "Assessment schema",
            value: `${data.assessment_schema_version} (prompt ${data.assessment_prompt_template_version})`,
          },
          { term: "Brief schema", value: data.brief_schema_version },
          {
            term: "Findings in context",
            value: String(data.limits["assessment_max_findings"] ?? "—"),
          },
          {
            term: "Statements returned",
            value: String(data.limits["assessment_max_statements"] ?? "—"),
          },
        ]}
      />

      {data.configuration_error ? (
        <Callout title="The provider configuration is unusable" tone="critical">
          {data.configuration_error}
        </Callout>
      ) : null}

      {data.limitations.length > 0 ? (
        <Callout title="What an assessment is not">
          <ul className="list-disc space-y-0.5 pl-4">
            {data.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </Callout>
      ) : null}
    </div>
  );
}

/**
 * One explicit probe.
 *
 * This is the only control on this page that reaches out, and its result
 * reports connectivity, model availability and generation separately: a
 * reachable endpoint that produced no text is not a working provider.
 */
function ProbePanel() {
  const status = useAIAnalystStatus();
  const [consent, setConsent] = React.useState(NO_CONSENT);

  const needsConsent = Boolean(
    status.data &&
      !status.data.local_only &&
      status.data.external_provider_enabled,
  );
  const blocked =
    needsConsent && (!consent.consent || consent.reference.trim().length === 0);
  const enabled = Boolean(status.data?.enabled);

  const probe = useMutation({
    mutationFn: () =>
      probeAIHealth({
        consent: needsConsent ? consent.consent : false,
        consent_reference: needsConsent ? consent.reference.trim() : null,
        force: true,
      }),
  });

  if (status.isPending) {
    return <StatePanel kind="loading" title="Checking the AI capability…" />;
  }
  if (status.error) {
    return (
      <StatePanel
        kind="error"
        title={errorMessage(
          status.error,
          "The AI capability could not be checked.",
        )}
        action={retryAction(status)}
      />
    );
  }
  if (!enabled) {
    return (
      <StatePanel
        kind="unavailable"
        title="There is nothing to probe."
        description="No provider is usable in this deployment, so no request is made on your behalf."
      />
    );
  }

  return (
    <section
      aria-labelledby="ai-probe"
      className="space-y-3 rounded border border-border bg-surface-raised p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3
          id="ai-probe"
          className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
        >
          Probe the configured provider
        </h3>
        <Badge variant="outline">One bounded request</Badge>
      </div>

      <p className="max-w-prose text-xs leading-relaxed text-muted-foreground">
        A probe asks the endpoint to reply with a fixed string. It sends no case
        data, no findings and no artifact bytes, and it runs only when you ask
        for it.
      </p>

      {needsConsent ? (
        <Callout title="This provider is external" tone="warning">
          Probing sends a minimal request outside this deployment.
          <div className="mt-2">
            <ConsentField
              id="ai-probe-consent-reference"
              value={consent}
              onChange={setConsent}
              purpose="this probe"
            />
          </div>
        </Callout>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          onClick={() => probe.mutate()}
          disabled={probe.isPending || blocked}
        >
          <Activity className="h-3.5 w-3.5" aria-hidden="true" />
          {probe.isPending ? "Checking…" : "Check provider"}
        </Button>
        {blocked ? (
          <span className="text-2xs text-muted-foreground">
            The button is disabled until consent is recorded.
          </span>
        ) : null}
      </div>

      {probe.error ? (
        <StatePanel
          kind="error"
          title={errorMessage(
            probe.error,
            "The provider could not be checked.",
          )}
          description="This is not a health result. The provider is neither reported as working nor as broken."
        />
      ) : null}

      {probe.data ? <ProbeResult result={probe.data} /> : null}
    </section>
  );
}

function ProbeResult({ result }: { result: AIHealth }) {
  const usable =
    result.connectivity_ok &&
    result.generation_ok &&
    (result.model_available || !result.models_listing_supported);

  return (
    <div className="space-y-2" data-testid="probe-result">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant={usable ? "statusSucceeded" : "statusPartial"}>
          {usable ? "usable" : "not usable"}
        </Badge>
        <Badge variant="outline">{result.status}</Badge>
        {result.cached ? <Badge variant="neutral">cached result</Badge> : null}
        {result.local_only ? (
          <Badge variant="neutral">local endpoint</Badge>
        ) : (
          <Badge variant="provenanceImported">external endpoint</Badge>
        )}
      </div>

      <DetailList
        columns={1}
        items={[
          {
            term: "Endpoint answered",
            value: result.connectivity_ok
              ? `yes (${result.latency_ms ?? "—"} ms)`
              : "no",
          },
          {
            term: "Model available",
            value: result.model_available
              ? `yes — ${result.model}`
              : result.models_listing_supported
                ? "no"
                : "not reported by this endpoint",
          },
          {
            term: "Generation",
            value: result.generation_ok
              ? "the model produced text"
              : "the model produced no text",
          },
          {
            term: "Host",
            value: `${result.host} (${result.profile})`,
          },
          ...(result.error_code
            ? [{ term: "Error code", value: result.error_code, mono: true }]
            : []),
        ]}
      />

      {result.message ? (
        <p className="text-xs text-muted-foreground">{result.message}</p>
      ) : null}

      {!usable ? (
        <Callout title="The probe did not succeed" tone="warning">
          <p>
            Answered: {result.connectivity_ok ? "yes" : "no"}. Generated:{" "}
            {result.generation_ok ? "yes" : "no"}. Model present:{" "}
            {result.model_available
              ? "yes"
              : result.models_listing_supported
                ? "no"
                : "not reported"}
            . A reachable endpoint that produced nothing is not a working
            provider, and this page will not report it as one.
          </p>
        </Callout>
      ) : null}
    </div>
  );
}

/** The assessments of this case: generate one, read the newest, switch. */
function AssessmentPanel({ caseId }: { caseId: string }) {
  const status = useAIAnalystStatus();
  const assessments = useAssessments(caseId, { limit: 20 });
  const reports = useReports(caseId);
  const invalidate = useInvalidate();
  const [consent, setConsent] = React.useState(NO_CONSENT);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [disclose, setDisclose] = React.useState(false);

  const needsConsent = Boolean(
    status.data &&
      !status.data.local_only &&
      status.data.external_provider_enabled,
  );
  const blocked =
    needsConsent && (!consent.consent || consent.reference.trim().length === 0);
  const enabled = Boolean(status.data?.enabled);

  const generate = useMutation({
    mutationFn: () =>
      generateAssessment(caseId, {
        provider: status.data?.provider ?? undefined,
        consent: needsConsent ? consent.consent : false,
        consent_reference: needsConsent ? consent.reference.trim() : null,
      }),
    onSuccess: (assessment) => {
      setSelectedId(assessment.assessment_id);
      setDisclose(false);
      setConsent(NO_CONSENT);
      void invalidate("assessments");
    },
  });

  const items = assessments.data?.items ?? [];
  const selected =
    items.find((item) => item.assessment_id === selectedId) ?? items[0] ?? null;

  // The list already carries the statements. The detail route is read only
  // when a refused sentence is explicitly asked for.
  const detail = useAssessment(caseId, selected?.assessment_id ?? null, {
    discloseWithheld: disclose,
    enabled: disclose,
  });
  const assessment: Assessment | null =
    (disclose ? detail.data ?? null : null) ?? selected;

  return (
    <div className="space-y-3">
      {status.isPending ? (
        <StatePanel kind="loading" title="Checking the AI capability…" />
      ) : !enabled ? (
        <StatePanel
          kind="unavailable"
          title={
            status.data?.reason ??
            "AI analysis is unavailable in this deployment."
          }
          description="No assessment can be generated here, and no model sees this case's evidence."
        />
      ) : reports.isPending ? (
        <StatePanel kind="loading" title="Checking for a saved report…" />
      ) : reports.error ? (
        <StatePanel
          kind={
            reports.error instanceof ApiError &&
            reports.error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={errorMessage(
            reports.error,
            "The saved reports could not be loaded.",
          )}
          action={
            reports.error instanceof ApiError &&
            reports.error.isWorthRetrying
              ? { label: "Try again", onClick: () => void reports.refetch() }
              : undefined
          }
        />
      ) : reports.data.items.length === 0 ? (
        <StatePanel
          kind="empty"
          title="No report has been saved for this case."
          description={
            "Generate a report from a completed analysis run, then return "
            + "here to run AI analysis. A report is a saved snapshot of the "
            + "evidence the model reads."
          }
          action={{
            label: "Go to reports",
            onClick: () => undefined,
          }}
        >
          <Button asChild size="sm" variant="secondary">
            <Link href={`/cases/${encodeURIComponent(caseId)}/reports`}>
              Open reports
            </Link>
          </Button>
        </StatePanel>
      ) : (
        <section
          aria-labelledby="ai-generate"
          className="space-y-3 rounded border border-border bg-surface-raised p-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3
              id="ai-generate"
              className="text-xs font-semibold uppercase tracking-wide text-muted-foreground"
            >
              Generate an assessment
            </h3>
            <Badge variant="provenanceInferred">Advisory</Badge>
          </div>

          <p className="max-w-prose text-xs leading-relaxed text-muted-foreground">
            The model reads this case&apos;s newest saved report: finding
            metadata and citations only, bounded by the limits above. It cannot
            change the report.
          </p>

          {needsConsent ? (
            <Callout title="This provider is external" tone="warning">
              Generating sends minimized finding metadata outside this
              deployment. Consent is recorded for this assessment only.
              <div className="mt-2">
                <ConsentField
                  id="ai-assessment-consent-reference"
                  value={consent}
                  onChange={setConsent}
                  purpose="this assessment"
                />
              </div>
            </Callout>
          ) : (
            <p className="text-2xs text-muted-foreground">
              The configured provider is local. No external transfer is needed.
            </p>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              onClick={() => generate.mutate()}
              disabled={
                status.isPending ||
                generate.isPending ||
                (needsConsent && blocked)
              }
            >
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              {generate.isPending ? "Generating…" : "Generate assessment"}
            </Button>
            {needsConsent && blocked ? (
              <span className="text-2xs text-muted-foreground">
                The button is disabled until consent is recorded.
              </span>
            ) : null}
          </div>

          {generate.error ? (
            <StatePanel
              kind="error"
              title={errorMessage(
                generate.error,
                "The assessment was not generated.",
              )}
              description="Nothing was stored. The report, its findings and its scores are unchanged."
            />
          ) : null}
        </section>
      )}

      {assessments.isPending ? (
        <StatePanel kind="loading" title="Loading the saved assessments…" />
      ) : assessments.error ? (
        <StatePanel
          kind={
            assessments.error instanceof ApiError &&
            assessments.error.isUnauthenticated
              ? "unauthorized"
              : "error"
          }
          title={errorMessage(
            assessments.error,
            "The saved assessments could not be loaded.",
          )}
          action={retryAction(assessments)}
        />
      ) : items.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          No assessment has been generated for this case.
        </p>
      ) : (
        <div className="space-y-3">
          {items.length > 1 ? (
            <nav
              aria-label="Saved assessments"
              className="flex flex-wrap gap-1.5"
            >
              {items.map((item) => (
                <Button
                  key={item.assessment_id}
                  size="sm"
                  variant={
                    item.assessment_id === selected?.assessment_id
                      ? "default"
                      : "outline"
                  }
                  onClick={() => {
                    setSelectedId(item.assessment_id);
                    setDisclose(false);
                  }}
                >
                  {formatDate(item.created_at)}
                </Button>
              ))}
            </nav>
          ) : null}

          {assessment ? (
            <AssessmentView
              caseId={caseId}
              assessment={assessment}
              disclosing={disclose}
              disclosurePending={disclose && detail.isPending}
              disclosureError={disclose ? detail.error : null}
              onDisclosureChange={setDisclose}
            />
          ) : null}
        </div>
      )}
    </div>
  );
}

function AssessmentView({
  caseId,
  assessment,
  disclosing,
  disclosurePending,
  disclosureError,
  onDisclosureChange,
}: {
  caseId: string;
  assessment: Assessment;
  disclosing: boolean;
  disclosurePending: boolean;
  disclosureError: unknown;
  onDisclosureChange: (next: boolean) => void;
}) {
  return (
    <article
      aria-labelledby={`assessment-${assessment.assessment_id}`}
      className="space-y-3 rounded border border-border bg-surface-muted p-3"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <h3
          id={`assessment-${assessment.assessment_id}`}
          className="text-sm font-semibold"
        >
          Assessment
        </h3>
        <Badge
          variant={
            assessment.status === "generated" ? "outline" : "statusPartial"
          }
        >
          {assessment.status}
        </Badge>
        {assessment.external_transfer ? (
          <Badge variant="provenanceImported">External transfer</Badge>
        ) : (
          <Badge variant="neutral">Local</Badge>
        )}
        {assessment.consent_recorded ? (
          <Badge variant="neutral">Consent recorded</Badge>
        ) : null}
      </div>

      <p className="text-xs text-muted-foreground">
        {assessment.provider} · {assessment.model} ·{" "}
        {formatDate(assessment.created_at)} · by {assessment.created_by}
      </p>

      <DetailList
        columns={1}
        items={[
          {
            term: "Assessment id",
            value: assessment.assessment_id,
            mono: true,
          },
          {
            term: "Report digest",
            value: <HashValue value={assessment.report_digest} />,
          },
          {
            term: "Report",
            value: (
              <a
                className="dt-focus-ring underline underline-offset-2"
                href={`/cases/${encodeURIComponent(caseId)}/reports`}
              >
                {shortDigest(assessment.report_id)}
              </a>
            ),
            mono: true,
          },
          {
            term: "Prompt SHA-256",
            value: <HashValue value={assessment.prompt_sha256} />,
          },
          {
            term: "Response SHA-256",
            value: <HashValue value={assessment.response_sha256} />,
          },
          {
            term: "Consent reference",
            value: assessment.consent_reference,
          },
        ]}
      />

      <div className="space-y-1">
        <h4 className="text-2xs font-semibold uppercase tracking-wide text-muted-foreground">
          Statements
        </h4>
        {assessment.statements.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No statement passed the citation check. This is not a clean bill of
            health: it means the model produced nothing this report can support.
          </p>
        ) : (
          <ul className="space-y-2">
            {assessment.statements.map((statement) => (
              <li
                key={statement.statement_id}
                className="rounded border border-border bg-surface-raised px-2 py-1.5"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={PROVENANCE_VARIANT[statement.provenance]}>
                    {statement.provenance}
                  </Badge>
                  <span className="text-2xs text-muted-foreground">
                    {statement.confidence === null
                      ? "confidence not reported"
                      : `confidence ${statement.confidence}`}
                  </span>
                </div>
                <p className="mt-1 text-xs leading-relaxed">{statement.text}</p>
                <p className="mt-1 text-2xs text-muted-foreground">
                  Cites:{" "}
                  <CitationLinks
                    caseId={caseId}
                    analysisRunId={assessment.analysis_run_id}
                    findingIds={statement.evidence_refs}
                  />
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>

      {assessment.withheld.length > 0 ? (
        <Callout
          title={`${assessment.withheld.length} statement(s) were refused by the citation check`}
          tone="warning"
        >
          <p>
            They are kept as a record of the refusal, not as analysis: none of
            them is a finding, a conclusion or a restatement of evidence.
          </p>
          <ul className="mt-1 space-y-1">
            {assessment.withheld.map((item) => (
              <li key={item.statement_id}>
                <span>
                  <span className="font-medium">{item.reason}</span>
                  {item.claimed_provenance ? (
                    <> — claimed {item.claimed_provenance}</>
                  ) : null}
                  {item.evidence_refs.length > 0 ? (
                    <> — cited {item.evidence_refs.join(", ")}</>
                  ) : null}
                </span>
                {item.text ? (
                  <span className="mt-0.5 block text-2xs italic">
                    Refused sentence: <q>{item.text}</q>
                  </span>
                ) : null}
              </li>
            ))}
          </ul>

          <label className="mt-2 flex items-start gap-2 text-foreground">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={disclosing}
              onChange={(event) => onDisclosureChange(event.target.checked)}
            />
            <span>
              Show the refused sentences. They are audit material, not findings.
            </span>
          </label>

          {disclosurePending ? (
            <p className="mt-1 text-2xs text-muted-foreground">
              Fetching the refused sentences…
            </p>
          ) : null}

          {disclosureError ? (
            <p className="mt-1 text-2xs text-muted-foreground">
              {errorMessage(
                disclosureError,
                "The refused sentences could not be fetched.",
              )}
            </p>
          ) : null}
        </Callout>
      ) : null}

      {assessment.limitations.length > 0 ? (
        <Callout title="Limitations of this assessment">
          <ul className="list-disc space-y-0.5 pl-4">
            {assessment.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </Callout>
      ) : null}
    </article>
  );
}
