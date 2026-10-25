import { beforeEach, describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import ReportsPage from "@/app/cases/[caseId]/reports/page";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";
import type { AIStatus } from "@/lib/api/types";

const CASE_ID = "22222222-2222-2222-2222-222222222222";
const RUN_ID = "44444444-4444-4444-4444-444444444444";
const REPORT_ID = "report-1";
const DIGEST = "c".repeat(64);

const JOB = {
  id: RUN_ID,
  case_id: CASE_ID,
  artifact_id: "33333333-3333-3333-3333-333333333333",
  status: "succeeded",
  tasks: [],
  analysis_completed: true,
  cancel_reason: null,
  cancel_requested_at: null,
  completed_at: "2026-10-22T00:00:00Z" as string | null,
  config_digests: {},
  coverage: {},
  engine_versions: {},
  ruleset_versions: {},
  requested_by: "local-user",
  retry_count: 0,
  started_at: "2026-10-22T00:00:00Z",
  idempotency_key: null,
};

const REPORT = {
  schema_version: "1.0",
  report_id: REPORT_ID,
  case: {
    case_id: CASE_ID,
    name: "Sideloaded installer",
    created_at: "2026-10-20T00:00:00Z",
    created_by: "local-user",
    retention_policy: null,
    legal_hold: false,
  },
  analysis_run_id: RUN_ID,
  artifact: {
    artifact_id: "33333333-3333-3333-3333-333333333333",
    object_id: "object-1",
    original_filename: "sample.apk",
    sha256: "a".repeat(64),
    size_bytes: 1024,
    mime_type: "application/vnd.android.package-archive",
    source: "upload",
    status: "committed",
    acquired_at: "2026-10-20T00:00:00Z",
    acquired_by: "local-user",
    parent_object_id: null,
    transform: null,
  },
  configuration_digest: "d".repeat(64),
  engine_versions: { androguard: "3.3.5" },
  ruleset_versions: { androguard: "3.3.5" },
  config_digests: { androguard: "e".repeat(64) },
  engine_runs: [
    {
      engine: "androguard",
      engine_version: "3.3.5",
      ruleset_version: "3.3.5",
      config_digest: "e".repeat(64),
      adapter_version: "1.0.0",
      normalizer_version: "1.0.0",
      tool_version: "3.3.5",
      tool_digest: "f".repeat(64),
      status: "succeeded",
      outcome: "succeeded_with_findings",
      reason: null,
      started_at: "2026-10-22T00:00:00Z",
      completed_at: "2026-10-22T00:01:00Z",
      duration_ms: 60000,
      errors: [],
      skipped_reasons: [],
      raw_output_object_id: "raw-1",
      raw_output_sha256: "1".repeat(64),
      raw_output_format: "json",
      raw_output_size_bytes: 2048,
      findings_count: 1,
      coverage: {},
    },
  ],
  findings: [
    {
      finding_id: "finding-1",
      title: "The application requests the SMS permission",
      description: "The manifest declares android.permission.READ_SMS.",
      category: "permission",
      severity: "high",
      confidence: 0.8,
      engine: "androguard",
      engine_version: "3.3.5",
      rule_id: "androguard.rule.sms",
      rule_title: "SMS permission",
      rule_version: null,
      evidence: [],
      evidence_classification: "static",
      evidence_strength: "single_source",
      source_artifact_sha256: "a".repeat(64),
      source_location: null,
      observed_at: "2026-10-22T00:00:00Z",
      provenance: {},
      raw_output_object_id: "raw-1",
      raw_output_sha256: "1".repeat(64),
      remediation: "Remove the permission if it is not used.",
      mitre_attack: [],
      tags: [],
      triage_status: "unreviewed",
    },
  ],
  triage_score: {
    schema_version: "1.0",
    policy_name: "droidtrace-triage",
    policy_version: "1.0.0",
    policy_digest: "2".repeat(64),
    service_version: "1.0.0",
    evidence_schema_version: "1.0",
    normalizer_version: "1.0.0",
    input_digest: "3".repeat(64),
    score: 35,
    band: "medium",
    band_meaning: "Review before relying on the app.",
    interpretation:
      "Review the cited observations before drawing a conclusion.",
    limitations: "The score is a triage aid, not a malware probability.",
    contribution_count: 1,
    included_count: 1,
    capped_count: 0,
    suppressed_count: 0,
    not_scored_count: 0,
    truncated_group_count: 0,
    applied_fallbacks: [],
    warnings: [],
    contributions: [],
  },
  opacity: null,
  coverage: {
    schema_version: "1.0",
    intended_module_count: 2,
    succeeded_count: 1,
    partial_count: 1,
    failed_count: 0,
    skipped_count: 0,
    not_applicable_count: 0,
    not_started_count: 0,
    completed_module_percent: 75,
    state: "partial",
    interpretation: "One module was only partially analysed.",
    limitations:
      "Coverage describes the analysed surface, not the app's safety.",
    modules: [],
    gaps: [],
    covered_regions: {},
    not_integrated_engines: [],
    warnings: [],
  },
  graph: null,
  comparison: null,
  timeline: null,
  created_at: "2026-10-22T00:02:00Z",
  created_by: "local-user",
  digest: DIGEST,
  digest_semantics:
    "The digest covers the report content, not its generation metadata.",
  export_id: null,
  export_at: null,
};

function summary(overrides: Record<string, unknown> = {}) {
  return {
    report_id: REPORT_ID,
    digest: DIGEST,
    schema_version: "1.0",
    analysis_run_id: RUN_ID,
    created_at: "2026-10-22T00:02:00Z",
    created_by: "local-user",
    export_id: null,
    export_at: null,
    has_pdf: false,
    has_package: false,
    pdf_digest: null,
    package_digest: null,
    ...overrides,
  };
}

const AI_DISABLED: AIStatus = {
  enabled: false,
  reason:
    "AI brief generation is disabled in this deployment (AI_BRIEF_ENABLED=false).",
  provider: "disabled",
  model: "not configured",
  local_only: true,
  external_provider_enabled: false,
  prompt_template_version: "1.0",
  brief_schema_version: "1.0",
  limitations: [
    "The brief is model output, not evidence.",
    "No call, reference or data-flow graph is available; the context contains no backward slice or source-to-sink path.",
  ],
};

const AI_EXTERNAL: AIStatus = {
  ...AI_DISABLED,
  enabled: true,
  reason: null,
  provider: "openai-compatible",
  model: "review-model",
  local_only: false,
  external_provider_enabled: true,
};

const BRIEF = {
  schema_version: "1.0",
  brief_id: "brief-1",
  report_id: REPORT_ID,
  report_digest: DIGEST,
  case_id: CASE_ID,
  analysis_run_id: RUN_ID,
  status: "generated",
  provider: "openai-compatible",
  model: "review-model",
  prompt_template_version: "1.0",
  prompt_sha256: "4".repeat(64),
  response_sha256: "5".repeat(64),
  input_digest: "6".repeat(64),
  external_transfer: true,
  consent_recorded: true,
  consent_reference: "TICKET-1",
  claims: [
    {
      claim_id: "claim-1",
      text: "The report contains one high-severity SMS permission finding.",
      claim_type: "observed",
      evidence_refs: ["finding-1"],
      confidence: 0.9,
      support_state: "citation_resolved",
    },
  ],
  rejected_claims: [],
  sections: [],
  limitations: ["Verify every claim against its cited finding."],
  created_at: "2026-10-22T00:03:00Z",
  created_by: "local-user",
};

const VERIFICATION_FAILURE = {
  verified: false,
  signed: false,
  signature_verified: false,
  integrity_scope:
    "SHA-256 content integrity only; this does not establish who produced the package or prove acquisition authenticity.",
  package_digest: "7".repeat(64),
  manifest_digest: "8".repeat(64),
  report_digest: DIGEST,
  export_id: "export-1",
  artifact_count: 1,
  file_count: 3,
  failures: ["report.json: digest does not match the manifest"],
};

function mockRoutes({
  reports = [summary()],
  jobs = [JOB],
  ai = AI_DISABLED,
  generated = { value: false },
  briefGenerated = { value: false },
  brief = BRIEF,
}: {
  reports?: ReturnType<typeof summary>[];
  jobs?: (typeof JOB)[];
  ai?: typeof AI_DISABLED | typeof AI_EXTERNAL;
  generated?: { value: boolean };
  briefGenerated?: { value: boolean };
  brief?: Record<string, unknown>;
} = {}) {
  return mockFetch({
    "/api/v1/reports": (url: string, init?: RequestInit) => {
      const path = new URL(url, "http://test").pathname;
      const method = init?.method ?? "GET";
      if (path.endsWith("/ai/status")) return ai;
      if (path.endsWith("/generate")) {
        generated.value = true;
        return REPORT;
      }
      if (path.endsWith("/package/verify")) return VERIFICATION_FAILURE;
      if (path.endsWith("/package")) {
        return {
          package_id: "package-1",
          package_digest: "7".repeat(64),
          manifest_digest: "8".repeat(64),
          export_id: "export-1",
          export_at: "2026-10-22T00:04:00Z",
          size_bytes: 2048,
          artifact_count: 1,
          file_count: 3,
          download_url: `/api/v1/reports/cases/${CASE_ID}/${REPORT_ID}/package/download`,
        };
      }
      if (path.endsWith("/briefs") && method === "POST") {
        briefGenerated.value = true;
        return BRIEF;
      }
      if (path.endsWith("/briefs")) {
        return {
          total: briefGenerated.value ? 1 : 0,
          limit: 50,
          offset: 0,
          items: briefGenerated.value ? [brief] : [],
        };
      }
      if (path.endsWith(`/reports/cases/${CASE_ID}`)) {
        const items = generated.value ? [summary()] : reports;
        return { total: items.length, limit: 50, offset: 0, items };
      }
      return REPORT;
    },
    "/api/v1/analysis/jobs": {
      total: jobs.length,
      limit: 50,
      offset: 0,
      items: jobs,
    },
  });
}

describe("the reports page", () => {
  beforeEach(() => {
    resetNavigation();
  });

  it("shows the saved report, its findings and its caveats", async () => {
    mockRoutes();
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findByText("The application requests the SMS permission"),
    ).toBeInTheDocument();
    expect(screen.getByText(/35 \(medium\)/)).toBeInTheDocument();
    expect(
      screen.getByText(/Coverage is part of the result/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/not a calibrated probability/),
    ).toBeInTheDocument();
  });

  it("generates a report from the selected completed run", async () => {
    const user = userEvent.setup();
    const generated = { value: false };
    const fetchMock = mockRoutes({ reports: [], generated });
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    await user.click(
      await screen.findByRole("button", { name: "Generate report" }),
    );

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        ([input, init]) =>
          String(input).includes("/reports/cases/") &&
          String(input).endsWith("/generate") &&
          (init as RequestInit | undefined)?.method === "POST",
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String((call?.[1] as RequestInit).body))).toEqual({
        analysis_run_id: RUN_ID,
      });
    });
    expect(
      await screen.findByText("The application requests the SMS permission"),
    ).toBeInTheDocument();
  });

  it("states that the evidence package is unsigned", async () => {
    mockRoutes();
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findByText("This package is unsigned"),
    ).toBeInTheDocument();
    expect(screen.getByText(/acquisition authenticity/)).toBeInTheDocument();
  });

  it("shows a failed package verification as a failure, not a clean result", async () => {
    const user = userEvent.setup();
    mockRoutes({
      reports: [summary({ has_package: true, package_digest: "7".repeat(64) })],
    });
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    await user.click(
      await screen.findByRole("button", { name: "Verify package" }),
    );

    expect(
      await screen.findByText("The stored package did not verify"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("report.json: digest does not match the manifest"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("The stored package verified"),
    ).not.toBeInTheDocument();
  });

  it("withholds rejected brief text and labels support as structural", async () => {
    const withheldText = "SHOULD NOT BE RENDERED MODEL TEXT";
    mockRoutes({
      briefGenerated: { value: true },
      brief: {
        ...BRIEF,
        rejected_claims: [
          {
            kind: "claim",
            text: withheldText,
            claimed_type: "observed",
            reason: "citation does not resolve to a finding in this report",
            evidence_refs: ["9".repeat(64)],
          },
        ],
      },
    });
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    expect(await screen.findByText(/citations resolved/)).toBeInTheDocument();
    expect(
      screen.getByText(/A resolved citation is not a fact-check/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/text is withheld from this view/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/citation does not resolve to a finding/),
    ).toBeInTheDocument();
    expect(screen.queryByText(withheldText)).not.toBeInTheDocument();
  });

  it("states why AI brief generation is unavailable and offers no button", async () => {
    mockRoutes();
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findByText(/AI brief generation is disabled/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No call, reference or data-flow graph is available/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Generate brief/ }),
    ).not.toBeInTheDocument();
  });

  it("requires consent and a reference before an external brief", async () => {
    const user = userEvent.setup();
    const briefGenerated = { value: false };
    const fetchMock = mockRoutes({ ai: AI_EXTERNAL, briefGenerated });
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    const button = await screen.findByRole("button", {
      name: "Generate brief",
    });
    expect(button).toBeDisabled();

    await user.click(
      screen.getByLabelText("I consent to this transfer for this brief."),
    );
    expect(button).toBeDisabled();

    await user.type(screen.getByLabelText(/Consent reference/), "TICKET-1");
    expect(button).toBeEnabled();
    await user.click(button);

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        ([input, init]) =>
          String(input).endsWith("/briefs") &&
          (init as RequestInit | undefined)?.method === "POST",
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String((call?.[1] as RequestInit).body))).toMatchObject(
        {
          provider: "openai-compatible",
          consent: true,
          consent_reference: "TICKET-1",
        },
      );
    });
    expect(
      await screen.findByText(
        "The report contains one high-severity SMS permission finding.",
      ),
    ).toBeInTheDocument();
  });

  it("says that no report can be generated when no run has completed", async () => {
    mockRoutes({
      reports: [],
      jobs: [{ ...JOB, status: "running", completed_at: null }],
    });
    renderWithProviders(<ReportsPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findByText("There is no completed analysis run to report."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Generate report" }),
    ).not.toBeInTheDocument();
  });
});
