import { beforeEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import AIAnalystPage from "@/app/cases/[caseId]/ai/page";
import { caseTabs } from "@/components/shell/case-tabs";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";
import type { AIAnalystStatus, Assessment } from "@/lib/api/types";

const CASE_ID = "22222222-2222-2222-2222-222222222222";
const RUN_ID = "44444444-4444-4444-4444-444444444444";
const FINDING_ID = "1".repeat(64);
const REFUSED_CITATION = "9".repeat(64);
const REFUSED_TEXT = "The app uploads contacts to an unknown host.";

const LIMITATIONS = [
  "AI output is model output, not evidence. Verify every claim against its cited findings.",
  "AI confidence labels are not calibrated probabilities.",
  "The AI cannot modify findings, scores, coverage, opacity, graph data or artifacts.",
];

const STATUS_DISABLED: AIAnalystStatus = {
  enabled: false,
  reason:
    "AI generation is disabled in this deployment (AI_BRIEF_ENABLED=false).",
  provider: "disabled",
  model: "not configured",
  local_only: true,
  external_provider_enabled: false,
  mode: "fast",
  base_url_host: null,
  connectivity: "not_checked",
  configuration_error: null,
  prompt_template_version: "1.0",
  brief_schema_version: "1.0",
  assessment_schema_version: "1.0",
  assessment_prompt_template_version: "1.0",
  providers: ["ollama", "openai_compatible", "openrouter", "nvidia", "groq"],
  limits: {
    brief_max_findings: 40,
    brief_max_claims: 30,
    assessment_max_findings: 30,
    assessment_max_statements: 24,
    assessment_max_context_bytes: 60000,
  },
  limitations: LIMITATIONS,
};

const STATUS_LOCAL: AIAnalystStatus = {
  ...STATUS_DISABLED,
  enabled: true,
  reason: null,
  provider: "ollama",
  model: "llama3.1:8b",
  mode: "fast",
  base_url_host: "127.0.0.1",
};

const STATUS_EXTERNAL: AIAnalystStatus = {
  ...STATUS_LOCAL,
  provider: "openai_compatible",
  model: "review-model",
  local_only: false,
  external_provider_enabled: true,
  base_url_host: "api.openai.com",
};

const ASSESSMENT: Assessment = {
  schema_version: "1.0",
  assessment_id: "assessment-1",
  case_id: CASE_ID,
  report_id: "report-1",
  report_digest: "c".repeat(64),
  analysis_run_id: RUN_ID,
  status: "generated",
  provider: "ollama",
  model: "llama3.1:8b",
  prompt_template_version: "1.0",
  prompt_sha256: "4".repeat(64),
  response_sha256: "5".repeat(64),
  input_digest: "6".repeat(64),
  external_transfer: false,
  consent_recorded: false,
  consent_reference: null,
  statements: [
    {
      statement_id: "statement-1",
      text: "The artifact requests the SMS permission.",
      provenance: "observed",
      evidence_refs: [FINDING_ID],
      confidence: 0.9,
      support_state: "supported",
    },
    {
      statement_id: "statement-2",
      text: "Whether the app exfiltrates SMS content is not established.",
      provenance: "hypothesis",
      evidence_refs: [FINDING_ID],
      confidence: null,
      support_state: "supported",
    },
    {
      statement_id: "statement-3",
      text: "Dynamic analysis was not run.",
      provenance: "limitation",
      evidence_refs: [],
      confidence: null,
      support_state: "supported",
    },
  ],
  withheld: [
    {
      kind: "statement",
      statement_id: "withheld-1",
      reason:
        "the statement cites a finding that is not in the analyzed report",
      claimed_provenance: "observed",
      evidence_refs: [REFUSED_CITATION],
      text: null,
    },
  ],
  limitations: LIMITATIONS,
  created_at: "2026-10-22T00:05:00Z",
  created_by: "local-user",
};

/** A probe that answered, but whose model produced nothing. */
const HEALTH_UNSUCCESSFUL = {
  provider: "ollama",
  model: "llama3.1:8b",
  host: "127.0.0.1",
  local_only: true,
  profile: "fast",
  status: "invalid_response",
  connectivity_ok: true,
  generation_ok: false,
  model_available: false,
  models_listing_supported: true,
  models: [],
  latency_ms: 12.5,
  error_code: "AI_INVALID_RESPONSE",
  message: "The provider answered but produced no text.",
  checked_at: "2026-10-22T00:06:00Z",
  cached: false,
};

function mockRoutes({
  status = STATUS_LOCAL,
  startWithAssessment = false,
  health = HEALTH_UNSUCCESSFUL,
}: {
  status?: AIAnalystStatus;
  startWithAssessment?: boolean;
  health?: Record<string, unknown>;
} = {}) {
  const state = { generated: startWithAssessment };

  return mockFetch({
    "/api/v1/ai/status": status,
    "/api/v1/ai/health": health,
    [`/api/v1/reports/cases/${CASE_ID}`]: {
      total: 1,
      limit: 50,
      offset: 0,
      items: [
        {
          report_id: "report-1",
          digest: "c".repeat(64),
          schema_version: "1.0",
          analysis_run_id: RUN_ID,
          created_at: "2026-10-22T00:05:00Z",
          created_by: "local-user",
          export_id: null,
          export_at: null,
          has_pdf: false,
          has_package: false,
          pdf_digest: null,
          package_digest: null,
        },
      ],
    },
    [`/api/v1/cases/${CASE_ID}/ai/assessments`]: (
      url: string,
      init?: RequestInit,
    ) => {
      const method = init?.method ?? "GET";
      if (method === "POST") {
        state.generated = true;
        return ASSESSMENT;
      }
      // The detail route is asked for only when a refusal is disclosed.
      if (url.includes("disclose_withheld=true")) {
        return {
          ...ASSESSMENT,
          withheld: [{ ...ASSESSMENT.withheld[0], text: REFUSED_TEXT }],
        };
      }
      return {
        total: state.generated ? 1 : 0,
        limit: 20,
        offset: 0,
        items: state.generated ? [ASSESSMENT] : [],
      };
    },
  });
}

function callsTo(fetchMock: ReturnType<typeof mockFetch>, fragment: string) {
  return fetchMock.mock.calls.filter(([input]) =>
    String(input).includes(fragment),
  );
}

describe("the AI analyst page", () => {
  beforeEach(() => {
    resetNavigation();
  });

  it("exposes the AI analyst as a case tab", () => {
    const tab = caseTabs(CASE_ID).find((entry) => entry.label === "AI Analyst");
    expect(tab?.href).toBe(`/cases/${CASE_ID}/ai`);
  });

  it("states the capability without contacting a provider", async () => {
    const fetchMock = mockRoutes({ status: STATUS_DISABLED });
    renderWithProviders(<AIAnalystPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findAllByText(
        /AI generation is disabled in this deployment/,
      ),
    ).not.toHaveLength(0);
    // The capability answer never reaches out, and it says so.
    expect(
      screen.getByText(/not_checked — this page never contacts/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "AI confidence labels are not calibrated probabilities.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Generate assessment" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Check provider" }),
    ).not.toBeInTheDocument();
    expect(callsTo(fetchMock, "/ai/health")).toHaveLength(0);
    // Reading stored assessments is a local read; nothing is generated.
    const posts = fetchMock.mock.calls.filter(
      ([, init]) => (init as RequestInit | undefined)?.method === "POST",
    );
    expect(posts).toHaveLength(0);
  });

  it("generates an assessment and renders it with claim-level provenance", async () => {
    const user = userEvent.setup();
    const fetchMock = mockRoutes({ startWithAssessment: false });
    renderWithProviders(<AIAnalystPage params={{ caseId: CASE_ID }} />);

    expect(
      await screen.findByText(
        "No assessment has been generated for this case.",
      ),
    ).toBeInTheDocument();

    await user.click(
      await screen.findByRole("button", { name: "Generate assessment" }),
    );

    expect(
      await screen.findByText("The artifact requests the SMS permission."),
    ).toBeInTheDocument();

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        ([input, init]) =>
          String(input).endsWith(`/cases/${CASE_ID}/ai/assessments`) &&
          (init as RequestInit | undefined)?.method === "POST",
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String((call?.[1] as RequestInit).body))).toEqual({
        provider: "ollama",
        consent: false,
        consent_reference: null,
      });
    });

    // Every statement says how it relates to the evidence.
    expect(screen.getByText("observed")).toBeInTheDocument();
    expect(screen.getByText("hypothesis")).toBeInTheDocument();
    expect(screen.getByText("limitation")).toBeInTheDocument();
    // A citation navigates to the exact finding in the run the assessment
    // read; the limitation has no citation to link.
    const citations = screen.getAllByRole("link", { name: FINDING_ID });
    expect(citations).toHaveLength(2);
    for (const citation of citations) {
      expect(citation).toHaveAttribute(
        "href",
        `/cases/${CASE_ID}/findings?job=${RUN_ID}&finding=${FINDING_ID}`,
      );
    }
    expect(screen.getByText("Cites: no finding citation")).toBeInTheDocument();
    // A refused citation is audit material, never a link to evidence.
    expect(
      screen.queryByRole("link", { name: REFUSED_CITATION }),
    ).not.toBeInTheDocument();
    expect(screen.getAllByText("confidence not reported")).toHaveLength(2);

    // The refused statement is a record of a refusal, not analysis.
    expect(
      screen.getByText(/1 statement\(s\) were refused by the citation check/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "the statement cites a finding that is not in the analyzed report",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(REFUSED_TEXT)).not.toBeInTheDocument();
  });

  it("discloses a refused sentence only when asked, and never as a statement", async () => {
    const user = userEvent.setup();
    const fetchMock = mockRoutes({ startWithAssessment: true });
    renderWithProviders(<AIAnalystPage params={{ caseId: CASE_ID }} />);

    const toggle = await screen.findByLabelText(/Show the refused sentences/);
    expect(screen.queryByText(REFUSED_TEXT)).not.toBeInTheDocument();

    await user.click(toggle);

    expect(await screen.findByText(REFUSED_TEXT)).toBeInTheDocument();
    await waitFor(() => {
      const call = fetchMock.mock.calls.find(([input]) =>
        String(input).includes("disclose_withheld=true"),
      );
      expect(call).toBeDefined();
    });
    // Disclosure does not promote it: it is still inside the refusal record.
    expect(
      screen.getByText(/were refused by the citation check/),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText("The artifact requests the SMS permission.").length,
    ).toBe(1);
  });

  it("separates connectivity, model availability and generation", async () => {
    const user = userEvent.setup();
    const fetchMock = mockRoutes();
    renderWithProviders(<AIAnalystPage params={{ caseId: CASE_ID }} />);

    await user.click(
      await screen.findByRole("button", { name: "Check provider" }),
    );

    const result = await screen.findByTestId("probe-result");
    expect(within(result).getByText("not usable")).toBeInTheDocument();
    expect(within(result).getByText("invalid_response")).toBeInTheDocument();
    expect(within(result).getByText("yes (12.5 ms)")).toBeInTheDocument();
    expect(
      within(result).getByText("the model produced no text"),
    ).toBeInTheDocument();
    expect(within(result).getByText("no")).toBeInTheDocument();
    expect(within(result).getByText("AI_INVALID_RESPONSE")).toBeInTheDocument();
    // A reachable endpoint that produced nothing is not reported as healthy.
    expect(
      within(result).getByText(/not a working\s+provider/),
    ).toBeInTheDocument();

    const call = fetchMock.mock.calls.find(([input]) =>
      String(input).includes("/ai/health"),
    );
    expect(call).toBeDefined();
    expect((call?.[1] as RequestInit)?.method).toBe("POST");
    expect(JSON.parse(String((call?.[1] as RequestInit).body))).toMatchObject({
      consent: false,
      force: true,
    });
  });

  it("requires consent and a reference before an external assessment", async () => {
    const user = userEvent.setup();
    const fetchMock = mockRoutes({ status: STATUS_EXTERNAL });
    renderWithProviders(<AIAnalystPage params={{ caseId: CASE_ID }} />);

    const button = await screen.findByRole("button", {
      name: "Generate assessment",
    });
    expect(button).toBeDisabled();

    await user.click(
      screen.getByLabelText("I consent to this transfer for this assessment."),
    );
    expect(button).toBeDisabled();

    await user.type(
      screen.getByLabelText(/Consent reference for this assessment/),
      "TICKET-1",
    );
    expect(button).toBeEnabled();
    await user.click(button);

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        ([input, init]) =>
          String(input).endsWith(`/cases/${CASE_ID}/ai/assessments`) &&
          (init as RequestInit | undefined)?.method === "POST",
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String((call?.[1] as RequestInit).body))).toMatchObject(
        {
          provider: "openai_compatible",
          consent: true,
          consent_reference: "TICKET-1",
        },
      );
    });
    expect(
      await screen.findByText("The artifact requests the SMS permission."),
    ).toBeInTheDocument();
  });
});
