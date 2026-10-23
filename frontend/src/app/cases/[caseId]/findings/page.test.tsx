import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import FindingsPage from "@/app/cases/[caseId]/findings/page";
import { errorResponse, mockFetch, renderWithProviders } from "@/test/utils";
import {
  resetNavigation,
  routerMock,
  searchParamsMock,
} from "@/test/navigation-mock";

/**
 * The findings tests.
 *
 * The findings explorer is the analyst's main working surface, so the
 * tests here are about the two things that matter most: that the table
 * shows what the API returned and nothing else, and that a triage
 * action is recorded on the server rather than invented in the
 * browser.
 */

const JOB_ID = "44444444-4444-4444-4444-444444444444";

const JOB = {
  id: JOB_ID,
  case_id: "22222222-2222-2222-2222-222222222222",
  artifact_id: "33333333-3333-3333-3333-333333333333",
  status: "succeeded",
  tasks: [],
  analysis_completed: true,
  cancel_reason: null,
  cancel_requested_at: null,
  completed_at: "2026-10-22T00:00:00Z",
  config_digests: {},
  coverage: {},
  engine_versions: {},
  ruleset_versions: {},
  requested_by: "analyst",
  retry_count: 0,
  started_at: "2026-10-22T00:00:00Z",
  idempotency_key: null,
};

const FINDING = {
  id: "5",
  finding_id: "finding-1",
  title: "The application requests the SMS permission",
  description: "The manifest declares android.permission.READ_SMS.",
  category: "permission",
  severity: "high",
  native_severity: "high",
  native_score: null,
  confidence: 0.8,
  engine: "androguard",
  engine_version: "3.3.5",
  rule_id: "androguard.rule.sms",
  rule_title: "SMS permission",
  rule_version: null,
  ruleset_version: "androguard-3.3.5",
  contract_version: "1.0",
  normalizer_version: "1.0.0",
  issue_key: "android.permission.READ_SMS",
  evidence: [
    {
      type: "manifest_permission",
      identifier: "manifest.xml#permission",
      location: "AndroidManifest.xml:12",
      description: "The permission is declared in the manifest.",
      raw_output_object_id: null,
      raw_output_sha256: null,
      data: { permission: "android.permission.READ_SMS" },
    },
  ],
  evidence_classification: "static",
  evidence_strength: "single_source",
  source_artifact_sha256: "a".repeat(64),
  source_location: { file: "AndroidManifest.xml", line: 12 },
  observed_at: "2026-10-22T00:00:00Z",
  provenance: {},
  raw_output_object_id: "object-1",
  raw_output_sha256: "b".repeat(64),
  remediation: "Remove the permission if it is not used.",
  mitre_attack: [],
  tags: [],
  triage_status: "unreviewed",
};

const FINDINGS = {
  job_id: JOB_ID,
  contract_version: "1.0",
  normalizer_version: "1.0.0",
  total: 1,
  limit: 50,
  offset: 0,
  items: [FINDING],
};

const GROUPS = {
  total: 1,
  limit: 50,
  offset: 0,
  items: [
    {
      group_id: "group-1",
      issue_key: "android.permission.READ_SMS",
      kind: "issue",
      primary_finding_id: "finding-1",
      member_count: 1,
      distinct_engines: ["androguard"],
      constitutes_confirmation: false,
      members: [
        {
          finding_id: "finding-1",
          engine: "androguard",
          relation: "primary",
          independently_conclusive: true,
        },
      ],
    },
  ],
};

function mockFindings(overrides: { findings?: unknown } = {}) {
  return mockFetch({
    "/api/v1/analysis/jobs": (url: string) =>
      url.includes("/findings")
        ? overrides.findings ?? FINDINGS
        : url.includes("/finding-groups")
          ? GROUPS
          : url.includes("/dispositions")
            ? []
            : { total: 1, limit: 50, offset: 0, items: [JOB] },
    "/api/v1/session": {
      user_id: "analyst",
      roles: ["analyst"],
      auth_method: "api-key",
      authenticated: true,
      permitted_actions: ["read", "write"],
      deployment: "local",
      max_upload_bytes: 104857600,
      analysis_engines: ["androguard"],
      analysis_engine_catalogue: { androguard: "3.3.5" },
    },
  });
}

describe("the findings explorer", () => {
  beforeEach(() => {
    resetNavigation();
    searchParamsMock.current = new URLSearchParams(`job=${JOB_ID}`);
  });

  it("lists the finding the API returned with its severity and engine", async () => {
    mockFindings();
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(
      await screen.findByText("The application requests the SMS permission"),
    ).toBeInTheDocument();
    expect(screen.getByText("androguard")).toBeInTheDocument();
    expect(screen.getByText("androguard.rule.sms")).toBeInTheDocument();
    expect(screen.getByText("High")).toBeInTheDocument();
  });

  it("says that no confidence was reported rather than showing zero", async () => {
    mockFindings({
      findings: {
        ...FINDINGS,
        items: [{ ...FINDING, confidence: null }],
      },
    });
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(await screen.findByText("conf not reported")).toBeInTheDocument();
  });

  it("shows the observation, its evidence and its caveats in the detail panel", async () => {
    mockFindings();
    searchParamsMock.current = new URLSearchParams(
      `job=${JOB_ID}&finding=finding-1`,
    );
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(await screen.findByText("Supporting evidence")).toBeInTheDocument();
    expect(screen.getByText(/manifest\.xml#permission/)).toBeInTheDocument();
    expect(
      screen.getByText(/Remove the permission if it is not used/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/This panel shows what one engine reported/),
    ).toBeInTheDocument();
  });

  it("records the analyst's conclusion on the server", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFindings();
    searchParamsMock.current = new URLSearchParams(
      `job=${JOB_ID}&finding=finding-1`,
    );
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    await screen.findByText("Record a disposition");

    await user.selectOptions(
      await screen.findByLabelText(/Conclusion/),
      "rejected",
    );
    await user.type(
      screen.getByLabelText(/Reason/),
      "The permission is required for the app's core function.",
    );
    await user.click(
      screen.getByRole("button", { name: "Record the disposition" }),
    );

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        (entry) =>
          String(entry[0]).includes("/disposition") &&
          (entry[1] as RequestInit | undefined)?.method === "POST",
      );
      expect(call).toBeDefined();
      const body = JSON.parse(
        String((call?.[1] as RequestInit | undefined)?.body),
      );
      expect(body.status).toBe("rejected");
      expect(body.reason).toContain("core function");
    });
  });

  it("refuses a rejection without a reason, because the API would", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFindings();
    searchParamsMock.current = new URLSearchParams(
      `job=${JOB_ID}&finding=finding-1`,
    );
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    await screen.findByText("Record a disposition");
    await user.selectOptions(
      await screen.findByLabelText(/Conclusion/),
      "rejected",
    );
    await user.click(
      screen.getByRole("button", { name: "Record the disposition" }),
    );

    expect(
      await screen.findByText(
        /A rejection and an acceptance have to be justified/,
      ),
    ).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        (entry) =>
          String(entry[0]).includes("/disposition") &&
          (entry[1] as RequestInit | undefined)?.method === "POST",
      ),
    ).toBe(false);
  });

  it("keeps the access-denied answer from the server", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/v1/analysis/jobs": (url: string) =>
        url.includes("/disposition")
          ? errorResponse(
              403,
              "forbidden",
              "Your role does not permit this action.",
            )
          : url.includes("/findings")
            ? FINDINGS
            : url.includes("/finding-groups")
              ? GROUPS
              : url.includes("/dispositions")
                ? []
                : { total: 1, limit: 50, offset: 0, items: [JOB] },
      "/api/v1/session": {
        user_id: "viewer",
        roles: ["viewer"],
        auth_method: "api-key",
        authenticated: true,
        permitted_actions: ["read"],
        deployment: "local",
        max_upload_bytes: 1,
        analysis_engines: [],
        analysis_engine_catalogue: {},
      },
    });
    searchParamsMock.current = new URLSearchParams(
      `job=${JOB_ID}&finding=finding-1`,
    );
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    await screen.findByText("Record a disposition");
    await user.click(
      screen.getByRole("button", { name: "Record the disposition" }),
    );

    expect(
      await screen.findByText(/Your role does not permit this action/),
    ).toBeInTheDocument();
  });

  it("puts the selected finding into the URL, so a finding is linkable", async () => {
    const user = userEvent.setup();
    mockFindings();
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    await screen.findByText("The application requests the SMS permission");
    await user.click(
      screen.getByRole("button", {
        name: /The application requests the SMS permission/,
      }),
    );

    expect(routerMock.replace).toHaveBeenCalledWith(
      expect.stringContaining("finding=finding-1"),
    );
  });

  it("says that no finding matches the query rather than that the run was clean", async () => {
    mockFindings({
      findings: { ...FINDINGS, total: 0, items: [] },
    });
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(
      await screen.findByText("No finding matches this query."),
    ).toBeInTheDocument();
    expect(screen.getByText(/the coverage view says so/)).toBeInTheDocument();
  });

  it("reports a failure to load the findings instead of showing an empty table", async () => {
    mockFetch({
      "/api/v1/analysis/jobs": (url: string) =>
        url.includes("/findings")
          ? errorResponse(500, "internal_error", "Internal server error.", true)
          : url.includes("/finding-groups")
            ? GROUPS
            : url.includes("/dispositions")
              ? []
              : { total: 1, limit: 50, offset: 0, items: [JOB] },
      "/api/v1/session": {
        user_id: "analyst",
        roles: ["analyst"],
        auth_method: "api-key",
        authenticated: true,
        permitted_actions: ["read"],
        deployment: "local",
        max_upload_bytes: 1,
        analysis_engines: [],
        analysis_engine_catalogue: {},
      },
    });
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(
      await screen.findByText(/Internal server error\./),
    ).toBeInTheDocument();
  });

  it("keeps the disposition history beside the finding", async () => {
    mockFetch({
      "/api/v1/analysis/jobs": (url: string) =>
        url.includes("/findings")
          ? FINDINGS
          : url.includes("/finding-groups")
            ? GROUPS
            : url.includes("/dispositions")
              ? [
                  {
                    id: "d1",
                    finding_id: "finding-1",
                    status: "confirmed",
                    previous_status: null,
                    note: "Confirmed by the analyst",
                    reason: null,
                    actor: "analyst",
                    created_at: "2026-10-22T01:00:00Z",
                  },
                ]
              : { total: 1, limit: 50, offset: 0, items: [JOB] },
      "/api/v1/session": {
        user_id: "analyst",
        roles: ["analyst"],
        auth_method: "api-key",
        authenticated: true,
        permitted_actions: ["read"],
        deployment: "local",
        max_upload_bytes: 1,
        analysis_engines: [],
        analysis_engine_catalogue: {},
      },
    });
    searchParamsMock.current = new URLSearchParams(
      `job=${JOB_ID}&finding=finding-1`,
    );
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );

    expect(await screen.findByText("Disposition history")).toBeInTheDocument();
    expect(screen.getByText(/Confirmed by the analyst/)).toBeInTheDocument();
  });

  it("asks which run the findings belong to", async () => {
    mockFindings();
    renderWithProviders(
      <FindingsPage
        params={{ caseId: "22222222-2222-2222-2222-222222222222" }}
      />,
    );
    const select = await screen.findByLabelText("Analysis run");
    expect(select).toBeInTheDocument();
    expect(select).toHaveAttribute("id", "finding-job");
  });
});
