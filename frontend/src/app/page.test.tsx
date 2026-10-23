import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import DashboardPage from "@/app/page";
import { mockFetch, renderWithProviders, errorResponse } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";

/**
 * The dashboard tests.
 *
 * The dashboard is the first thing an analyst sees, and its failure
 * mode is the worst one available: a metric that looks like a number
 * and is not. These tests pin down where each number comes from and
 * what happens when the source does not answer.
 */

const SESSION = {
  user_id: "analyst",
  roles: ["analyst"],
  auth_method: "api-key",
  authenticated: true,
  permitted_actions: ["read", "write", "create"],
  deployment: "local",
  max_upload_bytes: 104857600,
  analysis_engines: ["androguard"],
  analysis_engine_catalogue: { androguard: "3.3.5" },
};

const HEALTH = {
  status: "ok",
  version: "1.0.0",
  services: { database: "healthy", redis: "healthy", minio: "healthy" },
};

const QUEUE = {
  queue_reachable: true,
  queue_depth: 2,
  depth_by_band: { "1": 1, "5": 1, "10": 0 },
  oldest_waiting_seconds: 4,
  counts_by_status: { queued: 2 },
  active_jobs: 1,
  failed_jobs: 0,
  timed_out_jobs: 0,
  stale_tasks: 0,
  workers: [],
};

const JOBS = {
  total: 1,
  limit: 10,
  offset: 0,
  items: [
    {
      id: "11111111-1111-1111-1111-111111111111",
      case_id: "22222222-2222-2222-2222-222222222222",
      artifact_id: "33333333-3333-3333-3333-333333333333",
      status: "partial",
      tasks: [
        {
          id: "task-1",
          engine: "androguard",
          engine_version: "3.3.5",
          outcome: "succeeded_with_findings",
          findings_count: 3,
          status: "succeeded",
        },
      ],
      analysis_completed: false,
      cancel_reason: null,
      cancel_requested_at: null,
      completed_at: null,
      config_digests: {},
      coverage: {},
      engine_versions: {},
      ruleset_versions: {},
      requested_by: "analyst",
      retry_count: 0,
      started_at: "2026-10-22T00:00:00Z",
      idempotency_key: null,
    },
  ],
};

describe("the dashboard", () => {
  beforeEach(() => {
    resetNavigation();
  });

  it("shows the counts the API reported and names their source", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": JOBS,
      "/api/v1/cases": { total: 4, limit: 1, offset: 0, items: [] },
    });

    renderWithProviders(<DashboardPage />);

    expect(await screen.findByText("Cases you can reach")).toBeInTheDocument();
    expect(await screen.findByText("4")).toBeInTheDocument();
    expect(
      screen.getByText(/GET \/api\/v1\/cases, which is filtered by ownership/),
    ).toBeInTheDocument();
    expect(screen.getByText("Jobs in the queue")).toBeInTheDocument();
  });

  it("says that a metric is unavailable rather than showing a zero", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": errorResponse(
        503,
        "service_unavailable",
        "The queue is unavailable.",
        true,
      ),
      "/api/v1/analysis/jobs": JOBS,
      "/api/v1/cases": { total: 4, limit: 1, offset: 0, items: [] },
    });

    renderWithProviders(<DashboardPage />);

    await waitFor(() => {
      expect(screen.getAllByText("Unavailable").length).toBeGreaterThan(0);
    });
    expect(
      screen.getAllByText("The queue endpoint did not answer.").length,
    ).toBeGreaterThan(0);
  });

  it("shows the recent run with its status and the outcome of its engine", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": JOBS,
      "/api/v1/cases": { total: 0, limit: 1, offset: 0, items: [] },
    });

    renderWithProviders(<DashboardPage />);

    expect(await screen.findByText("Partial")).toBeInTheDocument();
    expect(
      await screen.findByText("androguard: succeeded with findings"),
    ).toBeInTheDocument();
  });

  it("says that nothing has run yet, and does not call it a clean result", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": { total: 0, limit: 10, offset: 0, items: [] },
      "/api/v1/cases": { total: 0, limit: 1, offset: 0, items: [] },
    });

    renderWithProviders(<DashboardPage />);

    expect(
      await screen.findByText("No analysis has been submitted."),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Nothing has run yet. That is not the same as a run that found nothing.",
      ),
    ).toBeInTheDocument();
  });

  it("asks the analyst to sign in when the deployment requires a key", async () => {
    mockFetch({
      "/api/v1/session": errorResponse(
        401,
        "unauthenticated",
        "This deployment requires an API key.",
      ),
      "/api/v1/health": HEALTH,
    });

    renderWithProviders(<DashboardPage />);

    expect(
      await screen.findByText("This deployment requires an API key."),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toBeInTheDocument();
  });

  it("does not show a service as healthy when the endpoint says otherwise", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": {
        status: "degraded",
        version: "1.0.0",
        services: { database: "healthy", redis: "unhealthy", minio: "healthy" },
      },
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": { total: 0, limit: 10, offset: 0, items: [] },
      "/api/v1/cases": { total: 0, limit: 1, offset: 0, items: [] },
    });

    renderWithProviders(<DashboardPage />);

    await waitFor(() => {
      expect(screen.getByText("unhealthy")).toBeInTheDocument();
    });
    // The two healthy services are still reported as healthy: the
    // interface does not paint the whole deployment with the failure of
    // one dependency.
    expect(screen.getAllByText("healthy")).toHaveLength(2);
  });

  it("does not offer a sign-in action while the session is still loading", async () => {
    mockFetch({});
    renderWithProviders(<DashboardPage />);
    expect(
      screen.queryByText("This deployment requires an API key."),
    ).not.toBeInTheDocument();
  });
});

describe("the dashboard link", () => {
  beforeEach(() => resetNavigation());

  it("links to the case list", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": { total: 0, limit: 10, offset: 0, items: [] },
      "/api/v1/cases": { total: 0, limit: 1, offset: 0, items: [] },
    });
    renderWithProviders(<DashboardPage />);
    const link = await screen.findByRole("link", { name: "New case" });
    expect(link).toHaveAttribute("href", "/cases/new");
    await user.click(link);
  });
});
