import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import axe from "axe-core";

import DashboardPage from "@/app/page";
import CasesPage from "@/app/cases/page";
import NewCasePage from "@/app/cases/new/page";
import HealthPage from "@/app/health/page";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";

/**
 * The accessibility tests.
 *
 * `axe-core` checks the rules that can be checked on a rendered tree:
 * the accessible names, the roles, the form associations, the heading
 * order, the landmark structure and the ARIA states. It cannot judge
 * the *meaning* of a page, and it cannot measure the contrast of a
 * gradient — the contrast of this interface is verified by the token
 * table in `docs/frontend/ACCESSIBILITY.md` instead.
 *
 * A violation is a failure. The rules that axe cannot evaluate in jsdom
 * (colour contrast, for one) are switched off explicitly rather than
 * silently.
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
  queue_depth: 0,
  depth_by_band: {},
  oldest_waiting_seconds: null,
  counts_by_status: {},
  active_jobs: 0,
  failed_jobs: 0,
  timed_out_jobs: 0,
  stale_tasks: 0,
  workers: [],
};

/** The rules axe cannot judge in jsdom. */
const AXE_OPTIONS = {
  rules: {
    // jsdom has no layout, so axe cannot compute a colour contrast.
    "color-contrast": { enabled: false },
    // The pages are rendered without the application shell here.
    "landmark-one-main": { enabled: false },
    "page-has-heading-one": { enabled: false },
    region: { enabled: false },
  },
};

async function audit(): Promise<axe.Result[]> {
  const results = await axe.run(document.body, AXE_OPTIONS);
  return results.violations;
}

describe("the accessibility of the pages", () => {
  beforeEach(() => resetNavigation());

  it("the dashboard has no violations", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
      "/api/v1/analysis/jobs": { total: 0, limit: 10, offset: 0, items: [] },
      "/api/v1/cases": { total: 0, limit: 1, offset: 0, items: [] },
    });
    renderWithProviders(<DashboardPage />);
    await screen.findByText("Cases you can reach");
    // Let every dashboard query settle before auditing. The heading is
    // static; the values are not, and an update after the test finishes is
    // an act() warning rather than an accessibility result.
    await screen.findByText("No analysis has been submitted.");
    await waitFor(() => {
      expect(screen.queryAllByText("…")).toHaveLength(0);
    });

    const violations = await audit();
    expect(violations.map((violation) => violation.id)).toEqual([]);
  });

  it("the case list has no violations", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/cases": {
        total: 1,
        limit: 25,
        offset: 0,
        items: [
          {
            id: "11111111-1111-1111-1111-111111111111",
            name: "A case",
            description: null,
            retention_policy: null,
            legal_hold: false,
            tags: [],
            created_at: "2026-10-20T10:00:00Z",
            updated_at: "2026-10-20T10:00:00Z",
            deleted_at: null,
            created_by: "analyst",
          },
        ],
      },
    });
    renderWithProviders(<CasesPage />);
    await screen.findByText("A case");

    const violations = await audit();
    expect(violations.map((violation) => violation.id)).toEqual([]);
  });

  it("the create-case form has no violations", async () => {
    mockFetch({ "/api/v1/session": SESSION });
    renderWithProviders(<NewCasePage />);
    await waitFor(() => {
      expect(screen.getByLabelText(/^Name/)).toBeInTheDocument();
    });

    const violations = await audit();
    expect(violations.map((violation) => violation.id)).toEqual([]);
  });

  it("the health page has no violations", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/health": HEALTH,
      "/api/v1/analysis/queue": QUEUE,
    });
    renderWithProviders(<HealthPage />);
    await screen.findByText("The API");
    // Wait for the queries to settle before auditing: an update that lands
    // after the test has finished is an act() warning, not an accessibility
    // violation, and it hides the page state the audit actually saw.
    await screen.findByText("version 1.0.0");
    await screen.findByText("Queue reachable");
    await waitFor(() => {
      expect(
        screen.queryByText("Reading the workers…"),
      ).not.toBeInTheDocument();
    });

    const violations = await audit();
    expect(violations.map((violation) => violation.id)).toEqual([]);
  });
});

describe("the semantics the interface relies on", () => {
  beforeEach(() => resetNavigation());

  it("names every icon-only control", async () => {
    mockFetch({ "/api/v1/session": SESSION });
    renderWithProviders(<NewCasePage />);
    await waitFor(() => {
      expect(screen.getByLabelText(/^Name/)).toBeInTheDocument();
    });
    // The close control of the dialog and the copy control of a digest
    // are icon-only, and both carry an accessible name.
    const unnamed = Array.from(
      document.querySelectorAll("button, a[href]"),
    ).filter((element) => {
      const name = (
        element.getAttribute("aria-label") ??
        element.textContent ??
        ""
      ).trim();
      return name.length === 0;
    });
    expect(unnamed).toEqual([]);
  });

  it("associates every form control with a label", async () => {
    mockFetch({ "/api/v1/session": SESSION });
    renderWithProviders(<NewCasePage />);
    await waitFor(() => {
      expect(screen.getByLabelText(/^Name/)).toBeInTheDocument();
    });
    const controls = Array.from(
      document.querySelectorAll("input, textarea, select"),
    );
    expect(controls.length).toBeGreaterThan(0);
    for (const control of controls) {
      const labelled =
        control.getAttribute("aria-label") !== null ||
        control.getAttribute("aria-labelledby") !== null ||
        (control.id !== "" &&
          document.querySelector(`label[for="${control.id}"]`) !== null) ||
        // A control wrapped by its label is labelled too.
        control.closest("label") !== null;
      expect(labelled).toBe(true);
    }
  });

  it("gives every table a caption", async () => {
    mockFetch({
      "/api/v1/session": SESSION,
      "/api/v1/cases": {
        total: 1,
        limit: 25,
        offset: 0,
        items: [
          {
            id: "11111111-1111-1111-1111-111111111111",
            name: "A case",
            description: null,
            retention_policy: null,
            legal_hold: false,
            tags: [],
            created_at: "2026-10-20T10:00:00Z",
            updated_at: "2026-10-20T10:00:00Z",
            deleted_at: null,
            created_by: "analyst",
          },
        ],
      },
    });
    renderWithProviders(<CasesPage />);
    await screen.findByText("A case");

    const tables = Array.from(document.querySelectorAll("table"));
    expect(tables.length).toBeGreaterThan(0);
    for (const table of tables) {
      expect(table.querySelector("caption")).not.toBeNull();
    }
  });
});
