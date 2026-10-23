import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import IntelligencePage from "@/app/cases/[caseId]/intelligence/page";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";

const CASE_ID = "22222222-2222-2222-2222-222222222222";
const SNAPSHOT_ID = "snap_0123456789abcdef01234567";

const SESSION = {
  user_id: "admin",
  roles: ["admin", "analyst"],
  auth_method: "api-key",
  authenticated: true,
  permitted_actions: ["read", "write", "create", "export", "admin"],
  deployment: "local",
  max_upload_bytes: 104857600,
  analysis_engines: ["androguard", "yara"],
  analysis_engine_catalogue: { androguard: "3.3.5", yara: "3.11.0" },
};

const SNAPSHOT = {
  snapshot_id: SNAPSHOT_ID,
  name: "Fixture feed",
  source: "Fixture publisher",
  source_version: "2026.10",
  license: "CC-BY-4.0",
  redistribution_notes: "May be redistributed with attribution.",
  schema_version: "2.1",
  bundle_sha256: "a".repeat(64),
  signature_status: "not_provided",
  object_count: 12,
  indicator_count: 7,
  skipped_count: 1,
  warnings: [],
  active: true,
  valid_from: "2026-10-01T00:00:00Z",
  valid_until: "2026-12-31T00:00:00Z",
  imported_at: "2026-10-20T00:00:00Z",
  imported_by: "admin",
  activated_at: "2026-10-20T00:05:00Z",
};

const INACTIVE_SNAPSHOT = {
  ...SNAPSHOT,
  snapshot_id: "snap_fedcba9876543210fedcba98",
  name: "Older feed",
  active: false,
  activated_at: null,
};

const MATCHES = {
  snapshot: {
    snapshot_id: SNAPSHOT_ID,
    name: SNAPSHOT.name,
    source: SNAPSHOT.source,
    source_version: SNAPSHOT.source_version,
    license: SNAPSHOT.license,
    redistribution_notes: SNAPSHOT.redistribution_notes,
    schema_version: SNAPSHOT.schema_version,
    bundle_sha256: SNAPSHOT.bundle_sha256,
    signature_status: SNAPSHOT.signature_status,
    indicator_count: SNAPSHOT.indicator_count,
    skipped_count: SNAPSHOT.skipped_count,
    valid_from: SNAPSHOT.valid_from,
    valid_until: SNAPSHOT.valid_until,
    activated_at: SNAPSHOT.activated_at,
  },
  matches: [
    {
      node_id: "node-1",
      artifact_id: "33333333-3333-3333-3333-333333333333",
      finding_id: "finding-1",
      observed_label: "example.test",
      indicator_type: "domain",
      indicator_subtype: null,
      indicator_value: "example.test",
      indicator_name: "Known command-and-control domain",
      confidence: 80,
      labels: ["c2"],
      valid_until: "2026-12-31T00:00:00Z",
      stix_id: "indicator--example",
      snapshot_id: SNAPSHOT_ID,
    },
  ],
  status: "hit",
  detail: null,
};

const PROVIDER = {
  provider: "malwarebazaar",
  enabled: true,
  available: true,
  credential_configured: true,
  terms_url: "https://example.invalid/terms",
  terms_version: "2026-01",
  license: "Provider terms apply",
  supported_query_types: ["sha256", "url"],
  config_digest: "b".repeat(64),
  updated_at: "2026-10-20T00:00:00Z",
  updated_by: "admin",
};

const DISABLED_PROVIDER = {
  ...PROVIDER,
  enabled: false,
  available: false,
};

const QUERIES = {
  total: 1,
  limit: 25,
  offset: 0,
  items: [
    {
      provider: "malwarebazaar",
      query_type: "sha256",
      query_value_digest: "c".repeat(64),
      status: "miss",
      http_status: 200,
      duration_ms: 42,
      response_sha256: "d".repeat(64),
      cache_hit: false,
      stale: false,
      consent_recorded: true,
      error_detail: null,
      provider_version: "2026.10",
      searched_at: "2026-10-20T00:01:00Z",
      expires_at: "2026-10-21T00:01:00Z",
    },
  ],
};

const PACK = {
  pack_id: "yara_0123456789abcdef01234567",
  name: "Fixture pack",
  version: "1.0.0",
  source: "Analyst",
  license: "Internal use",
  rules_sha256: "e".repeat(64),
  status: "inactive",
  created_at: "2026-10-20T00:00:00Z",
  created_by: "admin",
  activated_at: null,
};

const PREVIEW = {
  evaluated_cases: 3,
  skipped_legal_hold: 1,
  skipped_missing_window: 1,
  total_bytes: 0,
  candidates: [],
};

function baseRoutes(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const defaults: Record<string, unknown> = {
    "/api/v1/session": SESSION,
    [`/api/v1/cases/${CASE_ID}/intel/matches`]: MATCHES,
    [`/api/v1/cases/${CASE_ID}/intel/queries`]: QUERIES,
    "/api/v1/intel/snapshots/import": {
      snapshot: SNAPSHOT,
      created: true,
    },
    "/api/v1/intel/snapshots/active": SNAPSHOT,
    "/api/v1/intel/snapshots": {
      total: 2,
      limit: 25,
      offset: 0,
      items: [SNAPSHOT, INACTIVE_SNAPSHOT],
    },
    "/api/v1/intel/providers": { items: [PROVIDER] },
    "/api/v1/intel/yara/packs": {
      total: 1,
      limit: 25,
      offset: 0,
      items: [PACK],
    },
    "/api/v1/retention/preview": PREVIEW,
  };
  return {
    ...overrides,
    ...Object.fromEntries(
      Object.entries(defaults).filter(([path]) => !(path in overrides)),
    ),
  };
}

function renderPage() {
  return renderWithProviders(<IntelligencePage params={{ caseId: CASE_ID }} />);
}

describe("the intelligence page", () => {
  beforeEach(() => resetNavigation());

  it("shows the offline match with its snapshot, value and confidence", async () => {
    mockFetch(baseRoutes());
    renderPage();

    expect(
      await screen.findByText("Offline indicator matches"),
    ).toBeInTheDocument();
    expect((await screen.findAllByText("example.test")).length).toBeGreaterThan(
      0,
    );
    expect(
      screen.getByText("Known command-and-control domain"),
    ).toBeInTheDocument();
    expect(screen.getAllByText("Fixture feed").length).toBeGreaterThan(0);
    expect(screen.getByText("Hit")).toBeInTheDocument();
    expect(screen.getByText("80")).toBeInTheDocument();
  });

  it("offers case and snapshot STIX exports without conflating them with evidence", async () => {
    mockFetch(baseRoutes());
    renderPage();

    const caseExport = await screen.findByRole("link", { name: "Export STIX" });
    expect(caseExport).toHaveAttribute(
      "href",
      `/api/v1/cases/${CASE_ID}/intel/export.stix`,
    );
    expect(caseExport).toHaveAttribute("download");

    const snapshotExports = await screen.findAllByRole("link", {
      name: "STIX",
    });
    expect(snapshotExports.map((link) => link.getAttribute("href"))).toEqual([
      `/api/v1/intel/snapshots/${SNAPSHOT_ID}/export.stix`,
      `/api/v1/intel/snapshots/${INACTIVE_SNAPSHOT.snapshot_id}/export.stix`,
    ]);
    expect(
      screen.getByText(/it does not turn a rule match into an indicator/i),
    ).toBeInTheDocument();
  });

  it("shows stale offline intelligence as stale, not as a current hit", async () => {
    mockFetch(
      baseRoutes({
        [`/api/v1/cases/${CASE_ID}/intel/matches`]: {
          ...MATCHES,
          status: "stale",
          detail: "The active snapshot expired at 2026-10-01T00:00:00Z.",
        },
      }),
    );
    renderPage();

    expect(
      await screen.findByText("The active intelligence is stale."),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText(
        "The active snapshot expired at 2026-10-01T00:00:00Z.",
      ).length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText("Stale").length).toBeGreaterThan(0);
  });

  it("requires consent and a reference before a lookup leaves the deployment", async () => {
    const user = userEvent.setup();
    const lookup = vi.fn((_url: string, _init?: RequestInit) => ({
      provider: "malwarebazaar",
      query_type: "sha256",
      status: "miss",
      summary: {},
      cache_hit: false,
      stale: false,
      expires_at: null,
      detail: null,
      provider_version: "2026.10",
    }));
    mockFetch(
      baseRoutes({
        [`/api/v1/cases/${CASE_ID}/intel/lookup`]: lookup,
      }),
    );
    renderPage();

    const value = await screen.findByLabelText(/^Value/);
    const lookupButton = screen.getByRole("button", { name: "Look up" });
    expect(lookupButton).toBeDisabled();

    await user.type(value, "f".repeat(64));
    const consent = screen.getByRole("checkbox", {
      name: /I consent to sending this value/,
    });
    await user.click(consent);
    expect(lookupButton).toBeDisabled();

    await user.type(screen.getByLabelText(/^Consent reference/), "ticket-1234");
    expect(lookupButton).toBeEnabled();
    await user.click(lookupButton);

    await waitFor(() => expect(lookup).toHaveBeenCalledTimes(1));
    const body = JSON.parse(String(lookup.mock.calls.at(-1)?.[1]?.body));
    expect(body).toEqual({
      provider: "malwarebazaar",
      query_type: "sha256",
      value: "f".repeat(64),
      consent: true,
      consent_reference: "ticket-1234",
    });
    expect(
      await screen.findByText(/A miss does not mean the sample is benign/),
    ).toBeInTheDocument();
  });

  it("imports a snapshot with the exact metadata the analyst entered", async () => {
    const user = userEvent.setup();
    const routes = baseRoutes();
    mockFetch(routes);
    renderPage();

    await screen.findByText("Import a STIX 2.1 bundle");
    await waitFor(() =>
      expect(
        screen.queryByText(/Import is disabled because/),
      ).not.toBeInTheDocument(),
    );
    const file = new File(['{"type":"bundle"}'], "feed.json", {
      type: "application/json",
    });
    await user.upload(screen.getByLabelText(/^STIX bundle/), file);
    await user.type(screen.getByLabelText(/^Snapshot name/), "Imported feed");
    await user.type(
      screen.getByLabelText(/^Snapshot source(?! version)/),
      "Feed publisher",
    );
    await user.type(
      screen.getByLabelText(/^Snapshot source version/),
      "2026.10",
    );
    await user.type(screen.getByLabelText(/^Snapshot licence/), "CC-BY-4.0");
    await user.type(
      screen.getByLabelText(/^Redistribution notes/),
      "Attribution required.",
    );
    await user.click(screen.getByRole("button", { name: "Import snapshot" }));

    expect(
      await screen.findByText("The snapshot was imported."),
    ).toBeInTheDocument();

    const call = vi
      .mocked(fetch)
      .mock.calls.find(([url]) => String(url).includes("/snapshots/import"));
    expect(call).toBeDefined();
    const body = call?.[1]?.body;
    expect(body).toBeInstanceOf(FormData);
    const form = body as FormData;
    expect(form.get("name")).toBe("Imported feed");
    expect(form.get("source")).toBe("Feed publisher");
    expect(form.get("source_version")).toBe("2026.10");
    expect(form.get("license")).toBe("CC-BY-4.0");
    expect(form.get("redistribution_notes")).toBe("Attribution required.");
    expect((form.get("file") as File).name).toBe("feed.json");
  });

  it("enables a provider only after its terms are accepted", async () => {
    const user = userEvent.setup();
    const patch = vi.fn(
      (_url: string, _init?: RequestInit) => DISABLED_PROVIDER,
    );
    mockFetch(
      baseRoutes({
        "/api/v1/intel/providers": (url: string, init?: RequestInit) =>
          init?.method === "PATCH"
            ? patch(url, init)
            : { items: [DISABLED_PROVIDER] },
      }),
    );
    renderPage();

    const enable = await screen.findByRole("button", { name: "Enable" });
    expect(enable).toBeDisabled();
    await user.click(
      screen.getByRole("checkbox", { name: /Accept the 2026-01 terms/ }),
    );
    expect(enable).toBeEnabled();
    await user.click(enable);

    await waitFor(() => expect(patch).toHaveBeenCalledTimes(1));
    const body = JSON.parse(String(patch.mock.calls[0]?.[1]?.body));
    expect(body).toEqual({ enabled: true, terms_accepted: true });
  });

  it("creates a YARA pack from the exact rule text and leaves it inactive", async () => {
    const user = userEvent.setup();
    const create = vi.fn(() => ({
      pack: PACK,
      created: true,
    }));
    mockFetch(
      baseRoutes({
        "/api/v1/intel/yara/packs": (url: string, init?: RequestInit) =>
          init?.method === "POST"
            ? create()
            : {
                total: 1,
                limit: 25,
                offset: 0,
                items: [PACK],
              },
      }),
    );
    renderPage();

    await screen.findByText("Create a pack");
    await user.type(screen.getByLabelText(/^Pack name/), "Analyst pack");
    await user.type(screen.getByLabelText(/^Pack version/), "1.0.0");
    await user.type(screen.getByLabelText(/^Pack source/), "Analyst");
    await user.type(screen.getByLabelText(/^Pack licence/), "Internal use");
    const rules = "rule Example { condition: true }";
    await user.type(
      screen.getByLabelText(/^Rules/),
      "rule Example {{ condition: true }",
    );
    await user.click(screen.getByRole("button", { name: "Create pack" }));

    expect(
      await screen.findByText("The YARA pack was created."),
    ).toBeInTheDocument();
    expect(create).toHaveBeenCalledTimes(1);
    const body = JSON.parse(
      String(
        vi
          .mocked(fetch)
          .mock.calls.find(
            ([url, init]) =>
              String(url).includes("/yara/packs") && init?.method === "POST",
          )?.[1]?.body,
      ),
    );
    expect(body).toMatchObject({
      name: "Analyst pack",
      version: "1.0.0",
      source: "Analyst",
      license: "Internal use",
      rules_text: rules,
    });
  });

  it("runs retention only after the analyst acknowledges permanent deletion", async () => {
    const user = userEvent.setup();
    const candidate = {
      case_id: "11111111-1111-1111-1111-111111111111",
      name: "Expired case",
      retention_policy: "30d",
      deleted_at: "2026-09-01T00:00:00Z",
      expires_at: "2026-10-01T00:00:00Z",
      artifact_count: 2,
      total_size_bytes: 2048,
    };
    const preview = {
      ...PREVIEW,
      total_bytes: 2048,
      candidates: [candidate],
    };
    const run = vi.fn(() => ({
      ...preview,
      total_bytes: 2048,
      deleted_case_ids: [candidate.case_id],
      failures: [],
    }));
    mockFetch(
      baseRoutes({
        "/api/v1/retention/preview": preview,
        "/api/v1/retention/run": run,
      }),
    );
    renderPage();

    expect(await screen.findByText("Expired case")).toBeInTheDocument();
    const runButton = screen.getByRole("button", { name: "Run retention" });
    expect(runButton).toBeDisabled();

    await user.click(
      screen.getByRole("checkbox", {
        name: /I understand this permanently deletes/,
      }),
    );
    expect(runButton).toBeEnabled();
    await user.click(runButton);

    expect(
      await screen.findByText("Retention run finished"),
    ).toBeInTheDocument();
    expect(run).toHaveBeenCalledTimes(1);
    expect(screen.getAllByText(candidate.case_id).length).toBeGreaterThan(0);
  });

  it("disables administrator controls with the reason when the role is absent", async () => {
    mockFetch(
      baseRoutes({
        "/api/v1/session": {
          ...SESSION,
          user_id: "analyst",
          roles: ["analyst"],
          permitted_actions: ["read", "write"],
        },
        "/api/v1/intel/providers": { items: [DISABLED_PROVIDER] },
        "/api/v1/retention/preview": undefined,
      }),
    );
    renderPage();

    expect(
      await screen.findByRole("button", { name: "Enable" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Import snapshot" }),
    ).toBeDisabled();
    expect(
      screen.getByText(/Retention is an administrator operation/),
    ).toBeInTheDocument();
    expect(screen.getAllByText(/administrator role/).length).toBeGreaterThan(2);
  });
});
