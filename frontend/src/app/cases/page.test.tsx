import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import CasesPage from "@/app/cases/page";
import { errorResponse, mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation, routerMock } from "@/test/navigation-mock";

/**
 * The case list tests.
 *
 * The list is the API's: the interface asks for one bounded page and
 * shows the total the API counted. The tests pin that down, and they
 * pin down the one place where the interface filters by itself — the
 * page filter, which says out loud that it narrows the loaded page and
 * nothing else.
 */

const CASES = {
  total: 3,
  limit: 25,
  offset: 0,
  items: [
    {
      id: "11111111-1111-1111-1111-111111111111",
      name: "Sideloaded installer",
      description: "An installer that was downloaded outside the store.",
      retention_policy: null,
      legal_hold: false,
      tags: ["phishing"],
      created_at: "2026-10-20T10:00:00Z",
      updated_at: "2026-10-21T11:00:00Z",
      deleted_at: null,
      created_by: "analyst",
    },
    {
      id: "22222222-2222-2222-2222-222222222222",
      name: "Archived investigation",
      description: null,
      retention_policy: "default",
      legal_hold: true,
      tags: [],
      created_at: "2026-10-19T10:00:00Z",
      updated_at: "2026-10-19T10:00:00Z",
      deleted_at: "2026-10-20T10:00:00Z",
      created_by: "analyst",
    },
  ],
};

describe("the case list", () => {
  beforeEach(() => {
    resetNavigation();
  });

  it("lists the cases the API returned", async () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    expect(await screen.findByText("Sideloaded installer")).toBeInTheDocument();
    expect(
      screen.getByText("An installer that was downloaded outside the store."),
    ).toBeInTheDocument();
    expect(screen.getAllByText("analyst").length).toBe(2);
  });

  it("shows the total the API counted and says where it came from", async () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    await waitFor(() => {
      expect(screen.getByText(/1–2 of 3 cases/)).toBeInTheDocument();
    });
  });

  it("marks an archived case as archived rather than hiding it", async () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    expect(await screen.findByText("Archived")).toBeInTheDocument();
    expect(screen.getByText("Legal hold")).toBeInTheDocument();
  });

  it("says that there is nothing when the API reports no cases", async () => {
    mockFetch({
      "/api/v1/cases": { total: 0, limit: 25, offset: 0, items: [] },
    });
    renderWithProviders(<CasesPage />);

    expect(
      await screen.findByText("There are no cases yet."),
    ).toBeInTheDocument();
  });

  it("reports a failure instead of showing an empty list", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(
        500,
        "internal_error",
        "Internal server error.",
        true,
      ),
    });
    renderWithProviders(<CasesPage />);

    expect(
      await screen.findByText("Internal server error."),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("There are no cases yet."),
    ).not.toBeInTheDocument();
  });

  it("says that the page filter narrows the loaded page only", async () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    await screen.findByText("Sideloaded installer");
    expect(
      screen.getByText(/narrows the 2 cases on this page only/),
    ).toBeInTheDocument();
  });

  it("filters the loaded page when the analyst types", async () => {
    const user = userEvent.setup();
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    await screen.findByText("Sideloaded installer");
    await user.type(
      screen.getByLabelText("Filter the loaded page"),
      "installer",
    );

    await waitFor(() => {
      expect(
        screen.queryByText("Archived investigation"),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByText("Sideloaded installer")).toBeInTheDocument();
  });

  it("says that a case on another page is not excluded, only not loaded", async () => {
    const user = userEvent.setup();
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    await screen.findByText("Sideloaded installer");
    await user.type(screen.getByLabelText("Filter the loaded page"), "nothing");

    expect(
      await screen.findByText(/a case on another page is not excluded/),
    ).toBeInTheDocument();
  });

  it("pages with the server rather than in the browser", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch({
      "/api/v1/cases": { ...CASES, total: 60 },
    });
    renderWithProviders(<CasesPage />);

    await screen.findByText("Sideloaded installer");
    await user.click(screen.getByRole("button", { name: "Page 2" }));

    await waitFor(() => {
      const urls = fetchMock.mock.calls.map((call) => String(call[0]));
      expect(urls.some((url) => url.includes("offset=25"))).toBe(true);
    });
  });

  it("sends the archived cases flag when the analyst asks for them", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);

    await screen.findByText("Sideloaded installer");
    await user.click(screen.getByLabelText("Include archived cases"));

    await waitFor(() => {
      const urls = fetchMock.mock.calls.map((call) => String(call[0]));
      expect(urls.some((url) => url.includes("include_deleted=true"))).toBe(
        true,
      );
    });
  });

  it("offers a way to create a case", async () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);
    await screen.findByText("Sideloaded installer");
    expect(
      screen.getAllByRole("link", { name: /New case/ }).length,
    ).toBeGreaterThan(0);
  });

  it("asks the analyst to sign in when the deployment requires a key", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(
        401,
        "unauthenticated",
        "This deployment requires an API key.",
      ),
    });
    renderWithProviders(<CasesPage />);

    expect(
      await screen.findByText(
        /This deployment requires an API key and none was presented/,
      ),
    ).toBeInTheDocument();
  });

  it("does not create anything by itself", () => {
    mockFetch({ "/api/v1/cases": CASES });
    renderWithProviders(<CasesPage />);
    expect(routerMock.push).not.toHaveBeenCalled();
  });
});
