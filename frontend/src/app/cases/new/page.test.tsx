import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import NewCasePage from "@/app/cases/new/page";
import { errorResponse, mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation } from "@/test/navigation-mock";

/**
 * The create-case tests.
 *
 * The rule the page has to obey is simple and absolute: the case is
 * only announced as created once the API has confirmed it. Every test
 * here is about the difference between "the analyst pressed the button"
 * and "the case exists".
 */

describe("the create-case flow", () => {
  beforeEach(() => resetNavigation());

  it("refuses to submit without a name and says why", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch({});
    renderWithProviders(<NewCasePage />);

    await user.click(screen.getByRole("button", { name: /Create the case/ }));

    expect(await screen.findByText("A case needs a name.")).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some((call) =>
        String(call[0]).includes("/api/v1/cases"),
      ),
    ).toBe(false);
  });

  it("does not announce a case before the API has confirmed it", async () => {
    const user = userEvent.setup();
    let resolve: ((value: unknown) => void) | undefined;
    mockFetch({
      "/api/v1/cases": () =>
        new Promise((r) => {
          resolve = r;
        }),
    });
    renderWithProviders(<NewCasePage />);

    await user.type(screen.getByLabelText(/^Name/), "A case");
    await user.click(screen.getByRole("button", { name: /Create the case/ }));

    expect(screen.getByText("Creating…")).toBeInTheDocument();
    expect(screen.queryByText(/The case .* exists/)).not.toBeInTheDocument();

    resolve?.({
      id: "11111111-1111-1111-1111-111111111111",
      name: "A case",
      description: null,
      retention_policy: null,
      legal_hold: false,
      tags: [],
      created_at: "2026-10-22T00:00:00Z",
      updated_at: "2026-10-22T00:00:00Z",
      deleted_at: null,
      created_by: "analyst",
    });

    expect(await screen.findByText(/The case .* exists/)).toBeInTheDocument();
    expect(screen.getByTitle(/^case id /)).toHaveTextContent(
      "11111111-1111-1111-1111-111111111111",
    );
  });

  it("attaches the API's field error to the field the API named", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/v1/cases": errorResponse(
        422,
        "validation_error",
        "Invalid request.",
        false,
        [{ location: "name", message: "A case needs a name.", value: null }],
      ),
    });
    renderWithProviders(<NewCasePage />);

    await user.type(screen.getByLabelText(/^Name/), "A case");
    await user.click(screen.getByRole("button", { name: /Create the case/ }));

    expect(await screen.findByText("A case needs a name.")).toBeInTheDocument();
  });

  it("reports a refused creation instead of showing a case that is not there", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/v1/cases": errorResponse(
        403,
        "forbidden",
        "Your role does not permit creating a case.",
      ),
    });
    renderWithProviders(<NewCasePage />);

    await user.type(screen.getByLabelText(/^Name/), "A case");
    await user.click(screen.getByRole("button", { name: /Create the case/ }));

    expect(
      await screen.findByText(/Your role does not permit creating a case\./),
    ).toBeInTheDocument();
    expect(screen.queryByText(/The case .* exists/)).not.toBeInTheDocument();
  });

  it("marks the required fields for a screen reader", async () => {
    mockFetch({});
    renderWithProviders(<NewCasePage />);
    // The required state is announced by the control itself, so the
    // accessible name stays "Name" rather than "Name (required)".
    expect(screen.getByLabelText(/^Name/)).toHaveAttribute(
      "aria-required",
      "true",
    );
  });

  it("labels the fields and associates the description with its control", async () => {
    mockFetch({});
    renderWithProviders(<NewCasePage />);
    const name = screen.getByLabelText(/^Name/);
    expect(name).toHaveAttribute("id", "case-name");
    const description = screen.getByLabelText(/^Description/);
    expect(description).toHaveAttribute("id", "case-description");
    expect(description).toHaveAttribute(
      "aria-describedby",
      expect.stringContaining("case-description-description"),
    );
  });

  it("does not submit twice while the first submission is in flight", async () => {
    const user = userEvent.setup();
    let calls = 0;
    mockFetch({
      "/api/v1/cases": () => {
        calls += 1;
        return new Promise(() => {});
      },
    });
    renderWithProviders(<NewCasePage />);

    await user.type(screen.getByLabelText(/^Name/), "A case");
    const button = screen.getByRole("button", { name: /Create the case/ });
    await user.click(button);
    await waitFor(() => {
      expect(button).toBeDisabled();
    });
    await user.click(button);
    expect(calls).toBe(1);
  });
});
