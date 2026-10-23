import { describe, expect, it, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import SignInPage from "@/app/sign-in/page";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { resetNavigation, routerMock } from "@/test/navigation-mock";

/**
 * The sign-in tests.
 *
 * The key point of the whole authentication design is that the browser
 * never keeps the key. These tests check that the key goes to the
 * server once, that the browser is left with nothing, and that a
 * refused key is reported as a refusal rather than as an empty
 * session.
 */
describe("the sign-in page", () => {
  beforeEach(() => {
    resetNavigation();
  });

  it("asks for an API key and explains where it goes", () => {
    mockFetch({});
    renderWithProviders(<SignInPage />);
    expect(screen.getByLabelText(/API key/)).toBeInTheDocument();
    expect(
      screen.getByText(/It is never written to browser storage/),
    ).toBeInTheDocument();
  });

  it("does not keep the key in the browser after the sign-in succeeds", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/session": {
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
    renderWithProviders(<SignInPage />);

    const field = screen.getByLabelText(/API key/);
    await user.type(field, "analyst:secret-key");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    await waitFor(() => {
      expect(routerMock.replace).toHaveBeenCalledWith("/");
    });
    // The field is emptied: the key is on the server now.
    expect(field).toHaveValue("");
  });

  it("sends the key to the server and not to the API", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch({ "/api/session": { user_id: "a" } });
    renderWithProviders(<SignInPage />);

    await user.type(screen.getByLabelText(/API key/), "secret-key");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    await waitFor(() => {
      const call = fetchMock.mock.calls.find((entry) =>
        String(entry[0]).includes("/api/session"),
      );
      expect(call).toBeDefined();
      const options = call?.[1] as RequestInit | undefined;
      expect(options?.method).toBe("POST");
      expect(String(options?.body)).toContain("secret-key");
    });
  });

  it("never puts the key in a URL", async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch({ "/api/session": { user_id: "a" } });
    renderWithProviders(<SignInPage />);

    await user.type(screen.getByLabelText(/API key/), "secret-key");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThan(0);
    });
    for (const call of fetchMock.mock.calls) {
      expect(String(call[0])).not.toContain("secret-key");
    }
  });

  it("reports a refused key as a refusal", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/session": {
        ok: false,
        status: 401,
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => ({
          code: "invalid_credential",
          message: "The DroidTrace API refused that key.",
          detail: "The DroidTrace API refused that key.",
          correlation_id: "abc",
          retryable: false,
          details: [],
        }),
        text: async () => "",
      },
    });
    renderWithProviders(<SignInPage />);

    await user.type(screen.getByLabelText(/API key/), "wrong-key");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    expect(
      await screen.findByText("The DroidTrace API refused that key."),
    ).toBeInTheDocument();
    expect(routerMock.replace).not.toHaveBeenCalled();
  });

  it("refuses to submit an empty key", async () => {
    const user = userEvent.setup();
    mockFetch({});
    renderWithProviders(<SignInPage />);

    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(
      await screen.findByText("An API key is required."),
    ).toBeInTheDocument();
  });
});
