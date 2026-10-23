import * as React from "react";
import { render, type RenderOptions } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { vi } from "vitest";

/**
 * The test renderer.
 *
 * Every page is rendered inside the real query client, so the tests
 * exercise the real loading and error paths rather than a stub of
 * them. The client is created with retries off: a test that waits for
 * a retry is a slow test, and the retry behaviour is tested on its own.
 */
export function renderWithProviders(
  ui: React.ReactElement,
  options?: RenderOptions & { queryClient?: QueryClient },
) {
  const queryClient =
    options?.queryClient ??
    new QueryClient({
      defaultOptions: {
        queries: { retry: false, gcTime: 0, staleTime: 0 },
        mutations: { retry: false },
      },
    });

  const Wrapper = ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );

  return {
    queryClient,
    ...render(ui, { wrapper: Wrapper, ...options }),
  };
}

/**
 * A `fetch` mock that answers by route.
 *
 * The answers are the API's real response shapes. A test that used a
 * made-up shape would pass while the interface was wrong.
 */
export function mockFetch(
  routes: Record<
    string,
    unknown | ((url: string, init?: RequestInit) => unknown)
  >,
) {
  const fetchMock = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      for (const [fragment, answer] of Object.entries(routes)) {
        if (url.includes(fragment)) {
          const body =
            typeof answer === "function" ? answer(url, init) : answer;
          // A route may answer with a ready-made response — a failure, for
          // instance — or with a body to be wrapped.
          if (
            typeof body === "object" &&
            body !== null &&
            "ok" in body &&
            "status" in body
          ) {
            return body as Response;
          }
          return jsonResponse(body);
        }
      }
      return jsonResponse(
        { code: "object_not_found", message: "No route" },
        404,
      );
    },
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

/** A JSON response, with the headers the client reads. */
export function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

/** An error response, in the API's envelope. */
export function errorResponse(
  status: number,
  code: string,
  message: string,
  retryable = false,
  details: { location: string; message: string; value: string | null }[] = [],
): Response {
  return jsonResponse(
    {
      code,
      message,
      detail: message,
      correlation_id: "test-correlation-id",
      retryable,
      details,
    },
    status,
  );
}
