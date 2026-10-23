import { describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api/errors";
import { apiGet, apiPost } from "@/lib/api/client";
import { errorResponse, mockFetch } from "@/test/utils";

/**
 * The client tests.
 *
 * The client is the only place that knows how to turn a failing
 * response into a fact the interface can act on, so its behaviour is
 * pinned here: a 404 and a 403 are different states, a network failure
 * is not a failed operation, and a credential is never put in a URL.
 */
describe("the API client", () => {
  it("reads a page and returns it typed", async () => {
    mockFetch({
      "/api/v1/cases": { total: 1, limit: 25, offset: 0, items: [] },
    });
    const page = await apiGet<{ total: number }>("/cases", {
      query: { limit: 25, offset: 0 },
    });
    expect(page.total).toBe(1);
  });

  it("drops an empty query parameter rather than sending it", async () => {
    const fetchMock = mockFetch({ "/api/v1/cases": { total: 0, items: [] } });
    await apiGet("/cases", {
      query: { limit: 10, status: "", name: undefined },
    });
    const url = String(fetchMock.mock.calls[0]?.[0]);
    expect(url).toContain("limit=10");
    expect(url).not.toContain("status=");
    expect(url).not.toContain("name=");
  });

  it("turns a 404 into a not-found error", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(404, "object_not_found", "Case not found"),
    });
    await expect(apiGet("/cases/abc")).rejects.toMatchObject({
      status: 404,
      code: "object_not_found",
    });
  });

  it("turns a 403 into a forbidden error", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(403, "forbidden", "Not permitted"),
    });
    const error = await apiGet("/cases/abc").catch((cause) => cause);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).isForbidden).toBe(true);
    expect((error as ApiError).isNotFound).toBe(false);
  });

  it("keeps a refused credential distinct from a missing one", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(
        401,
        "invalid_credential",
        "Invalid API key.",
      ),
    });
    const error = (await apiGet("/cases").catch((cause) => cause)) as ApiError;
    expect(error.isInvalidCredential).toBe(true);
    expect(error.isUnauthenticated).toBe(true);
  });

  it("reports a retryable failure as retryable and a permanent one as not", async () => {
    mockFetch({
      "/api/v1/cases": errorResponse(503, "service_unavailable", "Down", true),
    });
    const retryable = (await apiGet("/cases").catch(
      (cause) => cause,
    )) as ApiError;
    expect(retryable.isWorthRetrying).toBe(true);

    mockFetch({
      "/api/v1/cases": errorResponse(400, "invalid_request", "Bad request"),
    });
    const permanent = (await apiGet("/cases").catch(
      (cause) => cause,
    )) as ApiError;
    expect(permanent.isWorthRetrying).toBe(false);
  });

  it("treats a network failure as a transport failure, not a failed operation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, _init?: RequestInit) => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const error = (await apiGet("/cases").catch((cause) => cause)) as ApiError;
    expect(error.isTransportFailure).toBe(true);
    expect(error.isServerError).toBe(false);
    expect(error.isWorthRetrying).toBe(true);
  });

  it("never puts a credential in a URL", async () => {
    const fetchMock = mockFetch({ "/api/v1/cases": { total: 0, items: [] } });
    await apiGet("/cases");
    const url = String(fetchMock.mock.calls[0]?.[0]);
    expect(url).not.toContain("apiKey");
    expect(url).not.toContain("api_key");
    expect(url).not.toContain("X-API-Key");
  });

  it("sends no credential header of its own", async () => {
    const fetchMock = mockFetch({ "/api/v1/cases": { total: 0, items: [] } });
    await apiGet("/cases");
    const headers = (fetchMock.mock.calls[0]?.[1] as RequestInit)
      .headers as Record<string, string>;
    expect(Object.keys(headers).map((key) => key.toLowerCase())).not.toContain(
      "x-api-key",
    );
  });

  it("sends a JSON body with the right content type", async () => {
    const fetchMock = mockFetch({ "/api/v1/cases": { id: "1" } });
    await apiPost("/cases", { name: "A case" });
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(init.body).toBe(JSON.stringify({ name: "A case" }));
    expect((init.headers as Record<string, string>)["Content-Type"]).toBe(
      "application/json",
    );
  });

  it("answers an empty body with nothing rather than a parse error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, _init?: RequestInit) => ({
        ok: true,
        status: 204,
        headers: new Headers(),
        json: async () => {
          throw new Error("no body");
        },
        text: async () => "",
      })),
    );
    await expect(apiGet("/cases/abc")).resolves.toBeUndefined();
  });
});
