import { describe, expect, it, beforeEach, vi } from "vitest";
import { NextRequest } from "next/server";

import { GET, POST } from "@/app/api/v1/[...path]/route";
import {
  SESSION_COOKIE,
  createSession,
  deleteSession,
} from "@/lib/server/session";

/**
 * The proxy tests.
 *
 * The proxy is the boundary between the browser and the DroidTrace API,
 * so its properties are the properties of the whole authentication
 * design:
 *
 * * it never forwards a credential the browser supplied;
 * * it authenticates with the session's own key;
 * * it is not an open relay;
 * * it refuses a state-changing request that did not come from this
 *   deployment;
 * * it does not transcode a binary response.
 */

const context = { params: Promise.resolve({ path: ["cases"] }) };

function request(url: string, init: RequestInit = {}): NextRequest {
  return new NextRequest(new Request(url, init));
}

describe("the API proxy", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("refuses to serve anything without a session", async () => {
    const response = await GET(
      request("http://frontend.test/api/v1/cases"),
      context,
    );
    expect(response.status).toBe(401);
    const body = await response.json();
    expect(body.code).toBe("unauthenticated");
  });

  it("forwards the request with the session's own key", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(JSON.stringify({ total: 0, items: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await GET(
      request("http://frontend.test/api/v1/cases", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      context,
    );

    expect(response.status).toBe(200);
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    const headers = init.headers as Headers;
    expect(headers.get("X-API-Key")).toBe("session-key");
    deleteSession(record.id);
  });

  it("never forwards a credential the browser supplied", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await GET(
      request("http://frontend.test/api/v1/cases", {
        headers: {
          cookie: `${SESSION_COOKIE}=${record.id}`,
          "X-API-Key": "browser-supplied-key",
          authorization: "Bearer browser-token",
        },
      }),
      context,
    );

    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    const headers = init.headers as Headers;
    expect(headers.get("X-API-Key")).toBe("session-key");
    expect(headers.get("authorization")).toBeNull();
    deleteSession(record.id);
  });

  it("does not forward the browser's cookie to the API", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await GET(
      request("http://frontend.test/api/v1/cases", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      context,
    );

    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect((init.headers as Headers).get("cookie")).toBeNull();
    deleteSession(record.id);
  });

  it("is not an open relay: it serves the API and nothing else", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await GET(
      request("http://frontend.test/api/v1/../secrets", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      { params: Promise.resolve({ path: ["..", "secrets"] }) },
    );

    expect(response.status).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("refuses a state-changing request from another origin", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const response = await POST(
      request("http://frontend.test/api/v1/cases", {
        method: "POST",
        headers: {
          cookie: `${SESSION_COOKIE}=${record.id}`,
          origin: "http://evil.test",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "A case" }),
      }),
      { params: Promise.resolve({ path: ["cases"] }) },
    );

    expect(response.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("allows a state-changing request from its own origin", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", {
          status: 201,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await POST(
      request("http://frontend.test/api/v1/cases", {
        method: "POST",
        headers: {
          cookie: `${SESSION_COOKIE}=${record.id}`,
          origin: "http://frontend.test",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "A case" }),
      }),
      { params: Promise.resolve({ path: ["cases"] }) },
    );

    expect(response.status).toBe(201);
    expect(fetchMock).toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("allows a state-changing request when the URL host is the bind address", async () => {
    // A deployed Next server can report request.url as its bind address
    // (http://0.0.0.0:3000) while the browser addressed the public host.
    // The check is against the Host header, so this must be accepted.
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", {
          status: 201,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await POST(
      request("http://0.0.0.0:3000/api/v1/cases", {
        method: "POST",
        headers: {
          host: "frontend.test",
          cookie: `${SESSION_COOKIE}=${record.id}`,
          origin: "http://frontend.test",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "A case" }),
      }),
      { params: Promise.resolve({ path: ["cases"] }) },
    );

    expect(response.status).toBe(201);
    expect(fetchMock).toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("still refuses when the origin does not match the Host, whatever the URL says", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const response = await POST(
      request("http://0.0.0.0:3000/api/v1/cases", {
        method: "POST",
        headers: {
          host: "frontend.test",
          cookie: `${SESSION_COOKIE}=${record.id}`,
          origin: "http://evil.test",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "A case" }),
      }),
      { params: Promise.resolve({ path: ["cases"] }) },
    );

    expect(response.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("honours x-forwarded-proto when a TLS terminator fronts it", async () => {
    const record = createSession("session-key");
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response("{}", {
          status: 201,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await POST(
      request("http://0.0.0.0:3000/api/v1/cases", {
        method: "POST",
        headers: {
          host: "frontend.test",
          "x-forwarded-proto": "https",
          cookie: `${SESSION_COOKIE}=${record.id}`,
          origin: "https://frontend.test",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "A case" }),
      }),
      { params: Promise.resolve({ path: ["cases"] }) },
    );

    expect(response.status).toBe(201);
    expect(fetchMock).toHaveBeenCalled();
    deleteSession(record.id);
  });

  it("answers with the API's own status and body", async () => {
    const record = createSession("session-key");
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              code: "object_not_found",
              message: "Case not found",
              detail: "Case not found",
              correlation_id: "abc",
              retryable: false,
              details: [],
            }),
            {
              status: 404,
              headers: { "content-type": "application/json" },
            },
          ),
      ),
    );

    const response = await GET(
      request("http://frontend.test/api/v1/cases/missing", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      { params: Promise.resolve({ path: ["cases", "missing"] }) },
    );

    expect(response.status).toBe(404);
    const body = await response.json();
    expect(body.code).toBe("object_not_found");
    deleteSession(record.id);
  });

  it("forwards the API's Idempotent-Replay marker", async () => {
    const record = createSession("session-key");
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (_url: string, _init?: RequestInit) =>
          new Response("{}", {
            status: 200,
            headers: {
              "content-type": "application/json",
              "Idempotent-Replay": "true",
            },
          }),
      ),
    );

    const response = await GET(
      request("http://frontend.test/api/v1/analysis/jobs", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      context,
    );

    expect(response.headers.get("Idempotent-Replay")).toBe("true");
    deleteSession(record.id);
  });

  it("serves a binary response byte for byte", async () => {
    const record = createSession("session-key");
    const payload = new Uint8Array([
      0x50, 0x4b, 0x03, 0x04, 0x00, 0xff, 0x80, 0x0a, 0x0d,
    ]);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(payload, {
            status: 200,
            headers: {
              "content-type": "application/zip",
              "content-disposition": 'attachment; filename="package.zip"',
            },
          }),
      ),
    );

    const response = await GET(
      request(
        "http://frontend.test/api/v1/reports/cases/one/package/download",
        {
          headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
        },
      ),
      { params: Promise.resolve({ path: ["reports", "cases", "one"] }) },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/zip");
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(payload);
    deleteSession(record.id);
  });

  it("reports an unreachable API as a service failure, not as an empty result", async () => {
    const record = createSession("session-key");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("ECONNREFUSED");
      }),
    );

    const response = await GET(
      request("http://frontend.test/api/v1/cases", {
        headers: { cookie: `${SESSION_COOKIE}=${record.id}` },
      }),
      context,
    );

    expect(response.status).toBe(502);
    const body = await response.json();
    expect(body.code).toBe("service_unavailable");
    deleteSession(record.id);
  });
});
