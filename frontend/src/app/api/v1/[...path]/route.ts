import { NextResponse, type NextRequest } from "next/server";

import {
  SESSION_COOKIE,
  deploymentApiKey,
  getSession,
} from "@/lib/server/session";
import {
  forwardedRequestHeaders,
  forwardedResponseHeaders,
  upstreamUrl,
} from "@/lib/server/upstream";

/**
 * The API proxy.
 *
 * The browser talks to the frontend's own origin; the frontend server
 * talks to the DroidTrace API with the session's key. Three properties
 * follow, and they are the reason this design exists:
 *
 * 1. **No credential in the public bundle.** The key is a server-side
 *    value; `NEXT_PUBLIC_*` variables are compiled into the browser
 *    bundle and are not used for it.
 * 2. **No credential in the browser.** The browser holds an opaque
 *    session cookie; the key never crosses back.
 * 3. **No open relay.** The upstream address is fixed, the path is
 *    checked against an allow-list, and a path that tries to escape it
 *    is refused rather than normalised.
 *
 * The proxy is a transport, not a policy: every authorization decision
 * is still made by the API, which is the only component that can make
 * it.
 */

export const dynamic = "force-dynamic";

/** The methods the proxy forwards. */
const FORWARDED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PATCH",
  "PUT",
  "DELETE",
]);

function jsonError(
  status: number,
  code: string,
  message: string,
  retryable = false,
): NextResponse {
  return NextResponse.json(
    {
      code,
      message,
      detail: message,
      correlation_id: "",
      retryable,
      details: [],
    },
    { status },
  );
}

/**
 * The origin check for a state-changing request.
 *
 * The session cookie is `SameSite=Strict`, which already stops a
 * cross-site form post from carrying it. This check is the second
 * lock: a request that arrives with an `Origin` the frontend does not
 * recognise is refused, whatever the cookie says.
 *
 * The comparison is against the `Host` the client addressed — not
 * against `request.url`. A deployed Next server can build `request.url`
 * from its own bind address (`http://0.0.0.0:3000`), which never
 * matches the origin a browser sends for `http://host`, and would
 * refuse every legitimate state-changing request. The `Host` header is
 * the address the request was made to, which is exactly what the
 * browser's `Origin` is derived from; `request.url` is only used when
 * the request carries no `Host` header at all.
 */
function originIsAcceptable(request: NextRequest): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return true; // A same-origin navigation sends no Origin.

  const host = request.headers.get("host");
  const forwarded = request.headers.get("x-forwarded-proto");
  const scheme = forwarded?.split(",")[0]?.trim() || "http";
  try {
    // `origin` normalises default ports away (https://host, not
    // https://host:443), and so does URL for the host side.
    const expected = host
      ? new URL(`${scheme}://${host}`).origin
      : new URL(request.url).origin;
    return new URL(origin).origin === expected;
  } catch {
    return false;
  }
}

async function proxy(
  request: NextRequest,
  path: string,
): Promise<NextResponse> {
  if (!FORWARDED_METHODS.has(request.method)) {
    return jsonError(405, "method_not_allowed", "That method is not proxied.");
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    if (!originIsAcceptable(request)) {
      return jsonError(
        403,
        "forbidden",
        "The request did not come from this deployment.",
      );
    }
  }

  const url = upstreamUrl(path, request.nextUrl.search.replace(/^\?/, ""));
  if (!url) {
    return jsonError(
      404,
      "object_not_found",
      "That path is not served by the DroidTrace API.",
    );
  }

  const session = getSession(request.cookies.get(SESSION_COOKIE)?.value);
  const apiKey = session?.apiKey ?? deploymentApiKey();

  if (!apiKey) {
    return jsonError(
      401,
      "unauthenticated",
      "No session. Sign in with an API key, or configure one for the deployment.",
    );
  }

  const headers = forwardedRequestHeaders(request.headers, apiKey);

  let body: BodyInit | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    // The body is streamed rather than buffered, so a large upload does
    // not have to be held in memory twice.
    body = request.body as unknown as BodyInit;
  }

  let upstream: Response;
  try {
    upstream = await fetch(url, {
      method: request.method,
      headers,
      body,
      redirect: "manual",
      cache: "no-store",
      // Node's fetch needs this to stream a request body.
      ...({ duplex: "half" } as Record<string, unknown>),
    });
  } catch (cause) {
    const message =
      cause instanceof Error ? cause.message : "The upstream did not answer.";
    return jsonError(
      502,
      "service_unavailable",
      `The DroidTrace API could not be reached: ${message}`,
      true,
    );
  }

  const payload = upstream.status === 204 ? null : upstream.body;
  const responseHeaders = forwardedResponseHeaders(upstream.headers);

  return new NextResponse(payload, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

type RouteContext = { params: Promise<{ path: string[] }> };

async function upstreamPath(context: RouteContext): Promise<string> {
  const { path } = await context.params;
  return `/api/v1/${path.join("/")}`;
}

export async function GET(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}

export async function HEAD(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}

export async function POST(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}

export async function PUT(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  return proxy(request, await upstreamPath(context));
}
