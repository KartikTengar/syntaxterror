import { NextResponse, type NextRequest } from "next/server";

import {
  SESSION_COOKIE,
  createSession,
  deleteSession,
  deploymentApiKey,
  getSession,
} from "@/lib/server/session";
import { upstreamBaseUrl } from "@/lib/server/upstream";

/**
 * The session route.
 *
 * Three operations, and the boundary they draw is the important part:
 *
 * * `POST` — the analyst presents an API key. The **server** validates
 *   it against the DroidTrace API, and only a key the API accepts
 *   becomes a session. The key is then kept on the server; the browser
 *   receives an opaque identifier in an httpOnly cookie.
 * * `GET` — who am I? The answer comes from the API's own session
 *   endpoint, so the identity is observed and never invented.
 * * `DELETE` — end the session. The key is destroyed with it.
 */

export const dynamic = "force-dynamic";

const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: "strict" as const,
  path: "/",
  secure: process.env.NODE_ENV === "production",
};

function jsonError(
  status: number,
  code: string,
  message: string,
): NextResponse {
  return NextResponse.json(
    {
      code,
      message,
      detail: message,
      correlation_id: "",
      retryable: false,
      details: [],
    },
    { status },
  );
}

/** The identity of the current session, as the API reports it. */
async function apiIdentity(apiKey: string | null): Promise<{
  status: number;
  body: unknown;
}> {
  if (!apiKey) {
    return { status: 401, body: null };
  }
  try {
    const response = await fetch(`${upstreamBaseUrl()}/api/v1/session`, {
      method: "GET",
      headers: { "X-API-Key": apiKey, Accept: "application/json" },
      cache: "no-store",
    });
    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    return { status: response.status, body: parsed };
  } catch (cause) {
    const message = cause instanceof Error ? cause.message : "unknown failure";
    return { status: 502, body: { message } };
  }
}

/** The session, if there is one, and the key it authenticates with. */
function currentSession(request: NextRequest): {
  id: string | undefined;
  apiKey: string | null;
} {
  const id = request.cookies.get(SESSION_COOKIE)?.value;
  const record = getSession(id);
  if (record) return { id: record.id, apiKey: record.apiKey };
  return { id, apiKey: deploymentApiKey() };
}

export async function GET(request: NextRequest) {
  const { apiKey } = currentSession(request);
  if (!apiKey) {
    return jsonError(
      401,
      "unauthenticated",
      "No session. Sign in with an API key, or configure one for the deployment.",
    );
  }
  const { status, body } = await apiIdentity(apiKey);
  if (status === 401) {
    return jsonError(
      401,
      "invalid_credential",
      "The stored API key was refused. Sign in again.",
    );
  }
  if (status !== 200) {
    // The upstream answered, but not with a session. A deployment whose
    // API is older than the frontend is a deployment problem, and the
    // operator has to be told which one it is.
    const detail =
      status === 404
        ? "The DroidTrace API does not publish the session endpoint. The frontend and the API are out of step."
        : "The DroidTrace API could not be reached.";
    return jsonError(status === 404 ? 502 : 502, "service_unavailable", detail);
  }
  return NextResponse.json(body, { status: 200 });
}

export async function POST(request: NextRequest) {
  let presented: unknown;
  try {
    presented = await request.json();
  } catch {
    return jsonError(400, "invalid_request", "The request body was not JSON.");
  }

  const apiKey =
    typeof presented === "object" && presented !== null
      ? (presented as { apiKey?: unknown }).apiKey
      : undefined;

  if (typeof apiKey !== "string" || !apiKey.trim()) {
    return jsonError(
      400,
      "invalid_request",
      "An API key is required. It is checked against the DroidTrace API and never stored in the browser.",
    );
  }

  const { status, body } = await apiIdentity(apiKey.trim());
  if (status === 401) {
    return jsonError(
      401,
      "invalid_credential",
      "The DroidTrace API refused that key.",
    );
  }
  if (status === 403) {
    return jsonError(
      403,
      "forbidden",
      "That key is accepted but carries no permission at all.",
    );
  }
  if (status !== 200) {
    const detail =
      status === 404
        ? "The DroidTrace API does not publish the session endpoint. The frontend and the API are out of step."
        : "The DroidTrace API could not be reached.";
    return jsonError(502, "service_unavailable", detail);
  }

  let record;
  try {
    record = createSession(apiKey.trim());
  } catch {
    return jsonError(
      503,
      "session_configuration_error",
      "The deployment's secure session configuration is unavailable.",
    );
  }
  const response = NextResponse.json(body, { status: 200 });
  response.cookies.set(SESSION_COOKIE, record.id, {
    ...COOKIE_OPTIONS,
    maxAge: Math.floor((record.expiresAt - Date.now()) / 1000),
  });
  return response;
}

export async function DELETE(request: NextRequest) {
  const id = request.cookies.get(SESSION_COOKIE)?.value;
  deleteSession(id);
  const response = NextResponse.json({ ended: true }, { status: 200 });
  response.cookies.set(SESSION_COOKIE, "", { ...COOKIE_OPTIONS, maxAge: 0 });
  return response;
}
