import "server-only";

/**
 * The upstream: where the DroidTrace API lives.
 *
 * The address is read from a **server-side** environment variable. It
 * is never a `NEXT_PUBLIC_*` variable, because a public variable is
 * compiled into the browser bundle, and the browser bundle must not
 * contain the address of an internal service — let alone a credential.
 */

/** The base URL of the DroidTrace API. */
export function upstreamBaseUrl(): string {
  const value = process.env["DROIDTRACE_API_URL"];
  if (value && value.trim()) return value.trim().replace(/\/+$/, "");
  return "http://localhost:8000";
}

/**
 * The paths the proxy is allowed to forward.
 *
 * The proxy is not an open relay: it forwards the versioned API and the
 * infrastructure probes, and nothing else. In particular it cannot be
 * pointed at another host, and it cannot be made to fetch a URL the
 * caller supplied.
 */
const ALLOWED_PREFIXES = ["/api/v1/", "/health/"] as const;

export function isAllowedPath(path: string): boolean {
  return ALLOWED_PREFIXES.some((prefix) => path.startsWith(prefix));
}

/**
 * The upstream URL for a path.
 *
 * The path is validated first: it may only contain the characters a
 * path segment may contain, and it may not contain a traversal. A
 * request for `../` is refused rather than normalised, because
 * normalising it would mean *deciding* what the caller meant.
 */
export function upstreamUrl(path: string, search: string): string | null {
  if (!isAllowedPath(path)) return null;
  // Every segment must look like a path segment and nothing else: no
  // separator, no colon, no traversal. A segment that carried a colon
  // could hold ``http://host``, and a request that looked like an
  // address would be an attempt to make the proxy a relay.
  for (const segment of path.split("/")) {
    if (segment === "") continue;
    if (!/^[A-Za-z0-9._~-]+$/.test(segment)) return null;
  }
  if (path.includes("..")) return null;
  const suffix = search ? `?${search}` : "";
  return `${upstreamBaseUrl()}${path}${suffix}`;
}

/**
 * The headers that are forwarded upstream.
 *
 * The incoming `cookie`, `authorization`, `x-api-key` and `host`
 * headers are dropped: the proxy authenticates with the session's own
 * key and with nothing else. A browser that tries to supply its own
 * credential cannot, because the header is never passed on.
 */
const FORWARDED_REQUEST_HEADERS = new Set([
  "content-type",
  "accept",
  "content-length",
]);

export function forwardedRequestHeaders(
  headers: Headers,
  apiKey: string | null,
): Headers {
  const outgoing = new Headers();
  headers.forEach((value, key) => {
    if (FORWARDED_REQUEST_HEADERS.has(key.toLowerCase())) {
      outgoing.set(key, value);
    }
  });
  if (apiKey) {
    outgoing.set("X-API-Key", apiKey);
  }
  return outgoing;
}

/**
 * The response headers that are copied back.
 *
 * `set-cookie` is deliberately not copied: the API does not set
 * cookies, and a cookie set by an upstream would be a session the
 * frontend does not control.
 */
const FORWARDED_RESPONSE_HEADERS = new Set([
  "content-type",
  "content-disposition",
  "cache-control",
  "idempotent-replay",
  "x-correlation-id",
]);

export function forwardedResponseHeaders(headers: Headers): Headers {
  const outgoing = new Headers();
  headers.forEach((value, key) => {
    if (FORWARDED_RESPONSE_HEADERS.has(key.toLowerCase())) {
      outgoing.set(key, value);
    }
  });
  return outgoing;
}
