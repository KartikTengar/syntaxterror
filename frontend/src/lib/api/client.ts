import { ApiError, toApiError, transportError } from "./errors";
import type { ApiErrorBody } from "./types";

/**
 * The typed API client.
 *
 * Every call goes to the *same origin* under `/api/v1`, which the
 * Next.js server proxies to the DroidTrace API. The browser therefore
 * never holds a credential: the server holds it, and the browser holds
 * only an opaque session cookie. Nothing in this file can be pointed at
 * an arbitrary host, and nothing in this file sends an API key.
 *
 * The client is deliberately thin. It does not cache, it does not retry
 * (a retry that changes a mutation's meaning is a bug), and it does not
 * invent a fallback value. A failure is a failure, and it is reported
 * as one.
 */

export interface RequestOptions {
  signal?: AbortSignal;
  /** Query parameters. `undefined` and `null` values are dropped. */
  query?: Record<string, string | number | boolean | null | undefined>;
  headers?: Record<string, string>;
}

/** The base path of the versioned API, as the proxy exposes it. */
export const API_PREFIX = "/api/v1";

function buildUrl(path: string, query?: RequestOptions["query"]): string {
  const base = `${API_PREFIX}${path.startsWith("/") ? path : `/${path}`}`;
  if (!query) return base;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    params.set(key, String(value));
  }
  const search = params.toString();
  return search ? `${base}?${search}` : base;
}

async function request<T>(
  method: string,
  path: string,
  body: unknown,
  options: RequestOptions = {},
): Promise<T> {
  const url = buildUrl(path, options.query);
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(options.headers ?? {}),
  };

  let payload: BodyInit | undefined;
  if (body instanceof FormData) {
    // The browser must set the multipart boundary itself.
    payload = body;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: payload,
      signal: options.signal,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch (cause) {
    // An aborted request is not a transport failure: the caller asked
    // for it to stop.
    if (cause instanceof DOMException && cause.name === "AbortError") {
      throw cause;
    }
    throw transportError(cause);
  }

  if (!response.ok) {
    throw await toApiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    const text = await response.text();
    return text as unknown as T;
  }
  return (await response.json()) as T;
}

export function apiGet<T>(path: string, options?: RequestOptions): Promise<T> {
  return request<T>("GET", path, undefined, options);
}

export function apiPost<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>("POST", path, body, options);
}

export function apiPatch<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>("PATCH", path, body, options);
}

export function apiDelete<T>(
  path: string,
  options?: RequestOptions,
): Promise<T> {
  return request<T>("DELETE", path, undefined, options);
}

/**
 * The upload.
 *
 * `XMLHttpRequest` is used rather than `fetch` for one reason: it is the
 * only transport in the browser that reports *upload* progress
 * truthfully. The progress callback therefore reports bytes actually
 * sent, and the interface never invents a percentage for a transport
 * that cannot measure one.
 */
export function apiUpload<T>(
  path: string,
  file: File,
  options: {
    signal?: AbortSignal;
    query?: RequestOptions["query"];
    onProgress?: (progress: { loaded: number; total: number | null }) => void;
  } = {},
): Promise<T> {
  const url = buildUrl(path, options.query);
  const form = new FormData();
  form.append("file", file, file.name);

  return new Promise<T>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader("Accept", "application/json");

    if (options.onProgress && xhr.upload) {
      xhr.upload.onprogress = (event) => {
        options.onProgress?.({
          loaded: event.loaded,
          total: event.lengthComputable ? event.total : null,
        });
      };
    }

    xhr.onload = () => {
      let parsed: unknown = null;
      try {
        parsed = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        parsed = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed as T);
        return;
      }
      const body = (parsed ?? {}) as Partial<ApiErrorBody>;
      reject(
        new ApiError(
          body.message ?? `The API answered ${xhr.status}.`,
          xhr.status,
          body.code ?? "unknown",
          body.retryable ?? false,
          body.correlation_id ?? "",
          body.details ?? [],
        ),
      );
    };

    xhr.onerror = () => reject(transportError(new Error("Network error")));
    xhr.ontimeout = () => reject(transportError(new Error("Timeout")));
    xhr.onabort = () =>
      reject(new DOMException("The upload was aborted.", "AbortError"));

    const abort = () => xhr.abort();
    options.signal?.addEventListener("abort", abort, { once: true });

    xhr.send(form);
  });
}

/**
 * The download.
 *
 * A download is a navigation, not a fetch: the browser handles the
 * `Content-Disposition` and the file lands where the analyst put it.
 * The URL is built with the same base the client uses, and it carries
 * no credential — the session cookie does that.
 */
export function downloadUrl(
  path: string,
  query?: RequestOptions["query"],
): string {
  return buildUrl(path, query);
}

export { ApiError };
