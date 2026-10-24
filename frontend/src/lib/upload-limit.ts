/**
 * The hosted frontend runs as a Vercel Function. Vercel caps the request body
 * of a Function invocation at 4.5 MB, so a browser upload that passes through
 * the frontend proxy cannot exceed that even though the API's own limit is
 * higher. Keep a small margin below the platform cap for multipart framing.
 */
export const PROXY_UPLOAD_LIMIT_BYTES = 4_400_000;

/**
 * The effective limit for an upload made through the frontend.
 *
 * The API publishes its own `max_upload_bytes`; the UI must honour the smaller
 * of that value and the proxy's cap. `null` means the session has not loaded
 * yet, not that there is no limit.
 */
export function effectiveUploadLimit(apiLimit: number | null): number | null {
  if (apiLimit === null) {
    return null;
  }
  return Math.min(apiLimit, PROXY_UPLOAD_LIMIT_BYTES);
}
