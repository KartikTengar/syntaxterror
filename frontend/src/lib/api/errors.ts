import type { ApiErrorBody } from "./types";

/**
 * The client's view of an API failure.
 *
 * The API answers every failure with the same envelope, so the client
 * reads the *code* rather than guessing from the status. The status is
 * still carried, because the status is what distinguishes "this object
 * is not yours" from "this object does not exist" on the wire — even
 * though the API deliberately makes them look the same to the caller.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly correlationId: string;
  readonly details: ApiErrorBody["details"];

  constructor(
    message: string,
    status: number,
    code = "unknown",
    retryable = false,
    correlationId = "",
    details: ApiErrorBody["details"] = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryable = retryable;
    this.correlationId = correlationId;
    this.details = details;
  }

  /** The caller presented no credential, or the deployment wants one. */
  get isUnauthenticated(): boolean {
    return this.status === 401 || this.code === "unauthenticated";
  }

  /** The credential was presented and refused. */
  get isInvalidCredential(): boolean {
    return this.code === "invalid_credential";
  }

  /** The caller's role does not permit the action. */
  get isForbidden(): boolean {
    return this.status === 403 || this.code === "forbidden";
  }

  /**
   * The object does not exist *or* belongs to another case.
   *
   * The API does not tell the two apart on purpose, and neither does
   * this client: telling them apart would defeat the point.
   */
  get isNotFound(): boolean {
    return this.status === 404 || this.code === "object_not_found";
  }

  /** The request conflicts with the persisted state. */
  get isConflict(): boolean {
    return this.status === 409 || this.code === "conflict";
  }

  /** The request was refused as invalid. */
  get isInvalidRequest(): boolean {
    return this.status === 400 || this.status === 422;
  }

  /** The server could not complete the request. */
  get isServerError(): boolean {
    return this.status >= 500;
  }

  /**
   * The request never reached the API.
   *
   * This is a different fact from a failure the API reported: the
   * network is down, the browser is offline, or the request was
   * aborted. It is never treated as a failed *operation* — a job that
   * could not be polled is not a job that failed.
   */
  get isTransportFailure(): boolean {
    return this.code === "network_error";
  }

  /** Whether repeating the request could change the outcome. */
  get isWorthRetrying(): boolean {
    return this.retryable || this.isTransportFailure || this.isServerError;
  }

  /** The message a human should read, with the reason preserved. */
  get displayMessage(): string {
    switch (this.code) {
      case "unauthenticated":
        return "This deployment requires an API key and none was presented.";
      case "invalid_credential":
        return "The API key was refused. Sign in again with a valid key.";
      case "forbidden":
        return "Your role does not permit this action.";
      case "object_not_found":
        return "The object does not exist, or it belongs to another case.";
      case "rate_limited":
        return "The request rate limit was reached. Wait a moment and try again.";
      case "service_unavailable":
        return "A dependency of the API is unavailable.";
      default:
        return this.message;
    }
  }
}

/** Turn a failing response into a typed error. */
export async function toApiError(response: Response): Promise<ApiError> {
  let body: Partial<ApiErrorBody> = {};
  try {
    body = (await response.json()) as Partial<ApiErrorBody>;
  } catch {
    body = {};
  }
  return new ApiError(
    body.message ?? `The API answered ${response.status}.`,
    response.status,
    body.code ?? "unknown",
    body.retryable ?? false,
    body.correlation_id ?? "",
    body.details ?? [],
  );
}

/** The error of a request that never got an answer. */
export function transportError(cause: unknown): ApiError {
  const message =
    cause instanceof Error ? cause.message : "The request did not complete.";
  return new ApiError(message, 0, "network_error", true, "");
}
