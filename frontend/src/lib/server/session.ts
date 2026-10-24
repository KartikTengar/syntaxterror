import "server-only";

import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from "node:crypto";

/**
 * Session management for both a local single-process deployment and
 * serverless deployments such as Vercel.
 *
 * Local development can keep opaque IDs in memory. In production, an
 * in-process Map is not shared between route handlers or serverless
 * instances, so production uses a short-lived AES-256-GCM encrypted cookie.
 * The API key remains encrypted in an HttpOnly cookie and is never exposed
 * to browser JavaScript. Configure DROIDTRACE_SESSION_SECRET as 64 hex
 * characters (32 random bytes) in every deployment environment.
 *
 * Stateless cookies cannot be centrally revoked before they expire. Their
 * lifetime is therefore bounded to 12 hours; logout clears the browser
 * cookie, and server-side replay of a stolen cookie remains possible until
 * its expiry. For deployments requiring immediate revocation, replace this
 * with a shared, durable session store.
 */

export interface SessionRecord {
  id: string;
  /** API key that is retained server-side or encrypted in the cookie. */
  apiKey: string;
  /** When the session was created. */
  createdAt: number;
  /** Last observed use. Stateless sessions cannot persist sliding updates. */
  lastUsedAt: number;
  /** Expiration timestamp, in milliseconds since epoch. */
  expiresAt: number;
}

export const SESSION_IDLE_TTL_MS = 12 * 60 * 60 * 1000;
export const SESSION_ABSOLUTE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const STATELESS_SESSION_TTL_MS = Math.min(
  SESSION_IDLE_TTL_MS,
  SESSION_ABSOLUTE_TTL_MS,
);
const MAX_SESSION_COOKIE_LENGTH = 4096;
const sessions = new Map<string, SessionRecord>();

export const SESSION_COOKIE = "droidtrace_session";

type StatelessPayload = {
  version: 1;
  apiKey: string;
  createdAt: number;
  expiresAt: number;
};

function configuredSecret(): Buffer | null {
  const value = process.env["DROIDTRACE_SESSION_SECRET"]?.trim();
  if (!value) return null;
  if (!/^[0-9a-f]{64}$/i.test(value)) {
    throw new Error(
      "DROIDTRACE_SESSION_SECRET must be exactly 64 hexadecimal characters.",
    );
  }
  return Buffer.from(value, "hex");
}

function sealSession(payload: StatelessPayload, key: Buffer): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), "utf8"),
    cipher.final(),
  ]);
  return [
    "v1",
    iv.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
    ciphertext.toString("base64url"),
  ].join(".");
}

function openSession(
  token: string,
  key: Buffer,
  now: number,
): SessionRecord | null {
  if (token.length > MAX_SESSION_COOKIE_LENGTH) return null;
  const [version, ivText, authTagText, ciphertextText, extra] =
    token.split(".");
  if (
    version !== "v1" ||
    !ivText ||
    !authTagText ||
    !ciphertextText ||
    extra !== undefined
  ) {
    return null;
  }

  try {
    const iv = Buffer.from(ivText, "base64url");
    const authTag = Buffer.from(authTagText, "base64url");
    const ciphertext = Buffer.from(ciphertextText, "base64url");
    if (iv.length !== 12 || authTag.length !== 16 || ciphertext.length > 3072) {
      return null;
    }

    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);
    const payload = JSON.parse(
      plaintext.toString("utf8"),
    ) as Partial<StatelessPayload>;

    if (
      payload.version !== 1 ||
      typeof payload.apiKey !== "string" ||
      payload.apiKey.length === 0 ||
      payload.apiKey.length > 2048 ||
      typeof payload.createdAt !== "number" ||
      typeof payload.expiresAt !== "number" ||
      !Number.isFinite(payload.createdAt) ||
      !Number.isFinite(payload.expiresAt) ||
      payload.createdAt > now + 60_000 ||
      payload.expiresAt <= now ||
      payload.expiresAt <= payload.createdAt ||
      payload.expiresAt - payload.createdAt > STATELESS_SESSION_TTL_MS
    ) {
      return null;
    }

    return {
      id: token,
      apiKey: payload.apiKey,
      createdAt: payload.createdAt,
      lastUsedAt: now,
      expiresAt: payload.expiresAt,
    };
  } catch {
    // Invalid encoding, malformed payload, and GCM authentication failures
    // are all invalid sessions. Never fall back to trusting cookie contents.
    return null;
  }
}

function prune(now: number): void {
  for (const [id, record] of sessions) {
    if (record.expiresAt <= now) sessions.delete(id);
  }
}

export function createSession(apiKey: string): SessionRecord {
  const now = Date.now();
  const key = configuredSecret();

  if (key) {
    const expiresAt = now + STATELESS_SESSION_TTL_MS;
    const payload: StatelessPayload = {
      version: 1,
      apiKey,
      createdAt: now,
      expiresAt,
    };
    return {
      id: sealSession(payload, key),
      apiKey,
      createdAt: now,
      lastUsedAt: now,
      expiresAt,
    };
  }

  if (process.env["NODE_ENV"] === "production") {
    throw new Error(
      "DROIDTRACE_SESSION_SECRET is required for production session handling.",
    );
  }

  prune(now);
  const record: SessionRecord = {
    id: `${randomUUID()}.${randomBytes(24).toString("base64url")}`,
    apiKey,
    createdAt: now,
    lastUsedAt: now,
    expiresAt: now + SESSION_IDLE_TTL_MS,
  };
  sessions.set(record.id, record);
  return record;
}

export function getSession(
  id: string | undefined | null,
): SessionRecord | null {
  if (!id || id.length > MAX_SESSION_COOKIE_LENGTH) return null;

  const key = configuredSecret();
  if (key) return openSession(id, key, Date.now());

  // A process-local map is only supported for local/test use. Hosted
  // production must not silently fall back to an instance-local session.
  if (process.env["NODE_ENV"] === "production") return null;

  const record = sessions.get(id);
  if (!record) return null;
  const now = Date.now();
  if (record.expiresAt <= now) {
    sessions.delete(id);
    return null;
  }
  record.lastUsedAt = now;
  return record;
}

export function deleteSession(id: string | undefined | null): void {
  if (!id) return;
  // Stateless cookies are revoked client-side by clearing the HttpOnly
  // cookie. They expire within 12 hours; no instance-local revocation map is
  // treated as authoritative across serverless hosts.
  if (!configuredSecret() && process.env["NODE_ENV"] !== "production") {
    sessions.delete(id);
  }
}

export function sessionCount(): number {
  // This metric counts only local/test sessions; stateless production
  // sessions intentionally have no in-process representation.
  if (configuredSecret()) return 0;
  prune(Date.now());
  return sessions.size;
}

export function deploymentApiKey(): string | null {
  const value = process.env["DROIDTRACE_API_KEY"];
  if (!value) return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}
