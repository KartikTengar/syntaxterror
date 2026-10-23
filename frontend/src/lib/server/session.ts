import "server-only";

import { randomBytes, randomUUID } from "node:crypto";

/**
 * The server-side session store.
 *
 * The browser never holds an API key. It holds an **opaque session
 * identifier** in an httpOnly cookie, and the key itself stays in this
 * store, on the server, for the lifetime of the session.
 *
 * That arrangement is what makes the frontend safe to deploy: the
 * public bundle contains no credential, a copy of the bundle is not a
 * copy of a key, and the browser's storage cannot be read to obtain
 * one.
 *
 * The store is **in-process**. A deployment that runs more than one
 * instance of the frontend needs a shared store, and the honest way to
 * say so is to say so: this is the same class of limitation as the
 * API's process-local rate limits, and it is recorded in the phase
 * report rather than hidden.
 */

export interface SessionRecord {
  id: string;
  /** The API key the session authenticates with. Never leaves the server. */
  apiKey: string;
  /** When the session was created. */
  createdAt: number;
  /** When the session was last used. */
  lastUsedAt: number;
  /** When the session expires. */
  expiresAt: number;
}

/** How long a session may sit unused before it is discarded. */
export const SESSION_IDLE_TTL_MS = 12 * 60 * 60 * 1000;

/** The longest a session may live, however often it is used. */
export const SESSION_ABSOLUTE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const sessions = new Map<string, SessionRecord>();

/** The name of the cookie the session identifier travels in. */
export const SESSION_COOKIE = "droidtrace_session";

function prune(now: number): void {
  for (const [id, record] of sessions) {
    if (record.expiresAt <= now) {
      sessions.delete(id);
    }
  }
}

/** Create a session for an API key. */
export function createSession(apiKey: string): SessionRecord {
  const now = Date.now();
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

/** The session for an identifier, or `null`. */
export function getSession(
  id: string | undefined | null,
): SessionRecord | null {
  if (!id) return null;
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

/** End a session. */
export function deleteSession(id: string | undefined | null): void {
  if (id) sessions.delete(id);
}

/** The number of live sessions. Used by the tests, never by the UI. */
export function sessionCount(): number {
  prune(Date.now());
  return sessions.size;
}

/**
 * The deployment's own key.
 *
 * A single-operator workstation does not want to type a key on every
 * visit, so the deployment may configure one on the server. It is
 * read from the environment and is never sent to the browser.
 */
export function deploymentApiKey(): string | null {
  const value = process.env["DROIDTRACE_API_KEY"];
  if (!value) return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}
