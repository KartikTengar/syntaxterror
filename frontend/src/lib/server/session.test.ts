import { afterEach, describe, expect, it, vi } from "vitest";

import {
  SESSION_IDLE_TTL_MS,
  createSession,
  deleteSession,
  getSession,
  sessionCount,
} from "./session";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe("server-side sessions", () => {
  it("keeps an opaque process-local session for local/test use", () => {
    vi.stubEnv("NODE_ENV", "test");
    vi.stubEnv("DROIDTRACE_SESSION_SECRET", "");
    const record = createSession("test-api-key");
    expect(record.id).not.toContain("test-api-key");
    expect(getSession(record.id)?.apiKey).toBe("test-api-key");
    deleteSession(record.id);
    expect(getSession(record.id)).toBeNull();
  });

  it("creates an encrypted token that can be read without the process-local Map", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("DROIDTRACE_SESSION_SECRET", "ab".repeat(32));
    const record = createSession("test-api-key-value");
    expect(record.id.startsWith("v1.")).toBe(true);
    expect(record.id).not.toContain("test-api-key-value");
    expect(record.id.length).toBeLessThan(2048);
    expect(getSession(record.id)).toMatchObject({
      id: record.id,
      apiKey: "test-api-key-value",
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
    });
    expect(sessionCount()).toBe(0);
  });

  it("rejects a modified encrypted cookie", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("DROIDTRACE_SESSION_SECRET", "cd".repeat(32));
    const record = createSession("test-api-key-value");
    // Flip a character at the start of the base64url payload, not the last
    // one: the final character can encode only padding bits, so changing it
    // may decode to the same bytes and leave the ciphertext intact.
    const replacement = record.id[3] === "a" ? "b" : "a";
    const changed =
      record.id.slice(0, 3) + replacement + record.id.slice(4);
    expect(getSession(changed)).toBeNull();
  });

  it("rejects an expired stateless cookie", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("DROIDTRACE_SESSION_SECRET", "ef".repeat(32));
    vi.useFakeTimers();
    const record = createSession("test-api-key-value");
    vi.advanceTimersByTime(SESSION_IDLE_TTL_MS + 1);
    expect(getSession(record.id)).toBeNull();
  });

  it("fails closed in production when the secret is absent", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("DROIDTRACE_SESSION_SECRET", "");
    expect(() => createSession("test-api-key-value")).toThrow(
      /DROIDTRACE_SESSION_SECRET is required/,
    );
    expect(getSession("some-cookie")).toBeNull();
  });
});
