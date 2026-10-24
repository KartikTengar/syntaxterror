import { describe, expect, it } from "vitest";

import { PROXY_UPLOAD_LIMIT_BYTES, effectiveUploadLimit } from "./upload-limit";

describe("effectiveUploadLimit", () => {
  it("uses the proxy cap when the API advertises a larger limit", () => {
    expect(effectiveUploadLimit(100 * 1024 * 1024)).toBe(
      PROXY_UPLOAD_LIMIT_BYTES,
    );
  });

  it("uses the API limit when it is smaller than the proxy cap", () => {
    expect(effectiveUploadLimit(1_000_000)).toBe(1_000_000);
  });

  it("reports no limit until the session publishes one", () => {
    expect(effectiveUploadLimit(null)).toBeNull();
  });
});
