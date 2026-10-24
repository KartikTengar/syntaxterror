import { afterEach, describe, expect, it, vi } from "vitest";

import { fetchComparisons } from "./endpoints";

describe("fetchComparisons", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("uses the case-scoped route that has no trailing-slash redirect", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ total: 0, limit: 50, offset: 0, items: [] }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    await fetchComparisons("case-1", { limit: 50 });

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/comparisons/cases/case-1?limit=50",
      expect.objectContaining({ method: "GET" }),
    );
  });
});
