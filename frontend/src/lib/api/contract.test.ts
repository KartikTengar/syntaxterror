import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * The contract test.
 *
 * The TypeScript models are a hand-written mirror of the published
 * OpenAPI document, and a mirror drifts. The static check compares
 * every model with the contract, field by field, using the TypeScript
 * compiler — a mirror that disagrees with the contract fails here
 * rather than in an analyst's face.
 */
describe("the typed client and the published contract agree", () => {
  it("every model declares exactly the fields of its schema", () => {
    const output = execFileSync(
      "node",
      [join(process.cwd(), "scripts", "check-contract.mjs")],
      { encoding: "utf-8", cwd: process.cwd() },
    );
    expect(output).toContain("match the published contract");
  });
});
