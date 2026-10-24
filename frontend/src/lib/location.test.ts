import { describe, expect, it } from "vitest";

import { formatSourceLocation } from "./location";

describe("formatSourceLocation", () => {
  it("renders nothing when the engine recorded no location", () => {
    expect(formatSourceLocation(null)).toBeNull();
    expect(formatSourceLocation(undefined)).toBeNull();
    expect(formatSourceLocation("   ")).toBeNull();
  });

  it("keeps a legacy string location", () => {
    expect(formatSourceLocation(" AndroidManifest.xml ")).toBe(
      "AndroidManifest.xml",
    );
  });

  it("renders a manifest element and attribute", () => {
    expect(
      formatSourceLocation({
        type: "manifest_element",
        path: "AndroidManifest.xml",
        line: null,
        offset: null,
        index: null,
        symbol: null,
        element: "activity",
        attribute: "exported",
        class_name: null,
        method_name: null,
        method_descriptor: null,
        archive_member: null,
        unavailable_reason: null,
      }),
    ).toBe("AndroidManifest.xml · <activity> · attribute exported");
  });

  it("renders a path with its line number", () => {
    expect(
      formatSourceLocation({
        type: "dex_class",
        path: "classes.dex",
        line: 12,
        offset: null,
        index: null,
        symbol: null,
        element: null,
        attribute: null,
        class_name: "com.example.Main",
        method_name: null,
        method_descriptor: null,
        archive_member: null,
        unavailable_reason: null,
      }),
    ).toBe("classes.dex:12 · com.example.Main");
  });

  it("falls back to the location type when only the type is known", () => {
    expect(
      formatSourceLocation({
        type: "unknown",
        path: null,
        line: null,
        offset: null,
        index: null,
        symbol: null,
        element: null,
        attribute: null,
        class_name: null,
        method_name: null,
        method_descriptor: null,
        archive_member: null,
        unavailable_reason: null,
      }),
    ).toBe("unknown");
  });
});
