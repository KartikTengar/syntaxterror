import type { SourceLocation } from "@/lib/api/types";

/**
 * Render a structured source location as one line of text.
 *
 * Findings carry the location as an object (`SourceLocation`), not as a
 * preformatted string. Rendering the object directly as a React child throws,
 * so every consumer goes through this formatter. A string is still accepted
 * because saved report evidence uses the older string-shaped location.
 */
export function formatSourceLocation(
  location: SourceLocation | string | null | undefined,
): string | null {
  if (location == null) {
    return null;
  }

  if (typeof location === "string") {
    const text = location.trim();
    return text.length > 0 ? text : null;
  }

  const parts: string[] = [];

  if (location.path) {
    parts.push(
      location.line !== null && location.line !== undefined
        ? `${location.path}:${location.line}`
        : location.path,
    );
  } else if (location.line !== null && location.line !== undefined) {
    parts.push(`line ${location.line}`);
  }

  if (location.archive_member) {
    parts.push(`in ${location.archive_member}`);
  }
  if (location.class_name) {
    parts.push(location.class_name);
  }
  if (location.method_name) {
    parts.push(`${location.method_name}()`);
  }
  if (location.method_descriptor) {
    parts.push(location.method_descriptor);
  }
  if (location.symbol) {
    parts.push(`symbol ${location.symbol}`);
  }
  if (location.element) {
    parts.push(`<${location.element}>`);
  }
  if (location.attribute) {
    parts.push(`attribute ${location.attribute}`);
  }
  if (location.offset !== null && location.offset !== undefined) {
    parts.push(`offset ${location.offset}`);
  }
  if (location.index !== null && location.index !== undefined) {
    parts.push(`index ${location.index}`);
  }
  if (location.unavailable_reason) {
    parts.push(location.unavailable_reason);
  }

  return parts.length > 0 ? parts.join(" · ") : location.type;
}
