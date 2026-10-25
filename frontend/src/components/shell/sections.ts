export type Section =
  | "overview"
  | "cases"
  | "artifacts"
  | "analyses"
  | "findings"
  | "evidence"
  | "reports"
  | "verification"
  | "settings";

/**
 * Which navigation section owns the current URL.
 *
 * Case-scoped sections keep the global navigation honest: opening
 * `/cases/<id>/findings` selects Findings in the rail, not Cases, while
 * `/cases/<id>` itself remains Cases.
 */
export function sectionForPath(pathname: string): Section {
  if (pathname === "/") return "overview";
  if (pathname === "/artifacts") return "artifacts";
  if (pathname === "/analyses") return "analyses";
  if (pathname === "/findings") return "findings";
  if (pathname === "/evidence") return "evidence";
  if (pathname === "/reports") return "reports";
  if (pathname === "/verification") return "verification";
  if (pathname === "/settings") return "settings";
  if (pathname === "/health") return "settings";

  if (pathname.startsWith("/cases/")) {
    if (pathname.startsWith("/cases/new")) return "cases";
    if (pathname.includes("/artifacts")) return "artifacts";
    if (pathname.includes("/analysis")) return "analyses";
    if (pathname.includes("/findings")) return "findings";
    if (pathname.includes("/graph")) return "evidence";
    if (pathname.includes("/reports")) return "reports";
    if (pathname.includes("/verification")) return "verification";
    return "cases";
  }

  if (pathname.startsWith("/cases")) return "cases";
  return "overview";
}
