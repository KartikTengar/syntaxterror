"use client";

import * as React from "react";
import { usePathname } from "next/navigation";
import { Menu, Search, Sun, Moon, X } from "lucide-react";

import { AppSidebar } from "@/components/shell/sidebar";
import { RightPanel } from "@/components/shell/right-panel";
import { SearchDialog } from "@/components/shell/search-dialog";
import { ActiveCaseProvider } from "@/components/shell/active-case";
import { sectionForPath } from "@/components/shell/sections";
import { useTheme } from "@/components/theme-provider";

/**
 * The application shell, ported from the Stitch export.
 *
 * Three regions on a wide screen: a 260px black navigation rail, the
 * main workspace card and a 280px contextual inspector. The gaps,
 * padding, radii and shadow are the reference's.
 *
 * The reference has a single fixed rail and no small-screen behaviour.
 * Production keeps the wide-screen composition exactly and adds a
 * navigation drawer below `lg`, because the real application is used on
 * a laptop and a phone and a 122px main column is not a usable page.
 * The drawer contains the same rail component, unchanged.
 */
export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobilePath, setMobilePath] = React.useState<string | null>(null);
  const [searchOpen, setSearchOpen] = React.useState(false);

  const activeSection = sectionForPath(pathname);
  // The drawer belongs to the path it was opened on. A navigation closes
  // it without a state-setting effect: the comparison is the state.
  const mobileOpen = mobilePath === pathname;

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if (
        (event.key === "/" && !typing) ||
        ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k")
      ) {
        event.preventDefault();
        setSearchOpen(true);
      }

      if (event.key === "Escape") setMobilePath(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  if (pathname === "/sign-in") {
    return (
      <div className="min-h-screen bg-background p-2">
        <div className="flex min-h-[calc(100vh-1rem)] flex-col overflow-hidden rounded-2xl border border-border bg-background shadow-lg shadow-black/20">
          {children}
        </div>
      </div>
    );
  }

  return (
    <ActiveCaseProvider>
      <div className="flex h-screen gap-2 overflow-hidden bg-background p-2">
        <div className="hidden h-full lg:block">
          <AppSidebar
            activeSection={activeSection}
            onSearch={() => setSearchOpen(true)}
          />
        </div>

        {mobileOpen ? (
          <div
            className="fixed inset-0 z-50 flex gap-2 bg-black/60 p-2 backdrop-blur-sm lg:hidden"
            role="dialog"
            aria-modal="true"
            aria-label="Navigation"
          >
            <div className="relative">
              <AppSidebar
                activeSection={activeSection}
                onSearch={() => {
                  setMobilePath(null);
                  setSearchOpen(true);
                }}
                onNavigate={() => setMobilePath(null)}
              />
              <button
                type="button"
                onClick={() => setMobilePath(null)}
                className="absolute -right-1 -top-1 rounded-full border border-white/20 bg-[#050505] p-1.5 text-white/70 shadow-lg hover:text-white dt-focus-ring"
                aria-label="Close navigation"
              >
                <X className="size-4" aria-hidden="true" />
              </button>
            </div>
            <button
              type="button"
              className="min-w-0 flex-1"
              aria-label="Close navigation"
              onClick={() => setMobilePath(null)}
            />
          </div>
        ) : null}

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden rounded-2xl border border-border bg-background shadow-lg shadow-black/20">
          <MobileBar
            onMenu={() => setMobilePath(pathname)}
            onSearch={() => setSearchOpen(true)}
          />
          <div className="flex min-h-0 flex-1 flex-col">{children}</div>
        </div>

        <RightPanel />
      </div>

      <SearchDialog open={searchOpen} onOpenChange={setSearchOpen} />
    </ActiveCaseProvider>
  );
}

/**
 * The small-screen bar. It exists only below `lg`; on the reference's
 * wide composition it is not rendered at all.
 */
function MobileBar({
  onMenu,
  onSearch,
}: {
  onMenu: () => void;
  onSearch: () => void;
}) {
  const { theme, toggle } = useTheme();

  return (
    <header className="flex h-14 shrink-0 items-center gap-2 border-b border-border bg-card px-3 lg:hidden">
      <button
        type="button"
        onClick={onMenu}
        className="rounded-lg p-2 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
        aria-label="Open navigation"
      >
        <Menu className="size-5" aria-hidden="true" />
      </button>
      <img
        src={`/brand/droidtrace-logo-${theme}.png`}
        alt="DroidTrace"
        className="h-7 w-auto max-w-[160px] object-contain"
      />
      <div className="ml-auto flex items-center gap-1">
        <button
          type="button"
          onClick={onSearch}
          className="rounded-lg p-2 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
          aria-label="Search"
        >
          <Search className="size-5" aria-hidden="true" />
        </button>
        <button
          type="button"
          onClick={toggle}
          className="rounded-lg p-2 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
          aria-label={
            theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
          }
        >
          {theme === "dark" ? (
            <Sun className="size-5" aria-hidden="true" />
          ) : (
            <Moon className="size-5" aria-hidden="true" />
          )}
        </button>
      </div>
    </header>
  );
}
