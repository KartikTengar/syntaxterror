"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  FolderKanban,
  KeyRound,
  LogOut,
  ServerCog,
  ShieldCheck,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { useSession } from "@/lib/api/hooks";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

/**
 * The application shell.
 *
 * A restrained charcoal rail, a thin header, and the content. The rail
 * is deliberately small: an analyst wants the case, the finding and the
 * evidence, and a navigation that competes with them is a navigation
 * that is in the way.
 */

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  /** Whether the item is the current one. */
  exact?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Dashboard", icon: Activity, exact: true },
  { href: "/cases", label: "Cases", icon: FolderKanban },
  { href: "/health", label: "System health", icon: ServerCog },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  return (
    <div className="flex min-h-screen bg-background">
      <a
        href="#main-content"
        className="sr-only-focusable absolute left-2 top-2 z-50 rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground"
      >
        Skip to the main content
      </a>
      <nav
        aria-label="Primary"
        className="hidden w-sidebar shrink-0 flex-col border-r border-nav-border bg-nav text-nav-foreground md:flex"
      >
        <div className="flex h-header items-center gap-2 border-b border-nav-border px-4">
          <ShieldCheck
            className="h-4 w-4 text-nav-foreground"
            aria-hidden="true"
          />
          <span className="text-sm font-semibold tracking-tight">
            DroidTrace
          </span>
        </div>
        <ul className="flex-1 space-y-0.5 p-2">
          {NAV_ITEMS.map((item) => {
            const current = item.exact
              ? pathname === item.href
              : pathname === item.href || pathname.startsWith(`${item.href}/`);
            const Icon = item.icon;
            return (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={current ? "page" : undefined}
                  className={cn(
                    "flex items-center gap-2 rounded px-2.5 py-1.5 text-sm transition-colors dt-focus-ring",
                    current
                      ? "bg-nav-raised font-medium text-nav-foreground"
                      : "text-nav-muted hover:bg-nav-raised hover:text-nav-foreground",
                  )}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  {item.label}
                </Link>
              </li>
            );
          })}
        </ul>
        <SessionPanel />
      </nav>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-header items-center justify-between gap-3 border-b border-border bg-surface px-4">
          <nav aria-label="Breadcrumb" className="min-w-0">
            <Breadcrumbs pathname={pathname} />
          </nav>
          <div className="flex items-center gap-2 md:hidden">
            <Link href="/cases" className="text-sm text-muted-foreground">
              Cases
            </Link>
          </div>
        </header>
        <main id="main-content" className="min-w-0 flex-1">
          {children}
        </main>
      </div>
    </div>
  );
}

/**
 * The identity panel.
 *
 * It shows what the API actually says: the **name of the API key** and
 * the roles the deployment granted it. There is no avatar, no display
 * name and no e-mail address, because there is no user behind the key
 * and inventing one would be a small fiction at the top of every page.
 */
function SessionPanel() {
  const session = useSession();
  const router = useRouter();
  const [signingOut, setSigningOut] = React.useState(false);

  const signOut = React.useCallback(async () => {
    setSigningOut(true);
    try {
      await fetch("/api/session", {
        method: "DELETE",
        credentials: "same-origin",
      });
    } finally {
      setSigningOut(false);
      router.push("/sign-in");
      router.refresh();
    }
  }, [router]);

  if (session.status === "loading") {
    return (
      <div className="border-t border-nav-border px-4 py-3">
        <p className="text-xs text-nav-muted">Checking the session…</p>
      </div>
    );
  }

  if (session.status === "anonymous") {
    return (
      <div className="border-t border-nav-border px-4 py-3">
        <p className="text-xs text-nav-muted">
          No session. The deployment requires an API key.
        </p>
        <Button asChild size="sm" variant="secondary" className="mt-2 w-full">
          <Link href="/sign-in">Sign in</Link>
        </Button>
      </div>
    );
  }

  if (session.status === "error") {
    return (
      <div className="border-t border-nav-border px-4 py-3">
        <p className="text-xs text-nav-muted">
          The session could not be confirmed.
        </p>
        <Button asChild size="sm" variant="secondary" className="mt-2 w-full">
          <Link href="/sign-in">Sign in</Link>
        </Button>
      </div>
    );
  }

  const identity = session.session;
  return (
    <div className="border-t border-nav-border px-4 py-3">
      <p className="flex items-center gap-1.5 text-2xs uppercase tracking-wide text-nav-muted">
        <KeyRound className="h-3 w-3" aria-hidden="true" />
        {identity.auth_method === "api-key" ? "API key" : "Local principal"}
      </p>
      <p
        className="dt-mono mt-1 truncate text-nav-foreground"
        title={identity.user_id}
      >
        {identity.user_id}
      </p>
      <div className="mt-1.5 flex flex-wrap gap-1">
        {identity.roles.length > 0 ? (
          identity.roles.map((role) => (
            <Badge
              key={role}
              className="border-nav-border bg-nav-raised text-nav-foreground"
            >
              {role}
            </Badge>
          ))
        ) : (
          <Badge className="border-nav-border bg-nav-raised text-nav-foreground">
            no roles
          </Badge>
        )}
      </div>
      {!identity.authenticated ? (
        <p className="mt-2 text-2xs leading-snug text-nav-muted">
          The deployment is in local mode: the API is accepting an implicit
          principal. This is not an authenticated session.
        </p>
      ) : null}
      <Button
        size="sm"
        variant="ghost"
        className="mt-2 w-full justify-start px-1 text-nav-muted hover:bg-nav-raised hover:text-nav-foreground"
        onClick={() => void signOut()}
        disabled={signingOut}
      >
        <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
        {signingOut ? "Ending the session…" : "End the session"}
      </Button>
    </div>
  );
}

/**
 * The breadcrumb.
 *
 * It is derived from the path and it is honest about what it knows: a
 * segment it cannot resolve is shown as the segment itself rather than
 * as a guessed name.
 */
function Breadcrumbs({ pathname }: { pathname: string }) {
  const segments = pathname.split("/").filter(Boolean);

  if (segments.length === 0) {
    return <p className="text-sm font-medium text-foreground">Dashboard</p>;
  }

  const crumbs: { href: string; label: string }[] = [];
  let href = "";
  for (const segment of segments) {
    href += `/${segment}`;
    const label = LABELS[segment] ?? segment;
    crumbs.push({ href, label });
  }

  return (
    <ol className="flex items-center gap-1.5 text-sm">
      <li>
        <Link
          href="/"
          className="text-muted-foreground hover:text-foreground dt-focus-ring rounded"
        >
          DroidTrace
        </Link>
      </li>
      {crumbs.map((crumb, index) => {
        const last = index === crumbs.length - 1;
        return (
          <li key={crumb.href} className="flex items-center gap-1.5">
            <span aria-hidden="true" className="text-border-strong">
              /
            </span>
            {last ? (
              <span className="font-medium text-foreground" aria-current="page">
                {crumb.label}
              </span>
            ) : (
              <Link
                href={crumb.href}
                className="text-muted-foreground hover:text-foreground dt-focus-ring rounded"
              >
                {crumb.label}
              </Link>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** The labels of the routes that have a name of their own. */
const LABELS: Record<string, string> = {
  cases: "Cases",
  new: "New case",
  findings: "Findings",
  artifacts: "Artifacts",
  analysis: "Analysis",
  coverage: "Coverage",
  graph: "Evidence graph",
  compare: "Comparison",
  traces: "Dynamic traces",
  provenance: "Provenance",
  activity: "Activity",
  reports: "Reports",
  evidence: "Evidence",
  health: "System health",
  "sign-in": "Sign in",
};
