"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  BadgeCheck,
  FileText,
  FolderKanban,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Moon,
  Network,
  PackageSearch,
  Search,
  Settings,
  Sun,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { cn } from "@/lib/utils";
import { useSession } from "@/lib/api/hooks";
import { useTheme } from "@/components/theme-provider";
import type { Section } from "@/components/shell/sections";

/**
 * The navigation rail, ported from the Stitch export.
 *
 * The structure, dimensions, spacing, black surface and hard-coded
 * white-alpha text are the reference's. The only change is that each
 * item is a Next.js link to the real route instead of a `useState`
 * section switch, and the footer carries the real session identity.
 */

interface NavItem {
  id: Section;
  label: string;
  icon: LucideIcon;
  href: string;
}

const favorites: NavItem[] = [
  { id: "cases", label: "Active Cases", icon: FolderKanban, href: "/cases" },
  {
    id: "artifacts",
    label: "Recent APKs",
    icon: PackageSearch,
    href: "/artifacts",
  },
];

const mainMenu: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard, href: "/" },
  { id: "cases", label: "Cases", icon: FolderKanban, href: "/cases" },
  {
    id: "artifacts",
    label: "Artifacts / APKs",
    icon: PackageSearch,
    href: "/artifacts",
  },
  { id: "analyses", label: "Analyses", icon: Activity, href: "/analyses" },
  { id: "findings", label: "Findings", icon: ListChecks, href: "/findings" },
  { id: "evidence", label: "Evidence Graph", icon: Network, href: "/evidence" },
  { id: "reports", label: "Reports", icon: FileText, href: "/reports" },
  {
    id: "verification",
    label: "Verification",
    icon: BadgeCheck,
    href: "/verification",
  },
];

export function AppSidebar({
  activeSection,
  onSearch,
  onNavigate,
}: {
  activeSection: Section;
  onSearch: () => void;
  onNavigate?: () => void;
}) {
  const session = useSession();
  const { theme, toggle } = useTheme();
  const router = useRouter();
  const [signingOut, setSigningOut] = React.useState(false);

  const authenticated = session.status === "authenticated";
  const badge = authenticated
    ? session.session.deployment === "local"
      ? "Local"
      : "Secure"
    : session.status === "anonymous"
      ? "Guest"
      : "…";
  const badgeClass = authenticated
    ? "bg-success/10 text-success"
    : "bg-white/10 text-white/55";

  const name = authenticated
    ? session.session.user_id
    : session.status === "loading"
      ? "Checking session…"
      : "Not signed in";
  const detail = authenticated
    ? session.session.roles.join(", ") || "DroidTrace workspace"
    : "API key required";

  const signOut = async () => {
    setSigningOut(true);
    try {
      await fetch("/api/session", {
        method: "DELETE",
        credentials: "same-origin",
      });
    } finally {
      setSigningOut(false);
      router.replace("/sign-in");
      router.refresh();
    }
  };

  return (
    <aside className="flex h-full w-[260px] shrink-0 flex-col overflow-hidden rounded-2xl border border-border bg-[#050505] text-white shadow-lg shadow-black/20">
      {/* Logo */}
      <div className="flex h-16 items-center gap-3 border-b border-white/10 px-5">
        <div className="flex h-9 w-[160px] items-center justify-center overflow-hidden rounded-sm bg-black">
          <img
            src="/brand/droidtrace-logo-dark.png"
            alt="DroidTrace"
            className="h-9 w-[160px] object-contain object-center"
          />
        </div>
        <span
          className={cn(
            "ml-auto rounded-full px-2 py-0.5 text-[10px] font-medium",
            badgeClass,
          )}
          title={
            authenticated
              ? `Authenticated API session · ${session.session.deployment} deployment`
              : "No authenticated session"
          }
        >
          {badge}
        </span>
      </div>

      {/* Search */}
      <div className="px-4 py-4">
        <button
          type="button"
          onClick={onSearch}
          className="flex w-full items-center gap-3 rounded-xl bg-muted/60 px-3.5 py-2.5 transition-colors hover:bg-muted"
          aria-label="Search cases and artifacts"
        >
          <Search className="h-4 w-4 text-white/60" />
          <span className="flex-1 text-left text-sm text-white/60">
            Search cases, APKs...
          </span>
          <kbd className="rounded-md border border-white/10 bg-white/10 px-1.5 py-0.5 font-mono text-[11px] text-white/60">
            /
          </kbd>
        </button>
      </div>

      {/* Favorites */}
      <div className="mb-2 px-4">
        <p className="mb-2 px-2 text-[11px] font-medium uppercase tracking-wider text-white/50">
          Quick Access
        </p>
        <nav className="space-y-0.5" aria-label="Quick access">
          {favorites.map((item) => (
            <NavButton
              key={`fav-${item.id}`}
              item={item}
              isActive={false}
              onNavigate={onNavigate}
            />
          ))}
        </nav>
      </div>

      {/* Main Menu */}
      <div className="min-h-0 flex-1 overflow-y-auto px-4 scrollbar-thin">
        <p className="mb-2 px-2 text-[11px] font-medium uppercase tracking-wider text-white/50">
          Operations
        </p>
        <nav className="space-y-0.5" aria-label="Operations">
          {mainMenu.map((item) => (
            <NavButton
              key={item.id}
              item={item}
              isActive={activeSection === item.id}
              onNavigate={onNavigate}
            />
          ))}
        </nav>
      </div>

      {/* Settings & user */}
      <div className="space-y-2 border-t border-white/10 px-4 py-4">
        <NavButton
          item={{
            id: "settings",
            label: "Settings",
            icon: Settings,
            href: "/settings",
          }}
          isActive={activeSection === "settings"}
          onNavigate={onNavigate}
        />

        <div className="flex items-center gap-3 rounded-xl px-2 py-3 transition-colors hover:bg-white/5">
          <div className="flex h-9 w-9 items-center justify-center rounded-full bg-chart-1/20">
            <span className="text-sm font-medium text-chart-1">DT</span>
          </div>
          <Link
            href={authenticated ? "/settings" : "/sign-in"}
            onClick={onNavigate}
            className="min-w-0 flex-1"
          >
            <p className="truncate text-sm font-medium text-white">{name}</p>
            <p className="truncate text-xs text-white/55">{detail}</p>
          </Link>
          {authenticated ? (
            <button
              type="button"
              onClick={() => void signOut()}
              disabled={signingOut}
              className="rounded-lg p-1.5 transition-colors hover:bg-white/10 disabled:opacity-50"
              aria-label="Sign out"
              title="Sign out"
            >
              <LogOut className="h-4 w-4 text-white/60" />
            </button>
          ) : null}
          <button
            type="button"
            onClick={toggle}
            className="rounded-lg p-1.5 transition-colors hover:bg-white/10"
            aria-label={
              theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
            }
            title={theme === "dark" ? "Light mode" : "Dark mode"}
          >
            {theme === "dark" ? (
              <Sun className="h-4 w-4 text-white/60" />
            ) : (
              <Moon className="h-4 w-4 text-white/60" />
            )}
          </button>
        </div>
      </div>
    </aside>
  );
}

function NavButton({
  item,
  isActive,
  onNavigate,
}: {
  item: NavItem;
  isActive: boolean;
  onNavigate?: () => void;
}) {
  const Icon = item.icon;

  return (
    <Link
      href={item.href}
      onClick={onNavigate}
      aria-current={isActive ? "page" : undefined}
      className={cn(
        "flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition-all duration-200",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        isActive
          ? "bg-white/10 font-medium text-white shadow-sm"
          : "text-white/75 hover:bg-white/10 hover:text-white",
      )}
    >
      <Icon className="h-[18px] w-[18px] shrink-0" />
      <span className="flex-1 text-left">{item.label}</span>
    </Link>
  );
}
