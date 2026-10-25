"use client";

import { cn } from "@/lib/utils";
import type { Section } from "@/app/page";
import {
  LayoutDashboard,
  FolderKanban,
  PackageSearch,
  Activity,
  ListChecks,
  Network,
  FileText,
  BadgeCheck,
  Settings,
  Search,
  Moon,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface AppSidebarProps {
  activeSection: Section;
  onSectionChange: (section: Section) => void;
}

interface NavItem {
  id: Section;
  label: string;
  icon: LucideIcon;
  badge?: number;
  badgeColor?: "red" | "yellow" | "green";
}

const favorites: NavItem[] = [
  { id: "cases", label: "Active Cases", icon: FolderKanban },
  { id: "artifacts", label: "Recent APKs", icon: PackageSearch },
];

const mainMenu: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "cases", label: "Cases", icon: FolderKanban },
  { id: "artifacts", label: "Artifacts / APKs", icon: PackageSearch },
  { id: "analyses", label: "Analyses", icon: Activity },
  { id: "findings", label: "Findings", icon: ListChecks },
  { id: "evidence", label: "Evidence Graph", icon: Network },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "verification", label: "Verification", icon: BadgeCheck },
];

export function AppSidebar({ activeSection, onSectionChange }: AppSidebarProps) {
  return (
    <aside className="h-full w-[260px] shrink-0 overflow-hidden rounded-2xl border border-border bg-[#050505] text-white shadow-lg shadow-black/20">
      {/* Logo */}
      <div className="h-16 px-5 flex items-center gap-3 border-b border-white/10">
        <div className="h-9 w-[160px] rounded-sm bg-black flex items-center justify-center overflow-hidden">
          <img
            src="https://hebbkx1anhila5yf.public.blob.vercel-storage.com/DROIDTRACE%20Network%20Logo-VyZrpIp5Rikietn9j2XQ0ywZUa6YMh.png"
            alt="DroidTrace"
            className="h-9 w-[160px] object-cover object-center"
          />
        </div>
        <span className="ml-auto px-2 py-0.5 text-[10px] font-medium bg-success/10 text-success rounded-full">
          Secure
        </span>
      </div>

      {/* Search */}
      <div className="px-4 py-4">
        <button
          type="button"
          className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl bg-muted/60 hover:bg-muted transition-colors"
        >
          <Search className="w-4 h-4 text-white/60" />
          <span className="text-sm text-white/60 flex-1 text-left">Search cases, APKs...</span>
          <kbd className="text-[11px] text-white/60 bg-white/10 px-1.5 py-0.5 rounded-md border border-white/10 font-mono">
            /
          </kbd>
        </button>
      </div>

      {/* Favorites */}
      <div className="px-4 mb-2">
        <p className="px-2 mb-2 text-[11px] font-medium text-white/50 uppercase tracking-wider">
          Quick Access
        </p>
        <nav className="space-y-0.5">
          {favorites.map((item) => (
            <NavButton
              key={`fav-${item.id}`}
              item={item}
              isActive={false}
              onClick={() => onSectionChange(item.id)}
            />
          ))}
        </nav>
      </div>

      {/* Main Menu */}
      <div className="px-4 flex-1">
        <p className="px-2 mb-2 text-[11px] font-medium text-white/50 uppercase tracking-wider">
          Operations
        </p>
        <nav className="space-y-0.5">
          {mainMenu.map((item) => (
            <NavButton
              key={item.id}
              item={item}
              isActive={activeSection === item.id}
              onClick={() => onSectionChange(item.id)}
            />
          ))}
        </nav>
      </div>

      {/* Settings & User */}
      <div className="px-4 py-4 border-t border-white/10 space-y-2">
        <NavButton
          item={{ id: "settings", label: "Settings", icon: Settings }}
          isActive={activeSection === "settings"}
          onClick={() => onSectionChange("settings")}
        />
        
        {/* User Profile */}
        <div className="flex items-center gap-3 px-2 py-3 rounded-xl hover:bg-muted/60 transition-colors cursor-pointer">
          <div className="w-9 h-9 rounded-full bg-chart-1/20 flex items-center justify-center">
            <span className="text-chart-1 text-sm font-medium">DT</span>
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-sm font-medium text-white truncate">Investigator</p>
            <p className="text-xs text-white/55 truncate">DroidTrace workspace</p>
          </div>
          <button 
            type="button"
            className="p-1.5 rounded-lg hover:bg-muted transition-colors"
            aria-label="Toggle theme"
          >
            <Moon className="w-4 h-4 text-white/60" />
          </button>
        </div>
      </div>
    </aside>
  );
}

interface NavButtonProps {
  item: NavItem;
  isActive: boolean;
  onClick: () => void;
}

function NavButton({ item, isActive, onClick }: NavButtonProps) {
  const Icon = item.icon;
  
  const badgeColorClass = {
    red: "bg-destructive/15 text-destructive",
    yellow: "bg-warning/20 text-warning",
    green: "bg-success/15 text-success",
  };
  
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm transition-all duration-200",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        isActive
          ? "bg-white/10 text-white font-medium shadow-sm"
          : "text-white/75 hover:bg-white/10 hover:text-white"
      )}
    >
      <Icon className="w-[18px] h-[18px] shrink-0" />
      <span className="flex-1 text-left">{item.label}</span>
      {item.badge && (
        <span
          className={cn(
            "text-xs font-medium px-2 py-0.5 rounded-full",
            isActive
              ? "bg-primary-foreground/20 text-primary-foreground"
              : item.badgeColor 
                ? badgeColorClass[item.badgeColor]
                : "bg-muted text-muted-foreground"
          )}
        >
          {item.badge}
        </span>
      )}
    </button>
  );
}
