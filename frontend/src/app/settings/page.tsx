"use client";

import * as React from "react";
import Link from "next/link";
import { Cpu, FolderKanban, KeyRound, Moon, Sun } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageBody, PageHeader } from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { Identifier } from "@/components/forensic/identifiers";
import { useActiveCase } from "@/components/shell/active-case";
import { useTheme } from "@/components/theme-provider";
import { useSession } from "@/lib/api/hooks";
import { ApiError } from "@/lib/api/errors";

/**
 * Settings.
 *
 * This screen describes the deployment and the caller as the API
 * reports them. It does not offer a save button for values the API
 * cannot store: the API key, the deployment mode, the upload limit and
 * the engine catalogue are configuration, and the interface shows them
 * rather than pretending to edit them.
 */
export default function SettingsPage() {
  const session = useSession();

  return (
    <>
      <PageHeader
        title="Settings"
        description="The deployment, the caller's session and the active case preference. These values are read from the API; the interface does not claim to change deployment configuration."
        actions={
          <Button asChild size="sm" variant="outline">
            <Link href="/health">Service health</Link>
          </Button>
        }
      />
      <PageBody>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              Session
            </CardTitle>
          </CardHeader>
          <CardContent>
            {session.status === "loading" ? (
              <StatePanel kind="loading" title="Reading the session…" />
            ) : session.status === "anonymous" ? (
              <StatePanel
                kind="unauthorized"
                title="This deployment requires an API key."
                description="Sign in with the key the deployment was configured with. Nothing is shown until the API identifies the caller."
              >
                <Button asChild size="sm" variant="secondary">
                  <Link href="/sign-in">Sign in</Link>
                </Button>
              </StatePanel>
            ) : session.status === "error" ? (
              <StatePanel
                kind="error"
                title={session.error.displayMessage}
                action={{
                  label: "Try again",
                  onClick: () => session.refresh(),
                }}
              />
            ) : (
              <div className="space-y-4">
                <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
                  <Setting
                    label="Caller"
                    value={
                      <span className="font-mono">
                        {session.session.user_id}
                      </span>
                    }
                  />
                  <Setting
                    label="Auth method"
                    value={session.session.auth_method}
                  />
                  <Setting
                    label="Deployment"
                    value={session.session.deployment}
                  />
                  <Setting
                    label="Largest upload"
                    value={formatBytes(session.session.max_upload_bytes)}
                  />
                </dl>
                <div>
                  <p className="text-2xs uppercase tracking-wide text-muted-foreground">
                    Roles
                  </p>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {session.session.roles.length === 0 ? (
                      <span className="text-sm text-muted-foreground">
                        The API reported no roles.
                      </span>
                    ) : (
                      session.session.roles.map((role) => (
                        <Badge key={role} variant="neutral">
                          {role}
                        </Badge>
                      ))
                    )}
                  </div>
                </div>
                <div>
                  <p className="text-2xs uppercase tracking-wide text-muted-foreground">
                    Permitted actions
                  </p>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {session.session.permitted_actions.length === 0 ? (
                      <span className="text-sm text-muted-foreground">
                        The API reported no permitted actions.
                      </span>
                    ) : (
                      session.session.permitted_actions.map((action) => (
                        <Badge key={action} variant="outline">
                          {action}
                        </Badge>
                      ))
                    )}
                  </div>
                  <p className="mt-2 text-xs text-muted-foreground">
                    The API enforces these on every request. Showing one here
                    does not grant it.
                  </p>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <div className="grid gap-5 lg:grid-cols-2">
          <ActiveCaseCard />
          <AppearanceCard />
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="size-4 text-primary" aria-hidden="true" />
              Analysis engines
            </CardTitle>
            <p className="text-xs text-muted-foreground">
              What this deployment will accept a request for, and what it
              reports it can really run.
            </p>
          </CardHeader>
          <CardContent>
            {session.status !== "authenticated" ? (
              <p className="text-sm text-muted-foreground">
                The engine catalogue is read from an authenticated session.
              </p>
            ) : (
              <div className="space-y-4">
                <div>
                  <p className="text-2xs uppercase tracking-wide text-muted-foreground">
                    Accepted engines
                  </p>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {session.session.analysis_engines.length === 0 ? (
                      <span className="text-sm text-muted-foreground">
                        The API reported no accepted engines.
                      </span>
                    ) : (
                      session.session.analysis_engines.map((engine) => (
                        <Badge key={engine} variant="neutral">
                          {engine}
                        </Badge>
                      ))
                    )}
                  </div>
                </div>
                <div>
                  <p className="text-2xs uppercase tracking-wide text-muted-foreground">
                    Engine catalogue
                  </p>
                  {Object.keys(session.session.analysis_engine_catalogue)
                    .length === 0 ? (
                    <p className="mt-1 text-sm text-muted-foreground">
                      The API did not publish an engine catalogue. Do not read
                      this as “no engines are available”.
                    </p>
                  ) : (
                    <ul className="mt-2 divide-y divide-border rounded-xl border border-border">
                      {Object.entries(
                        session.session.analysis_engine_catalogue,
                      ).map(([engine, version]) => (
                        <li
                          key={engine}
                          className="flex items-center justify-between gap-3 px-4 py-2 text-sm"
                        >
                          <span>{engine}</span>
                          <span className="font-mono text-xs text-muted-foreground">
                            {version}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </PageBody>
    </>
  );
}

function ActiveCaseCard() {
  const { activeId, activeCase, cases, casesLoading, select } = useActiveCase();

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <FolderKanban className="size-4 text-primary" aria-hidden="true" />
          Active case
        </CardTitle>
        <p className="text-xs text-muted-foreground">
          The global screens read this case. The choice is a browser preference,
          not an authorization decision: the API still checks every case id.
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="space-y-1">
          <label
            htmlFor="settings-active-case"
            className="text-xs font-medium text-foreground"
          >
            Selected case
          </label>
          <select
            id="settings-active-case"
            value={activeId ?? ""}
            onChange={(event) => select(event.target.value || null)}
            disabled={casesLoading || cases.length === 0}
            className="h-9 w-full rounded-lg border border-border bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
          >
            {!activeId ? <option value="">No case selected</option> : null}
            {activeId && !cases.some((record) => record.id === activeId) ? (
              <option value={activeId}>{activeCase?.name ?? activeId}</option>
            ) : null}
            {cases.map((record) => (
              <option key={record.id} value={record.id}>
                {record.name}
              </option>
            ))}
          </select>
        </div>

        {activeCase ? (
          <div className="space-y-2 rounded-xl border border-border bg-muted/30 p-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <p className="text-sm font-medium">{activeCase.name}</p>
              {activeCase.deleted_at ? (
                <Badge variant="statusSkipped">Archived</Badge>
              ) : (
                <Badge variant="statusSucceeded">Active</Badge>
              )}
              {activeCase.legal_hold ? (
                <Badge variant="statusPartial">Legal hold</Badge>
              ) : null}
            </div>
            <Identifier value={activeCase.id} kind="case" />
            <p className="text-xs text-muted-foreground">
              Owned by{" "}
              <span className="font-mono text-foreground">
                {activeCase.created_by}
              </span>
              {activeCase.tags.length > 0
                ? ` · ${activeCase.tags.join(", ")}`
                : ""}
            </p>
            <Button asChild size="sm" variant="outline">
              <Link href={`/cases/${encodeURIComponent(activeCase.id)}`}>
                Open the case
              </Link>
            </Button>
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">
            {casesLoading
              ? "Resolving the case list…"
              : "The API returned no case for this caller."}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function AppearanceCard() {
  const { theme, setTheme } = useTheme();

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {theme === "dark" ? (
            <Moon className="size-4 text-primary" aria-hidden="true" />
          ) : (
            <Sun className="size-4 text-primary" aria-hidden="true" />
          )}
          Appearance
        </CardTitle>
        <p className="text-xs text-muted-foreground">
          The reference interface is dark. Light mode remains available and is
          stored in this browser only.
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid grid-cols-2 gap-2">
          <ThemeChoice
            label="Dark"
            active={theme === "dark"}
            onClick={() => setTheme("dark")}
            icon={Moon}
          />
          <ThemeChoice
            label="Light"
            active={theme === "light"}
            onClick={() => setTheme("light")}
            icon={Sun}
          />
        </div>
        <p className="text-xs text-muted-foreground">
          Changing the appearance does not change any record, and it is not sent
          to the API.
        </p>
      </CardContent>
    </Card>
  );
}

function ThemeChoice({
  label,
  active,
  onClick,
  icon: Icon,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
  icon: React.ComponentType<{ className?: string }>;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={
        active
          ? "flex items-center gap-2 rounded-xl border border-primary/40 bg-primary/10 px-3 py-2 text-sm font-medium text-foreground dt-focus-ring"
          : "flex items-center gap-2 rounded-xl border border-border px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground dt-focus-ring"
      }
    >
      <Icon className="size-4" />
      {label}
    </button>
  );
}

function Setting({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-2xs uppercase tracking-wide text-muted-foreground">
        {label}
      </dt>
      <dd className="mt-0.5 break-words text-sm text-foreground">{value}</dd>
    </div>
  );
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "unrecorded";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
