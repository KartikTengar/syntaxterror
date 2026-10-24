"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { KeyRound, ShieldAlert } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { StatePanel } from "@/components/forensic/state-panel";
import { useSession } from "@/lib/api/hooks";

/**
 * The sign-in page.
 *
 * The analyst presents an API key; the **server** checks it against the
 * DroidTrace API and keeps it. The browser never stores the key: it
 * receives an opaque session cookie that is httpOnly, `SameSite=Strict`
 * and unreadable by script.
 *
 * The page says plainly where the key goes, because a security control
 * an operator does not understand is a security control they will turn
 * off.
 */
export default function SignInPage() {
  const router = useRouter();
  const session = useSession();
  const [apiKey, setApiKey] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [submitting, setSubmitting] = React.useState(false);

  // Track theme for logo
  const [theme, setTheme] = React.useState<"light" | "dark">("light");

  React.useEffect(() => {
    const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
    setTheme(mediaQuery.matches ? "dark" : "light");
    const handler = (e: MediaQueryListEvent) => setTheme(e.matches ? "dark" : "light");
    mediaQuery.addEventListener("change", handler);
    return () => mediaQuery.removeEventListener("change", handler);
  }, []);

  React.useEffect(() => {
    const updateTheme = () => {
      setTheme(document.documentElement.classList.contains("dark") ? "dark" : "light");
    };
    updateTheme();
    const observer = new MutationObserver(updateTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);

  React.useEffect(() => {
    if (session.status === "authenticated") {
      router.replace("/");
    }
  }, [session.status, router]);

  const submit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    const trimmed = apiKey.trim();
    if (!trimmed) {
      setError("An API key is required.");
      return;
    }
    setSubmitting(true);
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apiKey: trimmed }),
      });
      const body = (await response.json().catch(() => ({}))) as {
        message?: string;
        code?: string;
      };
      if (!response.ok) {
        setError(
          body.message ??
            "The key was not accepted. Check it against the API_KEYS setting of the deployment.",
        );
        return;
      }
      // The key has served its purpose; it is on the server now.
      setApiKey("");
      router.replace("/");
      router.refresh();
    } catch {
      setError(
        "The sign-in request did not complete. The deployment may be unreachable.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-lg flex-col justify-center gap-6 px-4 py-10">
      <header className="space-y-4 text-center">
        <img
          src={`/brand/droidtrace-logo-${theme}.png`}
          alt="DroidTrace"
          className="mx-auto h-10 max-w-full"
        />
        <div className="space-y-1">
          <h1 className="text-xl font-semibold tracking-tight">Sign in</h1>
          <p className="text-sm text-muted-foreground">
            DroidTrace identifies a caller by an API key. The key is checked
            against the deployment and kept on the server; the browser holds only
            an opaque session.
          </p>
        </div>
      </header>

      {session.status === "error" ? (
        <StatePanel
          kind="error"
          title="The session could not be checked"
          description={
            session.error?.displayMessage ??
            "The deployment did not answer the session question."
          }
        />
      ) : null}

      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field
          id="api-key"
          label="API key"
          required
          error={error}
          description="The key is sent once, over the same origin, to this deployment's server. It is never written to browser storage."
        >
          {(props) => (
            <Input
              {...props}
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={apiKey}
              onChange={(event) => setApiKey(event.target.value)}
              placeholder="name:secret, or the secret on its own"
            />
          )}
        </Field>

        <Button type="submit" disabled={submitting} className="w-full">
          <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
          {submitting ? "Checking the key…" : "Sign in"}
        </Button>
      </form>

      <div className="rounded border border-border bg-surface-muted px-3 py-2 text-xs leading-relaxed text-muted-foreground">
        <p className="flex items-center gap-1.5 font-medium text-foreground">
          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />A key is an
          identity, not a password
        </p>
        <p className="mt-1">
          Every action is authorized by the API against the key&rsquo;s roles
          and against the ownership of the case. The interface only decides
          which controls to offer; it never decides what is permitted.
        </p>
      </div>
    </div>
  );
}