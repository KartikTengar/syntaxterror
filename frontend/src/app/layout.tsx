import type { Metadata } from "next";
import "@/styles/tokens.css";
import "@/styles/globals.css";

import { Providers } from "@/components/providers";
import { AppShell } from "@/components/shell/app-shell";

/**
 * The root layout.
 *
 * The metadata says what the product is, in the plainest words that
 * are still true. Nothing here fetches: the shell renders immediately
 * and the pages load their own persisted state, so a slow API never
 * blocks the interface from drawing.
 */
export const metadata: Metadata = {
  title: {
    default: "DroidTrace — Android Security & Forensic Analysis",
    template: "%s · DroidTrace",
  },
  description:
    "Android application security and forensic analysis workbench: evidence first, uncertainty stated.",
  robots: { index: false, follow: false },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="antialiased">
      <body className="min-h-screen bg-background font-sans text-foreground">
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
