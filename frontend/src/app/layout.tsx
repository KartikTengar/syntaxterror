import type { Metadata, Viewport } from "next";
import { DM_Sans, Source_Serif_4, JetBrains_Mono } from "next/font/google";
import "@/styles/tokens.css";
import "@/styles/globals.css";

import { Providers } from "@/components/providers";
import { AppShell } from "@/components/shell/app-shell";

/**
 * The root layout.
 *
 * The typefaces are the reference typefaces. `next/font` downloads and
 * self-hosts them at build time, so the running deployment makes no
 * request to a font CDN — which is what the local-first constraint
 * requires.
 *
 * The metadata says what the product is, in the plainest words that
 * are still true. Nothing here fetches: the shell renders immediately
 * and the pages load their own persisted state, so a slow API never
 * blocks the interface from drawing.
 */

const dmSans = DM_Sans({
  subsets: ["latin"],
  variable: "--font-dm-sans",
  display: "swap",
});

const sourceSerif = Source_Serif_4({
  subsets: ["latin"],
  variable: "--font-source-serif",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains",
  display: "swap",
});

export const metadata: Metadata = {
  title: {
    default: "DroidTrace — Android Security & Forensic Analysis",
    template: "%s · DroidTrace",
  },
  description:
    "Android application security and forensic analysis workbench: evidence first, uncertainty stated.",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: "#050505",
};

/**
 * Apply the stored appearance before the first paint. The default is
 * dark; a reader who chose light should not see a dark flash.
 */
const THEME_BOOTSTRAP = `try{var t=localStorage.getItem('droidtrace-theme');if(t==='light'){document.documentElement.classList.remove('dark');document.documentElement.classList.add('light')}}catch(e){}`;

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html
      lang="en"
      className={`dark ${dmSans.variable} ${sourceSerif.variable} ${jetbrainsMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOTSTRAP }} />
      </head>
      <body className="min-h-screen bg-background font-sans text-foreground antialiased">
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
