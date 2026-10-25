import type { Config } from "tailwindcss";

/**
 * The Tailwind theme is a *projection* of the semantic tokens in
 * `src/styles/tokens.css`.
 *
 * The names are the reference export's names (`background`, `card`,
 * `muted-foreground`, `sidebar-accent`, …) plus the names the existing
 * production screens already use (`surface-raised`, `line-strong`,
 * `severity-critical-fg`, …). The second group is mapped onto the same
 * reference tokens, so a production screen does not need a second colour
 * system to keep working.
 *
 * Fonts are the reference fonts: DM Sans for the interface, Source Serif
 * 4 for editorial text and JetBrains Mono for identifiers and digests.
 * `next/font` self-hosts them at build time, so the running application
 * makes no request to a font CDN.
 */
const channel = (name: string) =>
  `oklch(var(--${name}-channels) / <alpha-value>)`;

const config: Config = {
  darkMode: ["class"],
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "var(--font-dm-sans)",
          "DM Sans",
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        serif: [
          "var(--font-source-serif)",
          "Source Serif 4",
          "Georgia",
          "serif",
        ],
        mono: [
          "var(--font-jetbrains)",
          "JetBrains Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
      },
      colors: {
        border: {
          DEFAULT: channel("border"),
          strong: channel("border-strong"),
          subtle: channel("border-subtle"),
        },
        line: {
          strong: channel("border-strong"),
          subtle: channel("border-subtle"),
        },
        input: channel("input"),
        ring: channel("ring"),
        background: channel("background"),
        foreground: channel("foreground"),
        card: {
          DEFAULT: channel("card"),
          foreground: channel("card-foreground"),
        },
        popover: {
          DEFAULT: channel("popover"),
          foreground: channel("popover-foreground"),
        },
        primary: {
          DEFAULT: channel("primary"),
          foreground: channel("primary-foreground"),
          hover: "var(--primary-hover)",
          subtle: "var(--primary-subtle)",
        },
        secondary: {
          DEFAULT: channel("secondary"),
          foreground: channel("secondary-foreground"),
        },
        muted: {
          DEFAULT: channel("muted"),
          foreground: channel("muted-foreground"),
        },
        accent: {
          DEFAULT: channel("accent"),
          foreground: channel("accent-foreground"),
        },
        destructive: {
          DEFAULT: channel("destructive"),
          foreground: channel("destructive-foreground"),
          subtle: "var(--destructive-subtle)",
        },
        success: channel("success"),
        warning: channel("warning"),
        info: channel("info"),
        surface: {
          DEFAULT: "var(--card)",
          raised: "var(--card)",
          sunken: "var(--background)",
          muted: "var(--muted)",
          hover: "var(--accent)",
          selected: "var(--sidebar-accent)",
        },
        subtle: {
          DEFAULT: channel("muted-foreground"),
          foreground: channel("muted-foreground"),
        },
        nav: {
          DEFAULT: "var(--sidebar)",
          raised: "var(--sidebar-accent)",
          foreground: "var(--sidebar-foreground)",
          muted: "var(--sidebar-foreground)",
          border: "var(--sidebar-border)",
        },
        chart: {
          1: channel("chart-1"),
          2: channel("chart-2"),
          3: channel("chart-3"),
          4: channel("chart-4"),
          5: channel("chart-5"),
        },
        sidebar: {
          DEFAULT: channel("sidebar"),
          foreground: channel("sidebar-foreground"),
          primary: channel("sidebar-primary"),
          "primary-foreground": channel("sidebar-primary-foreground"),
          accent: channel("sidebar-accent"),
          "accent-foreground": channel("sidebar-accent-foreground"),
          border: channel("sidebar-border"),
          ring: channel("sidebar-ring"),
        },
        severity: {
          critical: {
            fg: channel("destructive"),
            bg: "var(--severity-critical-bg)",
          },
          high: {
            fg: channel("warning"),
            bg: "var(--severity-high-bg)",
          },
          medium: {
            fg: channel("warning"),
            bg: "var(--severity-medium-bg)",
          },
          low: {
            fg: channel("primary"),
            bg: "var(--severity-low-bg)",
          },
          info: {
            fg: channel("info"),
            bg: "var(--severity-info-bg)",
          },
          none: {
            fg: channel("muted-foreground"),
            bg: "var(--severity-none-bg)",
          },
        },
        status: {
          succeeded: {
            fg: channel("success"),
            bg: "var(--status-succeeded-bg)",
          },
          partial: {
            fg: channel("warning"),
            bg: "var(--status-partial-bg)",
          },
          failed: {
            fg: channel("destructive"),
            bg: "var(--status-failed-bg)",
          },
          running: {
            fg: channel("primary"),
            bg: "var(--status-running-bg)",
          },
          pending: {
            fg: channel("muted-foreground"),
            bg: "var(--status-pending-bg)",
          },
          skipped: {
            fg: channel("muted-foreground"),
            bg: "var(--status-skipped-bg)",
          },
          unknown: {
            fg: channel("muted-foreground"),
            bg: "var(--status-unknown-bg)",
          },
          timeout: {
            fg: channel("warning"),
            bg: "var(--status-timeout-bg)",
          },
        },
        provenance: {
          observed: {
            fg: channel("success"),
            bg: "var(--provenance-observed-bg)",
          },
          inferred: {
            fg: "var(--provenance-inferred-fg)",
            bg: "var(--provenance-inferred-bg)",
          },
          imported: {
            fg: channel("primary"),
            bg: "var(--provenance-imported-bg)",
          },
          synthetic: {
            fg: channel("warning"),
            bg: "var(--provenance-synthetic-bg)",
          },
          heuristic: {
            fg: channel("warning"),
            bg: "var(--provenance-heuristic-bg)",
          },
        },
        code: {
          DEFAULT: "var(--code-fg)",
          bg: "var(--code-bg)",
          border: "var(--code-border)",
        },
        evidence: {
          DEFAULT: "var(--evidence-fg)",
          bg: "var(--evidence-bg)",
        },
      },
      borderRadius: {
        sm: "calc(var(--radius) - 4px)",
        DEFAULT: "calc(var(--radius) - 2px)",
        md: "calc(var(--radius) - 2px)",
        lg: "var(--radius)",
        xl: "calc(var(--radius) + 4px)",
      },
      fontSize: {
        "2xs": ["0.6875rem", { lineHeight: "1rem" }],
      },
      spacing: {
        row: "var(--dt-row-height)",
        "row-comfortable": "var(--dt-row-height-comfortable)",
        sidebar: "var(--dt-sidebar-width)",
        "sidebar-collapsed": "var(--dt-sidebar-collapsed)",
        header: "var(--dt-header-height)",
      },
      boxShadow: {
        xs: "0 1px 2px 0 oklch(0 0 0 / 0.05)",
        overlay: "var(--dt-shadow-overlay)",
        sm: "var(--dt-shadow-sm)",
        DEFAULT: "var(--dt-shadow)",
        lg: "var(--dt-shadow-lg)",
      },
      transitionDuration: {
        DEFAULT: "160ms",
      },
      keyframes: {
        "fade-in": {
          from: { opacity: "0" },
          to: { opacity: "1" },
        },
        "slide-up": {
          from: { opacity: "0", transform: "translateY(12px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        "slide-in-left": {
          from: { opacity: "0", transform: "translateX(-12px)" },
          to: { opacity: "1", transform: "translateX(0)" },
        },
        "scale-in": {
          from: { opacity: "0", transform: "scale(0.96)" },
          to: { opacity: "1", transform: "scale(1)" },
        },
        shimmer: {
          "0%": { backgroundPosition: "-200% 0" },
          "100%": { backgroundPosition: "200% 0" },
        },
        "accordion-down": {
          from: { height: "0" },
          to: { height: "var(--radix-accordion-content-height)" },
        },
        "accordion-up": {
          from: { height: "var(--radix-accordion-content-height)" },
          to: { height: "0" },
        },
      },
      animation: {
        "fade-in": "fade-in 0.4s ease-out forwards",
        "slide-up": "slide-up 0.5s cubic-bezier(0.16, 1, 0.3, 1) forwards",
        "slide-in-left":
          "slide-in-left 0.4s cubic-bezier(0.16, 1, 0.3, 1) forwards",
        "scale-in": "scale-in 0.3s cubic-bezier(0.16, 1, 0.3, 1) forwards",
        shimmer: "shimmer 1.5s infinite",
        "accordion-down": "accordion-down 0.2s ease-out",
        "accordion-up": "accordion-up 0.2s ease-out",
      },
    },
  },
  plugins: [],
};

export default config;
